"""Tests for the online observation round machine and kernel drop sampling."""

import os
import socket
import unittest

# Pin test ports before app.config is imported (this module imports app.api).
os.environ.setdefault("HTTP_HOST", "127.0.0.1")
os.environ.setdefault("HTTP_PORT", "18077")
os.environ.setdefault("UDP_HOST", "127.0.0.1")
os.environ.setdefault("UDP_PORT", "19977")
os.environ.setdefault("UDP_RCVBUF_BYTES", "0")

from app import netflow9 as nf  # noqa: E402
from app.api import create_app  # noqa: E402
from app.kernel_stats import (  # noqa: E402
    KernelSample,
    build_kernel_report,
    parse_proc_udp_row,
    read_socket_drops,
)
from app.lanes import LaneConfig, LaneManager  # noqa: E402
from app.observation import (  # noqa: E402
    ObservationAlreadyActive,
    ObservationNotActive,
    ObservationService,
    aggregate_seal_records,
)


class FakeClock:
    def __init__(self, start: float = 1000.0):
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


def tpl(seq: int, sid: int = 1) -> bytes:
    return nf.build_template_packet(seq=seq, source_id=sid)


def data(seq: int, sid: int = 1) -> bytes:
    return nf.build_data_packet(
        seq=seq, source_id=sid,
        records=[{nf.FIELD_INPUT_SNMP: 10, nf.FIELD_IN_BYTES: 1000}],
    )


class FakeSampler:
    """Scripted KernelSample sampler for deterministic service tests."""

    def __init__(self, samples):
        self.samples = list(samples)
        self.calls = 0
        self.socks = []

    def __call__(self, sock, now=None):
        self.socks.append(sock)
        sample = self.samples[min(self.calls, len(self.samples) - 1)]
        self.calls += 1
        return sample


def ks(drops=None, inode=1000, available=True, error=None):
    return KernelSample(
        available=available, sampled_at_unix=1_700_000_000.0,
        drops_total=drops, inode=inode, family="AF_INET",
        local_address="127.0.0.1:9995", proc_path="/proc/net/udp",
        error=error,
    )


class KernelStatsTests(unittest.TestCase):
    def test_parse_proc_row_layout(self):
        line = ("  542: 0100007F:260F 00000000:0000 07 "
                "00000000:00000000 00:00000000 00000000  1000        0 "
                "1297377086 2 0000000000000000 137")
        row = parse_proc_udp_row(line, 1297377086)
        self.assertIsNotNone(row)
        self.assertEqual(row["drops"], 137)
        self.assertEqual(row["inode"], 1297377086)
        # A different inode must not match.
        self.assertIsNone(parse_proc_udp_row(line, 999))

    def test_report_ok_delta_and_identity(self):
        report = build_kernel_report(ks(drops=10, inode=7), ks(drops=42, inode=7))
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["drops_delta"], 32)
        self.assertEqual(report["start_drops_total"], 10)
        self.assertEqual(report["end_drops_total"], 42)
        self.assertEqual(report["socket"]["inode"], 7)

    def test_report_unknown_when_reading_missing(self):
        bad = ks(available=False, error="no_row")
        report = build_kernel_report(bad, ks(drops=5))
        self.assertEqual(report["status"], "unknown")
        self.assertIsNone(report["drops_delta"])
        self.assertIn("start_reading_missing", report["reason"])

        report2 = build_kernel_report(ks(drops=1), ks(available=False, error="boom"))
        self.assertEqual(report2["status"], "unknown")
        self.assertIn("end_reading_missing", report2["reason"])

    def test_report_unknown_when_socket_changes(self):
        report = build_kernel_report(ks(drops=10, inode=111),
                                     ks(drops=999, inode=222))
        self.assertEqual(report["status"], "unknown")
        self.assertIsNone(report["drops_delta"])
        self.assertEqual(report["reason"], "different_listening_socket_between_samples")

    def test_report_unknown_on_counter_decrease(self):
        report = build_kernel_report(ks(drops=100, inode=1), ks(drops=3, inode=1))
        self.assertEqual(report["status"], "unknown")
        self.assertIsNone(report["drops_delta"])

    def test_live_socket_sample_and_flood_drops(self):
        # Real /proc read for a live socket.
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
            sock.bind(("127.0.0.1", 0))
            ino = os.fstat(sock.fileno()).st_ino
            sample = read_socket_drops(sock)
            self.assertTrue(sample.available, sample.error)
            self.assertEqual(sample.inode, ino)
            self.assertIsNotNone(sample.drops_total)

            # Do not drain the socket; a burst of 60 KiB datagrams against a
            # tiny receive buffer must push the per-socket sk_drops counter.
            sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                port = sock.getsockname()[1]
                payload = b"K" * 60_000
                for _ in range(120):
                    sender.sendto(payload, ("127.0.0.1", port))
            finally:
                sender.close()
            end = read_socket_drops(sock)
            self.assertTrue(end.available)
            self.assertEqual(end.inode, ino)
            self.assertGreater(end.drops_total, sample.drops_total,
                              "expected kernel sk_drops to increment under overflow")
        finally:
            sock.close()

    def test_none_socket_is_unavailable(self):
        sample = read_socket_drops(None)
        self.assertFalse(sample.available)
        self.assertIsNotNone(sample.error)


class ObservationServiceTests(unittest.TestCase):
    def setUp(self):
        self.clk = FakeClock()
        self.mgr = LaneManager(LaneConfig(gap_timeout_seconds=1.0), clock=self.clk)
        self.sampler = FakeSampler([ks(drops=0, inode=1), ks(drops=7, inode=1)])
        self.obs = ObservationService(
            self.mgr, socket_provider=lambda: object(), sampler=self.sampler
        )

    def _seal_a_lane(self, ip="127.0.0.1", sid=1):
        self.mgr.ingest_datagram(ip, tpl(1, sid))
        self.mgr.ingest_datagram(ip, data(2, sid))
        self.mgr.ingest_datagram(ip, data(4, sid))
        self.mgr.ingest_datagram(ip, data(5, sid))
        self.clk.advance(1.1)
        events = self.mgr.tick()
        self.assertEqual(len(events), 1)
        return events[0]

    def test_start_stop_report_with_seal_and_kernel_delta(self):
        session = self.obs.start(note="unit")
        self.assertTrue(session.id.startswith("obs_"))
        self.assertEqual(self.sampler.calls, 1)

        self._seal_a_lane()

        # Resetting every lane mid-round must not erase round sealing stats.
        reset_count = self.mgr.reset()
        self.assertEqual(reset_count, 1)
        self.assertEqual(len(self.mgr.lanes), 0)

        report, replayed = self.obs.stop()
        self.assertFalse(replayed)
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["note"], "unit")
        self.assertIn("started_at", report)
        self.assertIn("ended_at", report)
        self.assertGreaterEqual(report["duration_seconds"], 0.0)
        # Two actual sampling moments are recorded with their own samples.
        self.assertEqual(report["sampling_moments"]["start"]["kernel_sample"]["drops_total"], 0)
        self.assertEqual(report["sampling_moments"]["end"]["kernel_sample"]["drops_total"], 7)

        sealing = report["sealing"]
        self.assertEqual(sealing["totals"]["seal_episodes"], 1)
        self.assertEqual(sealing["totals"]["sealed_sequences"], 1)
        lane = sealing["lanes"][0]
        self.assertEqual(lane["sender_ip"], "127.0.0.1")
        self.assertEqual(lane["source_id"], 1)
        self.assertEqual(lane["new_seal_episodes"], 1)
        self.assertEqual(lane["new_sealed_sequences"], 1)
        self.assertEqual(lane["sealed_sequence_numbers"], [3])
        self.assertEqual(lane["seal_reasons"], {"timeout": 1})
        # The raw event ledger is retained for audit.
        self.assertEqual(len(sealing["events"]), 1)

        kernel = report["kernel_drops"]
        self.assertEqual(kernel["status"], "ok")
        self.assertEqual(kernel["drops_delta"], 7)
        self.assertEqual(kernel["start_drops_total"], 0)
        self.assertEqual(kernel["end_drops_total"], 7)

        # Duplicate stop replays the exact stored report.
        again, replayed2 = self.obs.stop()
        self.assertTrue(replayed2)
        self.assertIs(again, self.obs.last_report)
        self.assertEqual(again, report)

    def test_double_start_rejected(self):
        self.obs.start()
        with self.assertRaises(ObservationAlreadyActive):
            self.obs.start()
        view = self.obs.active_view()
        self.assertIsNotNone(view)
        self.assertTrue(view["active"])
        self.obs.stop()

    def test_stop_without_anything_raises(self):
        fresh = ObservationService(
            LaneManager(LaneConfig()), socket_provider=lambda: None,
            sampler=FakeSampler([ks(available=False)]),
        )
        with self.assertRaises(ObservationNotActive):
            fresh.stop()

    def test_unknown_kernel_still_reports_sealing(self):
        sampler = FakeSampler([ks(drops=10, inode=111), ks(drops=999, inode=222)])
        obs = ObservationService(self.mgr, socket_provider=lambda: object(), sampler=sampler)
        obs.start()
        self._seal_a_lane()
        report, _ = obs.stop()
        self.assertEqual(report["kernel_drops"]["status"], "unknown")
        self.assertIsNone(report["kernel_drops"]["drops_delta"])
        self.assertEqual(report["kernel_drops"]["reason"],
                         "different_listening_socket_between_samples")
        # Sealing statistics are still fully present.
        self.assertEqual(report["sealing"]["totals"]["seal_episodes"], 1)
        self.assertEqual(report["sealing"]["lanes"][0]["sealed_sequence_numbers"], [3])

    def test_stop_with_no_packets_allowed(self):
        self.obs.start()
        view = self.obs.active_view()
        self.assertEqual(view["sealing"], {"seal_episodes": 0, "sealed_sequences": 0,
                                           "lanes_with_seals": 0})
        report, _ = self.obs.stop()
        self.assertEqual(report["sealing"]["lanes"], [])
        self.assertEqual(report["sealing"]["totals"]["seal_episodes"], 0)
        self.assertEqual(report["kernel_drops"]["status"], "ok")
        self.assertEqual(report["kernel_drops"]["drops_delta"], 7)

    def test_seals_on_new_lane_after_reset_counted(self):
        self.obs.start()
        self._seal_a_lane(sid=1)
        self.mgr.reset()
        # A brand-new lane created after the reset seals during the same round.
        self._seal_a_lane(ip="10.0.0.9", sid=4242)
        report, _ = self.obs.stop()
        keys = {(l["sender_ip"], l["source_id"]) for l in report["sealing"]["lanes"]}
        self.assertEqual(keys, {("127.0.0.1", 1), ("10.0.0.9", 4242)})
        self.assertEqual(report["sealing"]["totals"]["seal_episodes"], 2)
        self.assertEqual(report["sealing"]["totals"]["sealed_sequences"], 2)

    def test_aggregate_helper_groups_reasons(self):
        records = [
            {"sender_ip": "a", "source_id": 1, "reason": "timeout", "sequences": [3],
             "count": 1, "iso_at": "t1"},
            {"sender_ip": "a", "source_id": 1, "reason": "buffer_full", "sequences": [9],
             "count": 1, "iso_at": "t2"},
            {"sender_ip": "b", "source_id": 2, "reason": "timeout", "sequences": [7, 8],
             "count": 2, "iso_at": "t3"},
        ]
        agg = aggregate_seal_records(records)
        self.assertEqual(agg["totals"], {"seal_episodes": 3, "sealed_sequences": 4,
                                           "lanes_with_seals": 2})
        by_key = {(l["sender_ip"], l["source_id"]): l for l in agg["lanes"]}
        self.assertEqual(by_key[("a", 1)]["seal_reasons"], {"timeout": 1, "buffer_full": 1})
        self.assertEqual(by_key[("b", 2)]["sealed_sequence_numbers"], [7, 8])


class ObservationApiTests(unittest.TestCase):
    """HTTP-level contract through the real FastAPI app + real UDP listener."""

    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient

        cls.mgr = LaneManager(LaneConfig(gap_timeout_seconds=1.0))
        cls.app = create_app(cls.mgr)
        cls.client = TestClient(cls.app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def test_full_http_lifecycle_and_replay(self):
        r = self.client.post("/api/observations/start", json={"note": "api-test"})
        self.assertEqual(r.status_code, 201, r.text)
        obs_id = r.json()["observation"]["observation_id"]
        self.assertTrue(r.json()["observation"]["active"])

        r = self.client.post("/api/observations/start", json={})
        self.assertEqual(r.status_code, 409)

        r = self.client.get("/api/observations/active")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["observation_id"], obs_id)

        # Drive a real seal through the UDP listener + sweep.
        raw_tpl = tpl(1, sid=555)
        raw_d2 = data(2, sid=555)
        raw_d4 = data(4, sid=555)
        raw_d5 = data(5, sid=555)
        port = int(os.environ["UDP_PORT"])
        for raw in (raw_tpl, raw_d2, raw_d4, raw_d5):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.sendto(raw, ("127.0.0.1", port))
            s.close()
        # Wait for the 1s gap timeout + 50ms sweep.
        deadline = 3.0
        import time as _t
        end = _t.monotonic() + deadline
        sealed = False
        while _t.monotonic() < end:
            lane = self.mgr.get_lane("127.0.0.1", 555)
            if lane is not None and 3 in lane.sealed_sequences:
                sealed = True
                break
            _t.sleep(0.05)
        self.assertTrue(sealed, "expected seq 3 to be sealed via real UDP path")

        r = self.client.post("/api/observations/stop", json={})
        self.assertEqual(r.status_code, 200, r.text)
        report = r.json()
        self.assertEqual(report["observation_id"], obs_id)
        self.assertEqual(r.headers.get("x-observation-replayed"), "false")
        self.assertEqual(report["sealing"]["totals"]["seal_episodes"], 1)
        self.assertTrue(
            any(l["source_id"] == 555 and l["sealed_sequence_numbers"] == [3]
                for l in report["sealing"]["lanes"]),
            report["sealing"],
        )
        # Real /proc samples of the real listener socket -> ok, same inode.
        self.assertEqual(report["kernel_drops"]["status"], "ok", report["kernel_drops"])
        self.assertGreaterEqual(report["kernel_drops"]["drops_delta"], 0)

        # Repeated stop returns the identical original report with replay header.
        r2 = self.client.post("/api/observations/stop", json={})
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.headers.get("x-observation-replayed"), "true")
        self.assertEqual(r2.json(), report)

        r = self.client.get("/api/observations/last")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["observation_id"], obs_id)

    def test_stop_returns_404_when_no_round_or_report(self):
        # The shared app's observation has a report from the lifecycle test;
        # clear the single-slot state to exercise the never-started path.
        obs = self.app.state.observation
        obs.active = None
        obs.last_report = None
        r = self.client.post("/api/observations/stop", json={})
        self.assertEqual(r.status_code, 404)
        r = self.client.get("/api/observations/last")
        self.assertEqual(r.status_code, 404)

    def test_overflow_demo_endpoint_returns_kernel_block(self):
        r = self.client.post("/api/demo/kernel-overflow", json={
            "target_host": "127.0.0.1",
            "target_port": int(os.environ["UDP_PORT"]),
            "datagrams": 20,
            "payload_size": 1200,
            "settle_seconds": 0.2,
        }, timeout=20)
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertEqual(body["send"]["datagrams_sent"], 20)
        self.assertIn("kernel_drops_around_burst", body)
        self.assertIn(body["kernel_drops_around_burst"]["status"], ("ok", "unknown"))


if __name__ == "__main__":
    unittest.main()
