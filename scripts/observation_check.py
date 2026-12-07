#!/usr/bin/env python3
"""End-to-end self-check for the online observation feature.

Boots ``python -m app.main`` on test ports (HTTP 18081 / UDP 19996 by
default) with a small UDP receive buffer so the kernel-overflow demo
reproducibly increments the per-socket sk_drops counter, then drives the
whole observation contract over HTTP + real UDP:

  * idle state and 404 before any round;
  * start / 409 on concurrent start / active view;
  * a real ``loss`` scenario seals seq=3 in the round;
  * ``POST /api/reset`` wipes the lane mid-round -- the report still
    attributes the seal to that lane;
  * continued ingestion after reset (ordered scenario);
  * the server-side real UDP overflow burst moves the socket drop counter;
  * stop report: two sampling moments, per-lane new seal counts,
    whole-socket kernel delta ok with matching inode;
  * duplicate stop replays the byte-identical original report;
  * GET /api/observations/last and alias paths.

Run:
  python scripts/observation_check.py
Env overrides: OBS_HTTP_PORT, OBS_UDP_PORT, OBS_RCVBUF.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
HTTP_PORT = int(os.getenv("OBS_HTTP_PORT", "18081"))
UDP_PORT = int(os.getenv("OBS_UDP_PORT", "19996"))
RCVBUF = os.getenv("OBS_RCVBUF", "32768")
BASE = f"http://127.0.0.1:{HTTP_PORT}"

failures: List[str] = []
checks = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global checks
    checks += 1
    mark = "PASS" if cond else "FAIL"
    print(f"[{mark}] {name}" + (f" -- {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(f"{name}: {detail}")


def http(method: str, path: str, body: Optional[Dict[str, Any]] = None,
         timeout: float = 30.0) -> Tuple[int, Any, Dict[str, str]]:
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode()
            rh = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, (json.loads(raw) if raw else {}), rh
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode(errors="replace")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {"raw": raw}
        return exc.code, payload, {k.lower(): v for k, v in exc.headers.items()}


def wait_health(deadline_s: float = 25.0) -> bool:
    start = time.monotonic()
    while time.monotonic() - start < deadline_s:
        try:
            status, payload, _ = http("GET", "/api/health", timeout=2)
            if status == 200 and payload.get("status") == "ok":
                return True
        except Exception:
            pass
        time.sleep(0.4)
    return False


def main() -> int:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["HTTP_PORT"] = str(HTTP_PORT)
    env["UDP_PORT"] = str(UDP_PORT)
    env["HTTP_HOST"] = "127.0.0.1"
    env["UDP_HOST"] = "127.0.0.1"
    env["UDP_RCVBUF_BYTES"] = RCVBUF
    env["GAP_TIMEOUT_SECONDS"] = "2"

    proc = subprocess.Popen(
        [sys.executable, "-m", "app.main"],
        cwd=str(ROOT), env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True,
    )
    server_log: List[str] = []

    def drain_log() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            server_log.append(line.rstrip())

    log_thread = threading.Thread(target=drain_log, daemon=True)
    log_thread.start()

    try:
        if not wait_health():
            time.sleep(1)
            print("\n".join(server_log[-80:]))
            print("FAIL: observation-check server did not become healthy")
            return 2
        print(f"server healthy at {BASE} (udp {UDP_PORT}, rcvbuf {RCVBUF})\n")

        # 0) root advertises the new endpoints ------------------------------
        status, root, _ = http("GET", "/")
        check("root lists observation APIs",
              status == 200 and "/api/observations/start" in root.get("observation_start", "")
              and "/api/demo/kernel-overflow" in root.get("kernel_overflow_demo", ""),
              str(root)[:300])

        # 1) idle state + 404 before any round ------------------------------
        status, active, _ = http("GET", "/api/observations/active")
        check("active view idle", status == 200 and active.get("active") is False, str(active)[:200])
        status, _body, _ = http("POST", "/api/observations/stop", {})
        check("stop before start -> 404", status == 404, f"status={status}")
        status, _last, _ = http("GET", "/api/observations/last")
        check("last report before any round -> 404", status == 404, f"status={status}")

        # 2) start round + single-round enforcement -------------------------
        status, started, _ = http("POST", "/api/observations/start",
                                  {"note": "observation_check"})
        check("start -> 201", status == 201, f"status={status} body={str(started)[:200]}")
        obs_id = started.get("observation", {}).get("observation_id")
        check("start returns observation id", isinstance(obs_id, str) and obs_id.startswith("obs_"),
              str(started)[:200])
        check("start view has zero seals",
              started["observation"]["sealing"] == {"seal_episodes": 0,
                                                    "sealed_sequences": 0,
                                                    "lanes_with_seals": 0},
              str(started["observation"].get("sealing")))
        status, conflict, _ = http("POST", "/api/observations/start", {})
        check("second concurrent start -> 409", status == 409, f"status={status} {str(conflict)[:160]}")
        status, active2, _ = http("GET", "/api/observations/active")
        check("active view reports same round",
              status == 200 and active2.get("observation_id") == obs_id
              and active2.get("started_at") is not None, str(active2)[:200])

        # 3) real loss scenario inside the round (fixed lane key) ----------
        loss_sid = 880123
        status, loss, _ = http("POST", "/api/simulate/scenario", {
            "scenario": "loss",
            "source_id": loss_sid,
            "target_host": "127.0.0.1",
            "target_port": UDP_PORT,
            "settle": True,
            "settle_timeout_seconds": 8,
        }, timeout=40)
        check("loss scenario 200 and settled",
              status == 200 and loss.get("settled") is True,
              f"status={status} settled={loss.get('settled')} {str(loss)[:200]}")
        check("loss lane sealed [3]",
              loss.get("lane", {}).get("sealed_sequences") == [3],
              str(loss.get("lane", {}).get("sealed_sequences")))
        check("loss lane key is 127.0.0.1/<sid>",
              loss.get("lane_key") == {"sender_ip": "127.0.0.1", "source_id": loss_sid},
              str(loss.get("lane_key")))

        # 4) reset all lanes mid-round; the round ledger must survive -------
        status, reset_body, _ = http("POST", "/api/reset", {})
        check("reset all lanes accepted", status == 200 and reset_body.get("ok") is True
              and reset_body.get("lanes_reset", 0) >= 1, str(reset_body))
        status, lanes_after_reset, _ = http("GET", "/api/lanes")
        check("lanes cleared by reset",
              status == 200 and lanes_after_reset.get("lane_count", 0) == 0
              and len(lanes_after_reset.get("lanes", [])) == 0,
              str(lanes_after_reset.get("global")))
        status, gone, _ = http("GET", f"/api/lanes/127.0.0.1/{loss_sid}")
        check("reset lane lookup -> 404", status == 404, f"status={status}")

        # 5) ingestion keeps working after reset (ordered scenario) --------
        ordered_sid = 880456
        status, ordered, _ = http("POST", "/api/simulate/scenario", {
            "scenario": "ordered",
            "source_id": ordered_sid,
            "target_host": "127.0.0.1",
            "target_port": UDP_PORT,
            "settle": True,
        }, timeout=40)
        check("ordered scenario after reset confirms 5000 bytes",
              status == 200 and ordered.get("settled") is True
              and ordered.get("lane", {}).get("interfaces", [{}])[0].get("confirmed_bytes") == 5000,
              str(ordered.get("lane", {}).get("interfaces")))

        # 6) real local UDP overflow burst via the demo API ----------------
        status, overflow, _ = http("POST", "/api/demo/kernel-overflow", {
            "target_host": "127.0.0.1",
            "target_port": UDP_PORT,
            "datagrams": 2000,
            "payload_size": 60000,
            "valid_netflow": True,
            "sequence_mode": "fixed",
            "settle_seconds": 0.8,
        }, timeout=60)
        check("overflow demo 200 and sent 2000",
              status == 200 and overflow.get("send", {}).get("datagrams_sent") == 2000,
              f"status={status} {str(overflow)[:200]}")
        around = overflow.get("kernel_drops_around_burst", {})
        check("overflow burst kernel block ok with positive delta",
              around.get("status") == "ok" and isinstance(around.get("drops_delta"), int)
              and around["drops_delta"] > 0,
              f"around={json.dumps(around)[:300]}")
        print(f"    kernel sk_drops around burst: "
              f"{around.get('start_drops_total')} -> {around.get('end_drops_total')} "
              f"delta={around.get('drops_delta')} inode="
              f"{around.get('socket', {}).get('inode')}")

        # 7) stop the round -> full report ----------------------------------
        status, report, stop_headers = http("POST", "/api/observations/stop", {})
        check("stop -> 200 report", status == 200 and report.get("status") == "completed",
              f"status={status} {str(report)[:200]}")
        check("stop response marks non-replay",
              stop_headers.get("x-observation-replayed") == "false"
              and stop_headers.get("x-observation-id") == obs_id,
              str(stop_headers))
        check("report id matches started round", report.get("observation_id") == obs_id)

        moments = report.get("sampling_moments", {})
        m_start = moments.get("start", {})
        m_end = moments.get("end", {})
        check("two sampling moments with ISO times",
              bool(m_start.get("wall_iso")) and bool(m_end.get("wall_iso"))
              and isinstance(m_start.get("unix"), float) and isinstance(m_end.get("unix"), float)
              and m_end["unix"] >= m_start["unix"],
              json.dumps(moments)[:300])
        check("both kernel readings available",
              m_start.get("kernel_sample", {}).get("available") is True
              and m_end.get("kernel_sample", {}).get("available") is True,
              json.dumps(moments)[:400])

        kd = report.get("kernel_drops", {})
        check("report kernel status ok", kd.get("status") == "ok", kd.get("reason", ""))
        check("report kernel delta positive and consistent with samples",
              isinstance(kd.get("drops_delta"), int) and kd["drops_delta"] > 0
              and kd["drops_delta"] == kd["end_drops_total"] - kd["start_drops_total"]
              and kd["socket"]["inode"] == m_start["kernel_sample"]["inode"]
              == m_end["kernel_sample"]["inode"],
              json.dumps(kd)[:400])
        check("kernel block is whole-socket scope",
              "whole-socket" in kd.get("scope", "") and kd.get("socket", {}).get("local_address")
              == f"127.0.0.1:{UDP_PORT}",
              str(kd.get("socket")))

        sealing = report.get("sealing", {})
        lanes_seal = {(l["sender_ip"], l["source_id"]): l for l in sealing.get("lanes", [])}
        loss_entry = lanes_seal.get(("127.0.0.1", loss_sid))
        check("reset lane still counted in round sealing ledger",
              loss_entry is not None
              and loss_entry["new_seal_episodes"] == 1
              and loss_entry["new_sealed_sequences"] == 1
              and loss_entry["sealed_sequence_numbers"] == [3]
              and loss_entry["seal_reasons"] == {"timeout": 1},
              str(loss_entry))
        check("fixed-seq overflow probe produced no seal entries",
              ("127.0.0.1", 990_000_001) not in lanes_seal,
              str(list(lanes_seal)))
        check("sealing totals consistent",
              sealing.get("totals", {}).get("seal_episodes") >= 1
              and sealing["totals"]["lanes_with_seals"] == len(sealing["lanes"]),
              str(sealing.get("totals")))
        check("raw seal events retained",
              any(e["source_id"] == loss_sid and e["sequences"] == [3]
                  for e in sealing.get("events", [])),
              "events missing loss seal")

        # 8) duplicate stop replays the original report ---------------------
        status, replay, replay_headers = http("POST", "/api/observations/stop", {})
        check("duplicate stop -> 200", status == 200, f"status={status}")
        check("duplicate stop header marks replay",
              replay_headers.get("x-observation-replayed") == "true", str(replay_headers))
        check("duplicate stop returns identical original report", replay == report,
              "report bodies differ")
        status, last, _ = http("GET", "/api/observations/last")
        check("GET last returns same report", status == 200 and last == report,
              f"status={status}")
        status, hist, _ = http("GET", "/api/observations")
        check("GET observations history lists report and idle active",
              status == 200 and hist.get("active") is None
              and hist.get("last_observation_id") == obs_id
              and any(r.get("observation_id") == obs_id for r in hist.get("reports", [])),
              str(hist)[:200])

        # 9) alias paths + newest-round replay semantics --------------------
        status, a_started, _ = http("POST", "/api/observation/start", {"note": "alias"})
        check("singular alias start -> 201", status == 201, f"status={status}")
        obs_b = a_started["observation"]["observation_id"]
        status, b_report, b_hdr = http("POST", "/api/observe/end", {})
        check("short alias end stops round B",
              status == 200 and b_report.get("observation_id") == obs_b
              and b_hdr.get("x-observation-replayed") == "false",
              f"status={status}")
        status, b_replay, b_replay_hdr = http("POST", "/api/observations/stop", {})
        check("canonical stop replays newest round B",
              status == 200 and b_replay.get("observation_id") == obs_b
              and b_replay_hdr.get("x-observation-replayed") == "true",
              f"status={status}")

        # 10) no traceback in server log ------------------------------------
        time.sleep(0.3)
        log_text = "\n".join(server_log)
        check("server log has no Traceback", "Traceback (most recent call last)" not in log_text,
              "see server log")

        print(f"\n{checks - len(failures)}/{checks} checks passed")
        if failures:
            print("FAILURES:")
            for f in failures:
                print("  -", f)
            print("\n--- server log (last 40 lines) ---")
            print("\n".join(server_log[-40:]))
            return 1
        print("ALL OBSERVATION CHECKS PASSED")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        log_thread.join(timeout=2)


if __name__ == "__main__":
    raise SystemExit(main())
