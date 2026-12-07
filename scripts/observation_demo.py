#!/usr/bin/env python3
"""End-to-end driver for the online observation + kernel-overflow demo.

Sequence (all traffic is real UDP sent by the collector itself):

  1. wait for /api/health;
  2. POST /api/observations/start            (round #1, kernel sample #1);
  3. optionally trigger the built-in ``loss`` scenario so the round contains
     a real gap seal on a fresh lane (per-lane sealing statistics);
  4. POST /api/demo/kernel-overflow          (real burst of large UDP
     datagrams at the collector listener -> kernel sk_drops increment);
  5. POST /api/observations/stop             (kernel sample #2 + report);
  6. POST /api/observations/stop again       (must replay the same report);
  7. print the two sampling moments, per-lane new seal counts and the
     whole-socket kernel drop delta.

Examples:
  # Against a locally running ``python -m app.main`` (defaults 8000/9995):
  python scripts/observation_demo.py

  # Against docker compose published ports:
  python scripts/observation_demo.py --api-base http://127.0.0.1:8000

  # Inside the compose ``demo`` profile (run by docker compose):
  python scripts/observation_demo.py --api-base http://netflow-collector:8000 \\
      --overflow-target-host netflow-collector --overflow-target-port 9995

  # Overflow only, with no seal scenario (the "no new packets when ending"
  # case is still exercised because the flood has finished before stop):
  python scripts/observation_demo.py --no-seal-demo
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional, Tuple


def http(method: str, url: str, body: Optional[Dict[str, Any]] = None,
         timeout: float = 30.0) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode()
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, (json.loads(raw) if raw else {}), resp_headers
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode(errors="replace")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {"raw": raw}
        return exc.code, payload, {k.lower(): v for k, v in exc.headers.items()}


def wait_health(base: str, deadline_s: float = 25.0) -> bool:
    start = time.monotonic()
    while time.monotonic() - start < deadline_s:
        status, payload, _ = http("GET", base + "/api/health", timeout=2)
        if status == 200 and payload.get("status") == "ok":
            return True
        time.sleep(0.4)
    return False


def print_report(report: Dict[str, Any]) -> None:
    print("=" * 72)
    print(f"observation report  id={report.get('observation_id')}  "
          f"status={report.get('status')}")
    print("-" * 72)
    print("sampling moments (the two actual kernel-sample instants):")
    sm = report.get("sampling_moments", {})
    for edge in ("start", "end"):
        m = sm.get(edge, {})
        ks = m.get("kernel_sample", {})
        print(f"  {edge:<5} wall={m.get('wall_iso')}  unix={m.get('unix'):.6f}  "
              f"kernel_reading={'ok' if ks.get('available') else 'unknown:' + str(ks.get('error'))}")
    print(f"duration: {report.get('duration_seconds')} s")
    print("-" * 72)
    sealing = report.get("sealing", {})
    totals = sealing.get("totals", {})
    print(f"new seals during round: episodes={totals.get('seal_episodes')} "
          f"sealed_sequences={totals.get('sealed_sequences')} "
          f"lanes={totals.get('lanes_with_seals')}")
    lanes = sealing.get("lanes", [])
    if not lanes:
        print("  (no lane sealed a gap during this round)")
    for lane in lanes:
        print(f"  lane {lane['lane_key']}: seal_episodes=+{lane['new_seal_episodes']} "
              f"sealed_sequences=+{lane['new_sealed_sequences']} "
              f"numbers={lane.get('sealed_sequence_numbers')} "
              f"reasons={lane.get('seal_reasons')}")
    print("-" * 72)
    kd = report.get("kernel_drops", {})
    print(f"kernel UDP listening-socket drops: status={kd.get('status')} "
          f"delta={kd.get('drops_delta')}")
    if kd.get("status") == "ok":
        sock = kd.get("socket", {})
        print(f"  socket: {sock.get('family')} {sock.get('local_address')} "
              f"inode={sock.get('inode')}  proc={sock.get('proc_path')}")
        print(f"  cumulative sk_drops whole socket: "
              f"{kd.get('start_drops_total')} -> {kd.get('end_drops_total')}")
    else:
        print(f"  reason: {kd.get('reason')}")
    print(f"  scope: {kd.get('scope')}")
    print("=" * 72)


def main() -> int:
    ap = argparse.ArgumentParser(description="Observation + kernel overflow demo driver")
    ap.add_argument("--api-base", default="http://127.0.0.1:8000")
    ap.add_argument("--overflow-target-host", default="127.0.0.1")
    ap.add_argument("--overflow-target-port", type=int, default=9995)
    ap.add_argument("--datagrams", type=int, default=2000)
    ap.add_argument("--payload-size", type=int, default=60_000)
    ap.add_argument("--sequence-mode", choices=("fixed", "incrementing"),
                    default="fixed",
                    help="fixed: all probe packets share seq 1 (pure queue pressure, "
                         "no seals); incrementing: seq 1..N so kernel losses also open gaps")
    ap.add_argument("--scenario-target-host", default="127.0.0.1",
                    help="target used by the server-side loss scenario (the scenario is "
                         "sent by the collector process itself)")
    ap.add_argument("--scenario-target-port", type=int, default=9995)
    ap.add_argument("--no-seal-demo", action="store_true",
                    help="skip the loss scenario (sealing section stays empty)")
    ap.add_argument("--require-kernel-delta", action="store_true",
                    help="exit 1 if the report kernel drop delta is not a positive int")
    ap.add_argument("--timeout", type=float, default=60.0)
    args = ap.parse_args()

    base = args.api_base.rstrip("/")
    if not wait_health(base):
        print(f"ERROR: collector not healthy at {base}", file=sys.stderr)
        return 2
    print(f"[ok] collector healthy at {base}")

    # 1) start a round -----------------------------------------------------
    status, started, _ = http("POST", base + "/api/observations/start",
                             {"note": "scripts/observation_demo.py"})
    if status != 201:
        print(f"ERROR: start failed HTTP {status}: {started}", file=sys.stderr)
        return 2
    obs_id = started["observation"]["observation_id"]
    print(f"[start] round {obs_id} opened "
          f"at {started['observation']['started_at']}")

    # A second start must be rejected while the round is active.
    status2, second, _ = http("POST", base + "/api/observations/start", {})
    if status2 != 409:
        print(f"WARN: expected 409 on concurrent start, got {status2}: {str(second)[:200]}")
    else:
        print("[ok] second concurrent start rejected with 409 (one round at a time)")

    # 2) optional real loss/seal scenario inside the round -----------------
    if not args.no_seal_demo:
        print("[demo] triggering real 'loss' NetFlow scenario (seals seq=3) ...")
        status, scenario, _ = http("POST", base + "/api/simulate/scenario", {
            "scenario": "loss",
            "target_host": args.scenario_target_host,
            "target_port": args.scenario_target_port,
            "settle": True,
            "settle_timeout_seconds": 8,
        }, timeout=40)
        if status != 200:
            print(f"ERROR: scenario failed HTTP {status}: {scenario}", file=sys.stderr)
            return 2
        print(f"[demo] loss scenario settled={scenario.get('settled')} "
              f"lane={scenario.get('lane_key')} "
              f"sealed={scenario.get('lane', {}).get('sealed_sequences')}")

    # 3) real local UDP overflow burst -------------------------------------
    print(f"[demo] kernel-overflow burst: {args.datagrams} datagrams x "
          f"{args.payload_size} B -> {args.overflow_target_host}:"
          f"{args.overflow_target_port} (sent by collector API)")
    status, overflow, _ = http("POST", base + "/api/demo/kernel-overflow", {
        "target_host": args.overflow_target_host,
        "target_port": args.overflow_target_port,
        "datagrams": args.datagrams,
        "payload_size": args.payload_size,
        "valid_netflow": True,
        "sequence_mode": args.sequence_mode,
        "settle_seconds": 0.8,
    }, timeout=args.timeout)
    if status != 200:
        print(f"ERROR: kernel-overflow failed HTTP {status}: {overflow}", file=sys.stderr)
        return 2
    send = overflow["send"]
    around = overflow["kernel_drops_around_burst"]
    print(f"[demo] sent {send['datagrams_sent']} datagrams "
          f"({send['total_bytes_sent']} bytes) in {send['elapsed_seconds']}s; "
          f"socket drops around burst: {around.get('status')} "
          f"delta={around.get('drops_delta')}")

    # 4) stop the round with no further packets ----------------------------
    status, report, headers = http("POST", base + "/api/observations/stop", {})
    if status != 200:
        print(f"ERROR: stop failed HTTP {status}: {report}", file=sys.stderr)
        return 2
    if report.get("observation_id") != obs_id:
        print(f"ERROR: stopped report id {report.get('observation_id')} != started {obs_id}",
              file=sys.stderr)
        return 2
    print_report(report)

    # 5) duplicate stop must return the original report --------------------
    status, replay, replay_headers = http("POST", base + "/api/observations/stop", {})
    replay_marker = replay_headers.get("x-observation-replayed")
    same_body = json.dumps(replay, sort_keys=True) == json.dumps(report, sort_keys=True)
    print(f"[replay] second stop HTTP {status} header X-Observation-Replayed="
          f"{replay_marker} body_identical={same_body} id={replay.get('observation_id')}")
    if status != 200 or not same_body:
        print("ERROR: duplicate stop did not return the original report", file=sys.stderr)
        return 2

    status, last, _ = http("GET", base + "/api/observations/last")
    if status != 200 or last.get("observation_id") != obs_id:
        print(f"ERROR: GET /api/observations/last mismatch status={status}", file=sys.stderr)
        return 2
    print("[ok] GET /api/observations/last returns the same report")

    delta = report.get("kernel_drops", {}).get("drops_delta")
    if args.require_kernel_delta and not (isinstance(delta, int) and delta > 0):
        print(f"FAIL: required positive kernel drop delta, got {delta!r} "
              f"(status={report.get('kernel_drops', {}).get('status')})")
        return 1
    print("OBSERVATION DEMO COMPLETED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
