"""Online observation rounds for the "missing sequence" triage workflow.

When NetFlow sequence numbers have gaps, the operator first wants to know
whether the collector's UDP receive queue (kernel socket drops) is the
cause.  This module implements a single-slot observation round:

* ``start()`` opens exactly one round and takes the first kernel socket
  counter sample; a second start while a round is active is rejected.
* While the round is active the service records **every** seal episode
  emitted by any lane -- via the LaneManager seal listener -- into the
  round's own ledger.  Because the ledger lives here, resetting or
  deleting lanes mid-round (``POST /api/reset``, ``DELETE ...``) does
  not erase the round's sealing statistics.  Packet reception and lane
  resetting keep working exactly as before.
* ``stop()`` takes the second kernel sample, aggregates per-lane seal
  counts and builds the report.  Ending with zero new packets is allowed.
* Repeating ``stop()`` for the most recently finished round returns the
  stored original report (idempotent replay).

Kernel drop figures come from :mod:`app.kernel_stats` and are always
whole-listening-socket totals with an explicit ``ok`` / ``unknown``
status; sealing statistics are produced independently and are always
present in the report.
"""

from __future__ import annotations

import logging
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from .kernel_stats import KernelSample, build_kernel_report, read_socket_drops
from .lanes import LaneManager

log = logging.getLogger("netflow.observation")

SocketProvider = Callable[[], Optional[Any]]
Sampler = Callable[[Optional[Any], Optional[float]], KernelSample]


class ObservationError(RuntimeError):
    """Base class for observation state-machine errors."""


class ObservationAlreadyActive(ObservationError):
    def __init__(self, active: "ObservationSession") -> None:
        self.active = active
        super().__init__(
            f"observation round {active.id} is already active; stop it before starting another"
        )


class ObservationNotActive(ObservationError):
    pass


def _iso_utc(wall: float) -> str:
    return datetime.fromtimestamp(wall, tz=timezone.utc).isoformat()


@dataclass
class ObservationSession:
    id: str
    note: Optional[str]
    started_wall: float
    started_mono: float
    start_sample: KernelSample
    seal_records: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def started_iso(self) -> str:
        return _iso_utc(self.started_wall)

    def active_view(self, *, now_wall: float, now_mono: float) -> Dict[str, Any]:
        lanes = aggregate_seal_records(self.seal_records)
        return {
            "active": True,
            "observation_id": self.id,
            "note": self.note,
            "started_at": self.started_iso,
            "started_at_unix": self.started_wall,
            "started_at_mono": self.started_mono,
            "elapsed_seconds": round(max(0.0, now_mono - self.started_mono), 6),
            "kernel_start": self.start_sample.to_dict(),
            "sealing": lanes["totals"],
            "lanes": lanes["lanes"],
        }


def aggregate_seal_records(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Group captured seal episodes by lane key."""
    agg: Dict[Tuple[str, int], Dict[str, Any]] = {}
    order: List[Tuple[str, int]] = []
    for rec in records:
        key = (rec["sender_ip"], int(rec["source_id"]))
        bucket = agg.get(key)
        if bucket is None:
            bucket = {
                "sender_ip": rec["sender_ip"],
                "source_id": int(rec["source_id"]),
                "seal_episodes": 0,
                "sealed_sequences": 0,
                "reasons": {},
                "sealed_sequence_numbers": [],
                "_seq_set": set(),
                "first_seal_at": rec.get("iso_at"),
                "last_seal_at": rec.get("iso_at"),
            }
            agg[key] = bucket
            order.append(key)
        bucket["seal_episodes"] += 1
        bucket["sealed_sequences"] += int(rec.get("count") or 0)
        reason = str(rec.get("reason") or "unknown")
        bucket["reasons"][reason] = bucket["reasons"].get(reason, 0) + 1
        for seq in rec.get("sequences") or []:
            if seq not in bucket["_seq_set"]:
                bucket["_seq_set"].add(seq)
                bucket["sealed_sequence_numbers"].append(int(seq))
        bucket["last_seal_at"] = rec.get("iso_at")

    lanes: List[Dict[str, Any]] = []
    totals_episodes = 0
    totals_sequences = 0
    for key in order:
        bucket = agg[key]
        totals_episodes += bucket["seal_episodes"]
        totals_sequences += bucket["sealed_sequences"]
        seq_numbers = sorted(bucket.pop("_seq_set"))
        lanes.append({
            "sender_ip": bucket["sender_ip"],
            "source_id": bucket["source_id"],
            "lane_key": f"{bucket['sender_ip']}:{bucket['source_id']}",
            "new_seal_episodes": bucket["seal_episodes"],
            "new_sealed_sequences": bucket["sealed_sequences"],
            "seal_reasons": bucket["reasons"],
            "sealed_sequence_numbers": sorted(bucket["sealed_sequence_numbers"]),
            "first_seal_at": bucket["first_seal_at"],
            "last_seal_at": bucket["last_seal_at"],
        })
    lanes.sort(key=lambda d: (d["sender_ip"], d["source_id"]))
    return {
        "totals": {
            "seal_episodes": totals_episodes,
            "sealed_sequences": totals_sequences,
            "lanes_with_seals": len(lanes),
        },
        "lanes": lanes,
    }


class ObservationService:
    """Single-slot observation state machine owned by the FastAPI app."""

    def __init__(
        self,
        manager: LaneManager,
        *,
        socket_provider: SocketProvider = lambda: None,
        sampler: Sampler = read_socket_drops,
        wall_clock: Callable[[], float] = time.time,
        mono_clock: Callable[[], float] = time.monotonic,
        history_size: int = 50,
    ) -> None:
        self.manager = manager
        self._socket_provider = socket_provider
        self._sampler = sampler
        self._wall = wall_clock
        self._mono = mono_clock
        self.active: Optional[ObservationSession] = None
        self.last_report: Optional[Dict[str, Any]] = None
        self.history: Deque[Dict[str, Any]] = deque(maxlen=history_size)
        manager.add_seal_listener(self._on_seal)

    # ------------------------------------------------------------------
    # seal ledger
    # ------------------------------------------------------------------
    def _on_seal(self, key: Tuple[str, int], event: Dict[str, Any]) -> None:
        session = self.active
        if session is None:
            return
        wall = self._wall()
        session.seal_records.append({
            "wall_at_unix": wall,
            "iso_at": _iso_utc(wall),
            "mono_at": self._mono(),
            "sender_ip": key[0],
            "source_id": key[1],
            "reason": event.get("reason"),
            "sequences": list(event.get("sequences") or []),
            "count": int(event.get("count") or 0),
            "boundary": event.get("boundary"),
            "lane_clock_at": event.get("at"),
        })

    # ------------------------------------------------------------------
    # round control
    # ------------------------------------------------------------------
    def start(self, note: Optional[str] = None) -> ObservationSession:
        if self.active is not None:
            raise ObservationAlreadyActive(self.active)
        wall = self._wall()
        mono = self._mono()
        sock = self._socket_provider()
        start_sample = self._sampler(sock, now=wall)
        session = ObservationSession(
            id="obs_" + uuid.uuid4().hex[:16],
            note=note,
            started_wall=wall,
            started_mono=mono,
            start_sample=start_sample,
        )
        self.active = session
        log.info("observation round %s started at %s", session.id, session.started_iso)
        return session

    def active_view(self) -> Optional[Dict[str, Any]]:
        if self.active is None:
            return None
        return self.active.active_view(now_wall=self._wall(), now_mono=self._mono())

    def stop(self) -> Tuple[Dict[str, Any], bool]:
        """End the active round, or replay the last finished report.

        Returns ``(report, replayed)``.
        """
        session = self.active
        if session is None:
            if self.last_report is not None:
                log.info("observation stop replayed for last round %s",
                         self.last_report.get("observation_id"))
                return self.last_report, True
            raise ObservationNotActive("no observation round has been started")

        wall = self._wall()
        mono = self._mono()
        sock = self._socket_provider()
        end_sample = self._sampler(sock, now=wall)

        sealing = aggregate_seal_records(session.seal_records)
        kernel = build_kernel_report(session.start_sample, end_sample)

        report = {
            "observation_id": session.id,
            "status": "completed",
            "note": session.note,
            "started_at": session.started_iso,
            "started_at_unix": session.started_wall,
            "ended_at": _iso_utc(wall),
            "ended_at_unix": wall,
            "duration_seconds": round(max(0.0, mono - session.started_mono), 6),
            "sampling_moments": {
                "start": {
                    "wall_iso": session.started_iso,
                    "unix": session.started_wall,
                    "monotonic": session.started_mono,
                    "kernel_sample": session.start_sample.to_dict(),
                },
                "end": {
                    "wall_iso": _iso_utc(wall),
                    "unix": wall,
                    "monotonic": mono,
                    "kernel_sample": end_sample.to_dict(),
                },
            },
            "sealing": {
                "explanation": (
                    "New seal episodes per lane captured during this round. "
                    "The ledger is owned by the observation service, so lane "
                    "reset/deletion during the round does not remove them."
                ),
                **sealing,
                "events": list(session.seal_records),
            },
            "kernel_drops": kernel,
            "kernel_scope_note": (
                "Kernel figure is the increment of the cumulative sk_drops "
                "total of the single UDP listening socket only."
            ),
        }

        self.active = None
        self.last_report = report
        self.history.append(report)
        log.info(
            "observation round %s finished: seals=%s sealed_seqs=%s kernel=%s delta=%s",
            session.id,
            sealing["totals"]["seal_episodes"],
            sealing["totals"]["sealed_sequences"],
            kernel.get("status"),
            kernel.get("drops_delta"),
        )
        return report, False
