"""Linux per-listening-socket UDP kernel drop counters.

The Linux kernel keeps a cumulative ``sk_drops`` counter for every socket
and exposes it as the *last* column of ``/proc/net/udp`` (IPv4) and
``/proc/net/udp6`` (IPv6).  This is a whole-socket total: it counts
datagrams the kernel could not queue to that socket's receive buffer
(e.g. ``RcvbufErrors``) and **cannot** be split per NetFlow lane.

An observation reads the counter twice -- once when the round starts and
once when it ends -- and reports the increment.  The two rows must refer
to the same socket (matched by the socket inode); if either reading is
missing or the inode changed between reads (listener recreated), the
kernel-drop figure is reported as ``unknown`` rather than guessing.
"""

from __future__ import annotations

import os
import socket
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, Optional

PROC_BY_FAMILY = {
    socket.AF_INET: "/proc/net/udp",
    socket.AF_INET6: "/proc/net/udp6",
}

#: Human-readable scope note carried by every kernel report.
SCOPE_NOTE = (
    "Linux sk_drops cumulative total for the single UDP listening socket "
    "(last column of /proc/net/udp[6]); whole-socket only, no per-lane "
    "attribution."
)


@dataclass
class KernelSample:
    """One reading of the listener socket's kernel counters."""

    available: bool
    sampled_at_unix: float
    drops_total: Optional[int] = None
    inode: Optional[int] = None
    family: Optional[str] = None
    local_address: Optional[str] = None
    proc_local: Optional[str] = None
    queue_token: Optional[str] = None
    proc_path: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _decode_proc_local(token: str, family: int) -> Optional[str]:
    """Decode a ``/proc/net/udp`` local_address token like ``0100007F:260F``."""
    try:
        ip_hex, port_hex = token.split(":", 1)
        port = int(port_hex, 16)
        if family == socket.AF_INET:
            raw = bytes.fromhex(ip_hex)
            # The kernel prints the big-endian saddr as a native u32; on
            # little-endian hosts the hex bytes are therefore reversed.
            if len(raw) == 4:
                try:
                    import struct

                    raw = struct.pack("<I" if sys_is_le() else ">I", int(ip_hex, 16))
                except Exception:  # noqa: BLE001
                    pass
            host = socket.inet_ntop(socket.AF_INET, raw)
            return f"{host}:{port}"
        if family == socket.AF_INET6 and len(ip_hex) == 32:
            import struct

            words = [int(ip_hex[i:i + 8], 16) for i in range(0, 32, 8)]
            if sys_is_le():
                raw = b"".join(struct.pack("<I", w) for w in words)
            else:
                raw = b"".join(struct.pack(">I", w) for w in words)
            host = socket.inet_ntop(socket.AF_INET6, raw)
            return f"[{host}]:{port}"
    except (ValueError, OSError):
        return None
    return None


def sys_is_le() -> bool:
    import sys

    return sys.byteorder == "little"


def parse_proc_udp_row(text_line: str, inode: int) -> Optional[Dict[str, Any]]:
    """Return the parsed ``/proc/net/udp`` row whose inode matches.

    Data rows are whitespace split into 13 tokens because the header labels
    ``tx_queue rx_queue`` correspond to one merged ``tx:rx`` token::

        sl local rem st tx:rx tr:tm retr uid timeout inode ref pointer drops
    """
    parts = text_line.split()
    if len(parts) < 13:
        return None
    if parts[9] != str(inode):
        return None
    try:
        drops = int(parts[-1])
    except ValueError:
        return None
    return {
        "inode": int(parts[9]),
        "local_token": parts[1],
        "queue_token": parts[4],
        "ref": parts[10],
        "pointer": parts[11],
        "drops": drops,
    }


def read_socket_drops(sock: Optional[socket.socket], *,
                      now: Optional[float] = None) -> KernelSample:
    """Read the cumulative kernel drop counter for ``sock``.

    Any failure (no socket, ``/proc`` unavailable, row not found, malformed
    row) yields an unavailable sample with an ``error`` reason; callers turn
    that into an ``unknown`` kernel-drop verdict.
    """
    ts = time.time() if now is None else now
    if sock is None:
        return KernelSample(
            available=False, sampled_at_unix=ts,
            error="udp_listening_socket_not_available",
        )
    try:
        inode = os.fstat(sock.fileno()).st_ino
    except OSError as exc:
        return KernelSample(
            available=False, sampled_at_unix=ts,
            error=f"cannot_stat_udp_socket: {exc}",
        )

    family = getattr(sock, "family", socket.AF_INET)
    family_name = "AF_INET6" if family == socket.AF_INET6 else "AF_INET"
    try:
        local_address = f"{sock.getsockname()[0]}:{sock.getsockname()[1]}"
    except OSError:
        local_address = None

    proc_path = PROC_BY_FAMILY.get(family, "/proc/net/udp")
    try:
        with open(proc_path, "r", encoding="ascii") as fh:
            rows = fh.read().splitlines()
    except OSError as exc:
        return KernelSample(
            available=False, sampled_at_unix=ts, inode=inode,
            family=family_name, local_address=local_address,
            proc_path=proc_path, error=f"cannot_read_{proc_path}: {exc}",
        )

    for line in rows[1:]:  # skip the header line
        row = parse_proc_udp_row(line, inode)
        if row is not None:
            decoded_local = _decode_proc_local(row["local_token"], family)
            return KernelSample(
                available=True,
                sampled_at_unix=ts,
                drops_total=row["drops"],
                inode=row["inode"],
                family=family_name,
                local_address=local_address or decoded_local,
                proc_local=row["local_token"],
                queue_token=row["queue_token"],
                proc_path=proc_path,
            )

    return KernelSample(
        available=False, sampled_at_unix=ts, inode=inode,
        family=family_name, local_address=local_address,
        proc_path=proc_path,
        error=f"no_{proc_path}_row_for_socket_inode_{inode}",
    )


def build_kernel_report(start: KernelSample, end: KernelSample) -> Dict[str, Any]:
    """Compare two samples and produce the report's ``kernel_drops`` block."""
    base: Dict[str, Any] = {
        "scope": SCOPE_NOTE,
        "start_sample": start.to_dict(),
        "end_sample": end.to_dict(),
    }

    if not start.available:
        base.update({
            "status": "unknown",
            "reason": f"start_reading_missing:{start.error or 'unknown'}",
            "drops_delta": None,
        })
        return base
    if not end.available:
        base.update({
            "status": "unknown",
            "reason": f"end_reading_missing:{end.error or 'unknown'}",
            "drops_delta": None,
        })
        return base

    socket_identity = {
        "family": start.family,
        "local_address": start.local_address,
        "inode": start.inode,
        "proc_path": start.proc_path,
    }
    base["socket"] = socket_identity

    if start.inode != end.inode:
        base.update({
            "status": "unknown",
            "reason": "different_listening_socket_between_samples",
            "drops_delta": None,
            "start_socket": {"inode": start.inode, "local_address": start.local_address},
            "end_socket": {"inode": end.inode, "local_address": end.local_address},
        })
        return base

    delta = (end.drops_total or 0) - (start.drops_total or 0)
    if delta < 0:
        # Same inode but the cumulative counter went backwards: something
        # unusual (counter reset/namespace change). Do not fabricate a delta.
        base.update({
            "status": "unknown",
            "reason": "drop_counter_decreased_on_same_socket",
            "drops_delta": None,
            "start_drops_total": start.drops_total,
            "end_drops_total": end.drops_total,
        })
        return base

    base.update({
        "status": "ok",
        "reason": None,
        "start_drops_total": start.drops_total,
        "end_drops_total": end.drops_total,
        "drops_delta": delta,
    })
    return base
