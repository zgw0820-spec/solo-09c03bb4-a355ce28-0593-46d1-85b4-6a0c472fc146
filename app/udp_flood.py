"""Local UDP flood used by the kernel-overflow API demo.

The observation feature reads the collector listening socket's cumulative
``sk_drops`` counter.  To make the increment observable on demand (and to
prove the whole diagnostic chain end to end), this module sends a burst of
*real* UDP datagrams at the collector's own port from a worker thread.

Payloads are large (default 60 KiB) so a small receive buffer fills after
only a few datagrams.  By default each datagram is still a structurally
valid NetFlow v9 frame: a v9 header followed by a Template FlowSet whose
body is zero-filled template-withdrawal records, which the codec walks
without raising and without producing lane accounting.  Use
``valid_netflow=False`` to send raw bytes (the receiver counts parse
errors instead).
"""

from __future__ import annotations

import socket
import time
from typing import Any, Dict, Optional

from . import netflow9 as nf

MAX_UDP_PAYLOAD = 65_507


def build_overflow_payload(payload_size: int, *, seq: int, source_id: int) -> bytes:
    """Build a large, parser-valid NetFlow v9 datagram.

    The payload is a 20-byte v9 header plus a Template FlowSet with a
    declared length covering a zero-filled body.  Zero template records
    (template id 0, field count 0) are skipped by the template parser, so
    the datagram is accepted but creates no accounting.
    """
    payload_size = max(20 + 4 + 4, min(int(payload_size), MAX_UDP_PAYLOAD))
    # flowset header (id=0 template, length) + zero body padded to size-20.
    body_len = payload_size - 20 - 4
    body = b"\x00" * body_len
    flowset = b"\x00\x00" + (4 + len(body)).to_bytes(2, "big") + body
    packet = nf.build_packet(seq=seq & 0xFFFFFFFF, source_id=source_id,
                            flowsets=[flowset], count=0)
    # build_packet prepends the 20-byte header; our flowset already has the
    # right total length, so the result is exactly payload_size.
    if len(packet) < payload_size:
        packet = packet + b"\x00" * (payload_size - len(packet))
    return packet[:payload_size]


def flood_udp(
    target_host: str,
    target_port: int,
    *,
    datagrams: int = 2000,
    payload_size: int = 60_000,
    valid_netflow: bool = True,
    source_id: int = 990_000_001,
    sequence_mode: str = "fixed",
    fixed_seq: int = 1,
    socket_send_buffer: int = 1 << 20,
) -> Dict[str, Any]:
    """Send ``datagrams`` large UDP datagrams as fast as possible.

    Runs in the caller's thread (the API invokes it via
    ``asyncio.to_thread``).  Returns exact send statistics.

    ``sequence_mode="fixed"`` (default) stamps every probe datagram with the
    same NetFlow sequence number, so the burst stresses the socket receive
    queue without opening sequence gaps or producing lane seals: received
    copies are duplicates.  ``"incrementing"`` uses seq 1..N and lets the
    collector's gap/seal machinery react to the kernel losses (useful for
    demonstrating the full causal chain).
    """
    datagrams = max(1, min(int(datagrams), 100_000))
    payload_size = max(1, min(int(payload_size), MAX_UDP_PAYLOAD))
    if sequence_mode not in ("fixed", "incrementing"):
        raise ValueError(f"sequence_mode must be 'fixed' or 'incrementing', got {sequence_mode!r}")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, socket_send_buffer)
        except OSError:
            pass
        started = time.monotonic()
        total_bytes = 0
        for i in range(datagrams):
            seq = fixed_seq if sequence_mode == "fixed" else i + 1
            if valid_netflow:
                payload = build_overflow_payload(payload_size, seq=seq,
                                                 source_id=source_id)
            else:
                payload = b"\x00\x09" + b"O" * (payload_size - 2)
            sock.sendto(payload, (target_host, int(target_port)))
            total_bytes += len(payload)
        elapsed = time.monotonic() - started
    finally:
        sock.close()

    return {
        "target": f"{target_host}:{target_port}",
        "datagrams_sent": datagrams,
        "payload_size_bytes": payload_size,
        "total_bytes_sent": total_bytes,
        "valid_netflow_payload": valid_netflow,
        "sequence_mode": sequence_mode,
        "source_id": source_id if valid_netflow else None,
        "elapsed_seconds": round(elapsed, 6),
        "packets_per_second": round(datagrams / elapsed, 1) if elapsed > 0 else None,
    }
