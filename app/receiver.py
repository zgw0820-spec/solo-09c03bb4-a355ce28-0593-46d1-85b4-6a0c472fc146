"""Asyncio UDP transport for real NetFlow v9 datagrams."""

from __future__ import annotations

import asyncio
import logging
import socket
from typing import Optional

from .lanes import LaneManager

log = logging.getLogger("netflow.udp")


def create_listener_socket(host: str, port: int, rcvbuf_bytes: int = 0) -> socket.socket:
    """Create and bind the UDP listener socket.

    The socket is created explicitly so callers (and the observation kernel
    sampler) can identify the exact listening socket by its inode and so an
    optional ``SO_RCVBUF`` can be applied before asyncio takes ownership.
    """
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    except OSError:
        pass
    if rcvbuf_bytes and rcvbuf_bytes > 0:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, int(rcvbuf_bytes))
            actual = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
            log.info("UDP listener SO_RCVBUF requested=%s actual=%s",
                     rcvbuf_bytes, actual)
        except OSError as exc:
            log.warning("failed to set SO_RCVBUF=%s: %s", rcvbuf_bytes, exc)
    sock.setblocking(False)
    if family == socket.AF_INET6:
        # Accept both "::" and a literal IPv6 address; a 2-tuple is enough.
        sock.bind((host, int(port)))
    else:
        sock.bind((host, int(port)))
    return sock


class NetFlowUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, manager: LaneManager) -> None:
        self.manager = manager
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:  # type: ignore[override]
        self.transport = transport
        sock = transport.get_extra_info("socket")
        if sock is not None:
            try:
                log.info("NetFlow v9 UDP listener bound on %s", sock.getsockname())
            except OSError:
                log.info("NetFlow v9 UDP listener started")
        else:
            log.info("NetFlow v9 UDP listener started")

    def datagram_received(self, data: bytes, addr) -> None:  # type: ignore[override]
        sender_ip = addr[0] if isinstance(addr, tuple) else str(addr)
        try:
            result = self.manager.ingest_datagram(sender_ip, data)
            if not result.get("ok", True):
                log.debug("rejected datagram from %s: %s", sender_ip, result.get("error"))
        except Exception:  # noqa: BLE001 - a bad datagram must never kill the socket
            log.exception("unexpected ingestion failure from %s", sender_ip)
            self.manager.parse_errors_total += 1

    def error_received(self, exc: Exception) -> None:  # type: ignore[override]
        log.warning("UDP transport error: %s", exc)


async def start_udp(manager: LaneManager, host: str, port: int,
                    rcvbuf_bytes: int = 0):
    loop = asyncio.get_running_loop()
    sock = create_listener_socket(host, port, rcvbuf_bytes)
    transport, _protocol = await loop.create_datagram_endpoint(
        lambda: NetFlowUDPProtocol(manager),
        sock=sock,
    )
    return transport


async def sweep_loop(manager: LaneManager, interval_seconds: float) -> None:
    """Periodically expire gap waits and seal timed-out gaps."""
    while True:
        await asyncio.sleep(max(0.01, interval_seconds))
        try:
            events = manager.tick()
            for ev in events:
                log.warning(
                    "sealed gap lane=%s/%s reason=%s sequences=%s count=%s",
                    ev.get("sender_ip"),
                    ev.get("source_id"),
                    ev.get("reason"),
                    ev.get("sequences"),
                    ev.get("count"),
                )
        except Exception:  # noqa: BLE001
            log.exception("gap sweep failed")
