"""A restart must not hang on open client streams.

MCP clients keep a streaming request open for as long as they're connected. uvicorn's default is to wait for
open requests forever on shutdown, so with a client connected a `systemctl restart vault-mcp` took the
service (and Funnel's public route, which then answers Bad Gateway) down until systemd killed it after 90 s.
"""

import asyncio
import socket
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn

from vault_mcp.server import GRACEFUL_SHUTDOWN_SECONDS, uvicorn_config


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def endless_stream(scope, receive, send):
    """Like an MCP client's open event stream: headers, one event, then nothing, forever."""
    if scope["type"] == "lifespan":
        while True:
            msg = await receive()
            if msg["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif msg["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/event-stream")]})
    await send({"type": "http.response.body", "body": b"event: ping\ndata: {}\n\n", "more_body": True})
    await asyncio.Event().wait()


def serve_with_open_stream(**overrides):
    """Start a server, hold one stream open, ask it to stop; return (server, thread, seconds until it stopped or None)."""
    port = free_port()
    srv = uvicorn.Server(uvicorn_config(endless_stream, host="127.0.0.1", port=port, **overrides))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    opened = threading.Event()

    def client():
        try:
            with httpx.stream("GET", f"http://127.0.0.1:{port}/mcp", timeout=None) as r:
                for _ in r.iter_raw():
                    opened.set()
        except httpx.HTTPError:
            pass

    threading.Thread(target=client, daemon=True).start()
    assert opened.wait(5), "the stream never opened"
    start = time.monotonic()
    srv.should_exit = True
    t.join(timeout=GRACEFUL_SHUTDOWN_SECONDS + 5)
    return srv, t, (time.monotonic() - start) if not t.is_alive() else None


def test_stop_with_a_client_connected_finishes_within_the_limit():
    _, _, took = serve_with_open_stream()
    assert took is not None, "the server never stopped"
    assert took <= GRACEFUL_SHUTDOWN_SECONDS + 2


def test_control_without_the_limit_it_hangs():
    """Proves the test above measures the setting: uvicorn's default (no limit) waits on the stream."""
    srv, t, took = serve_with_open_stream(timeout_graceful_shutdown=None)
    try:
        assert took is None
    finally:
        srv.force_exit = True
        t.join(timeout=10)


def test_limit_is_short():
    assert 1 <= GRACEFUL_SHUTDOWN_SECONDS <= 10
    assert uvicorn_config(endless_stream).timeout_graceful_shutdown == GRACEFUL_SHUTDOWN_SECONDS


def test_unit_has_a_stop_backstop_longer_than_the_limit():
    unit = Path("deploy/vault-mcp.service").read_text()
    line = next(l for l in unit.splitlines() if l.startswith("TimeoutStopSec="))
    assert GRACEFUL_SHUTDOWN_SECONDS < int(line.split("=")[1]) <= 30
