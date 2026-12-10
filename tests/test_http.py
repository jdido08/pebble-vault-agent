"""End to end: run the real HTTP app and talk to it with the MCP client."""

import asyncio
import json
import socket
import threading
import time

import httpx
import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from vault_mcp.profiles import Profile, Profiles, hash_token
from vault_mcp.server import AuditLog, build_app

TOKEN = "t-harold"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def server(tmp_path):
    vault = tmp_path / "vault"
    (vault / "about-me").mkdir(parents=True)
    (vault / "about-me/profile.md").write_text("John Mike, Pittsburgh")
    (vault / "Personal").mkdir()
    (vault / "Personal/private.md").write_text("private")
    profiles = Profiles([
        Profile("harold", hash_token(TOKEN), read=["about-me/**"], write=["agents/harold/**"]),
        Profile("local", None, read=["about-me/**"], tailnet_ips=["127.0.0.1"]),
    ])
    audit_path = tmp_path / "audit.jsonl"
    port = free_port()
    app = build_app(vault, profiles, AuditLog(audit_path), ["127.0.0.1:*"])
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}/mcp", vault, audit_path
    srv.should_exit = True
    t.join(timeout=5)


def client(url, token):
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"})
    return Client(streamable_http_client(url, http_client=http))


def data(result):
    return json.loads(result.content[0].text)


def test_unauthenticated_requests_are_refused(server):
    url, _, audit = server
    r = httpx.post(url, json={}, headers={"Authorization": "Bearer wrong"})
    assert r.status_code == 401
    assert "unauthenticated" in audit.read_text()


def test_tools_over_http(server):
    url, vault, audit = server

    async def go():
        async with client(url, TOKEN) as c:
            names = {t.name for t in (await c.list_tools()).tools}
            assert names == {"whoami", "read_note", "list_folder", "search_notes", "recent_changes", "write_note",
                             "create_note", "append_note", "edit_note", "delete_note", "recent_deletes", "move_note", "recent_moves",
                     "my_recent_calls",
                             "admin_read_log"}

            me = data(await c.call_tool("whoami", {}))
            assert me["agent"] == "harold" and me["identified_by"] == "token"
            assert me["read_allow"] == ["about-me/**"] and me["write"] == ["agents/harold/**"]

            note = data(await c.call_tool("read_note", {"path": "about-me/profile.md"}))
            assert note["content"] == "John Mike, Pittsburgh"

            denied = await c.call_tool("read_note", {"path": "Personal/private.md"})
            missing = await c.call_tool("read_note", {"path": "about-me/nothing.md"})
            assert denied.is_error and missing.is_error
            assert denied.content[0].text.endswith("No note at 'Personal/private.md'.")
            # Same wording, so an agent can't tell a denied note from a missing one.
            assert denied.content[0].text.replace("Personal/private", "X") == missing.content[0].text.replace(
                "about-me/nothing", "X")

            hits = data(await c.call_tool("search_notes", {"query": "private"}))
            assert hits["results"] == []

            w = data(await c.call_tool("write_note", {"path": "agents/harold/hello.md", "content": "hi"}))
            assert w["created"] is True

    asyncio.run(go())
    assert (vault / "agents/harold/hello.md").read_text() == "hi"
    lines = [json.loads(l) for l in audit.read_text().splitlines()]
    assert {"agent": "harold", "tool": "read_note", "path": "Personal/private.md", "outcome": "denied"}.items() <= next(
        l for l in lines if l.get("path") == "Personal/private.md"
    ).items()


def test_tailnet_ip_identifies_agent_without_token(server):
    url, _, audit = server

    async def go():
        async with Client(url) as c:  # no Authorization header at all
            note = data(await c.call_tool("read_note", {"path": "about-me/profile.md"}))
            assert note["content"] == "John Mike, Pittsburgh"
            w = await c.call_tool("write_note", {"path": "agents/harold/x.md", "content": "x"})
            assert w.is_error  # "local" has no write access

    asyncio.run(go())
    assert '"agent": "local"' in audit.read_text()
