"""The health probe's audit label: `X-Vault-MCP-Probe: health` relabels the probe's own refused request as
"health_check" in the audit log, and does nothing else: no way past auth or rate limits, never on the
public listener, never from another address."""

import asyncio
import json
import socket
import sys
import threading
import time

import httpx
import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from test_oauth import signed_in
from test_public import funnel, limited, post_mcp  # noqa: F401 (funnel is a fixture)
from vault_mcp import health
from vault_mcp import server as srvmod
from vault_mcp.profiles import Profile, Profiles, hash_token
from vault_mcp.public import CallLimiter, Rate
from vault_mcp.server import AuditLog, build_app

TOKEN = "t-harold"
PROBE = {health.PROBE_HEADER: health.PROBE_VALUE}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def start(tmp_path, probe_sources, profiles=None):
    vault = tmp_path / "vault"
    (vault / "about-me").mkdir(parents=True, exist_ok=True)
    (vault / "about-me/profile.md").write_text("John Mike, Pittsburgh")
    profiles = profiles or Profiles([Profile("harold", hash_token(TOKEN), read=["about-me/**"], calls_per_minute=2)])
    audit = tmp_path / "audit.jsonl"
    port = free_port()
    app = build_app(vault, profiles, AuditLog(audit), ["127.0.0.1:*"], calls=CallLimiter(Clock()),
                    probe_sources=probe_sources)
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    threading.Thread(target=srv.run, daemon=True).start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    return srv, f"http://127.0.0.1:{port}/mcp", audit


@pytest.fixture
def probe_server(tmp_path):
    """The test client connects from 127.0.0.1, which is listed as the probe's own address."""
    srv, url, audit = start(tmp_path, {"127.0.0.1"})
    yield url, audit
    srv.should_exit = True


def lines(audit):
    return [json.loads(l) for l in audit.read_text().splitlines()] if audit.exists() else []


# ---- the label -----------------------------------------------------------------------------

def test_probe_is_labelled_health_check_and_still_refused(probe_server):
    url, audit = probe_server
    r = httpx.post(url, json={}, headers=PROBE)
    assert r.status_code == 401 and r.json() == {"error": "Missing or unknown token."}
    [line] = lines(audit)
    assert line["outcome"] == "health_check" and line["agent"] == "?" and line["detail"] == "no_credentials"


def test_without_the_header_it_is_plain_unauthenticated(probe_server):
    url, audit = probe_server
    assert httpx.post(url, json={}).status_code == 401
    assert lines(audit)[-1]["outcome"] == "unauthenticated"


@pytest.mark.parametrize("value", ["", "1", "yes", "healthcheck", "health,admin"])
def test_other_header_values_are_ignored(probe_server, value):
    url, audit = probe_server
    assert httpx.post(url, json={}, headers={health.PROBE_HEADER: value}).status_code == 401
    assert lines(audit)[-1]["outcome"] == "unauthenticated"


def test_from_another_address_the_header_is_ignored(tmp_path):
    srv, url, audit = start(tmp_path, {"100.64.0.10"})   # the client here is 127.0.0.1, not listed
    try:
        assert httpx.post(url, json={}, headers=PROBE).status_code == 401
        assert lines(audit)[-1]["outcome"] == "unauthenticated"
    finally:
        srv.should_exit = True


def test_with_no_probe_sources_configured_the_header_is_ignored(tmp_path):
    srv, url, audit = start(tmp_path, frozenset())
    try:
        httpx.post(url, json={}, headers=PROBE)
        assert lines(audit)[-1]["outcome"] == "unauthenticated"
    finally:
        srv.should_exit = True


def test_a_wrong_token_with_the_header_stays_a_failed_sign_in(probe_server):
    url, audit = probe_server
    r = httpx.post(url, json={}, headers={**PROBE, "Authorization": "Bearer vmcp_wrong"})
    assert r.status_code == 401
    assert lines(audit)[-1]["outcome"] == "unauthenticated" and lines(audit)[-1]["detail"] == "unknown"


# ---- no bypass ---------------------------------------------------------------------------------

def test_header_never_reaches_mcp_or_lists_tools(probe_server):
    url, _ = probe_server
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    r = httpx.post(url, json=body, headers={**PROBE, "Accept": "application/json, text/event-stream"})
    assert r.status_code == 401 and "tools" not in r.text


def test_header_does_not_lift_the_call_limit(probe_server):
    """A real agent sending the header gets exactly the same treatment, call limit included."""
    url, audit = probe_server

    async def go():
        http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {TOKEN}", **PROBE})
        async with Client(streamable_http_client(url, http_client=http)) as c:
            results = [await c.call_tool("read_note", {"path": "about-me/profile.md"}) for _ in range(3)]
        return [r.is_error for r in results]

    assert asyncio.run(go()) == [False, False, True]
    assert [l["outcome"] for l in lines(audit) if l["tool"] == "read_note"] == ["ok", "ok", "rate_limited"]
    assert not any(l["outcome"] == "health_check" for l in lines(audit))


def test_header_does_not_change_who_an_agent_is(tmp_path):
    """From an address that identifies an agent, the header changes nothing: same agent, same scope."""
    profiles = Profiles([Profile("local", None, read=["about-me/**"], tailnet_ips=["127.0.0.1"])])
    srv, url, audit = start(tmp_path, {"127.0.0.1"}, profiles)
    try:
        async def go():
            async with Client(streamable_http_client(url, http_client=httpx2.AsyncClient(headers=PROBE))) as c:
                me = json.loads((await c.call_tool("whoami", {})).content[0].text)
                denied = await c.call_tool("read_note", {"path": "Personal/x.md"})
                return me["agent"], denied.is_error
        assert asyncio.run(go()) == ("local", True)
        assert not any(l["outcome"] == "health_check" for l in lines(audit))
    finally:
        srv.should_exit = True


# ---- the public listener ignores it completely -------------------------------------------------

def test_public_listener_ignores_the_header_even_from_a_listed_address(tmp_path, funnel):
    """Funnel's requests arrive from a local address too: listing it must still not let strangers relabel."""
    with limited(tmp_path, funnel, probe_sources={"127.0.0.1"}) as s:
        r = httpx.post(s.mcp_url, json={}, headers=PROBE)
        assert r.status_code == 401
        line = s.audit_lines()[-1]
        assert line["outcome"] == "unauthenticated" and line["via"] == "funnel"


def test_public_rate_limit_applies_with_the_header(tmp_path, funnel):
    with limited(tmp_path, funnel, probe_sources={"127.0.0.1"}, unauthenticated_per_client=Rate(2, 1)) as s:
        codes = [httpx.post(s.mcp_url, json={}, headers={**PROBE, "X-Forwarded-For": "203.0.113.9"}).status_code
                 for _ in range(4)]
        assert codes == [401, 401, 429, 429]
        assert not any(l["outcome"] == "health_check" for l in s.audit_lines())


def test_same_server_tailnet_side_keeps_identity_and_public_side_ignores_header(tmp_path, funnel):
    """In this setup 127.0.0.1 is Harold's tailnet address: on the tailnet listener the header leaves the
    request as Harold (no relabelling, no refusal), and on the public listener it stays a plain refusal."""
    with limited(tmp_path, funnel, probe_sources={"127.0.0.1"}) as s:
        assert httpx.post(s.tailnet + "/mcp", json={}, headers=PROBE).status_code != 401
        assert httpx.post(s.mcp_url, json={}, headers=PROBE).status_code == 401
        outcomes = [l["outcome"] for l in s.audit_lines()]
        assert "health_check" not in outcomes and outcomes[-1] == "unauthenticated"


# ---- wiring -------------------------------------------------------------------------------------

def test_health_probe_sends_the_header(monkeypatch):
    seen = {}

    class R:
        status_code = 401

    monkeypatch.setattr(health.httpx2, "post", lambda url, **kw: seen.update(kw) or R())
    assert health.Probe().http_status("http://100.64.0.10:8765/mcp") == 401
    assert seen["headers"] == {"X-Vault-MCP-Probe": "health"}


def test_serve_lists_only_the_tailnet_listeners_own_address(tmp_path, monkeypatch):
    cfg = tmp_path / "profiles.yaml"
    cfg.write_text("agents: {}\n")
    for var in ("VAULT_MCP_PUBLIC_URL", "VAULT_MCP_GITHUB_CLIENT_ID", "VAULT_MCP_PUBLIC_LISTEN"):
        monkeypatch.delenv(var, raising=False)
    seen = {}
    monkeypatch.setattr(srvmod, "build_app", lambda *a, **kw: seen.update(kw) or object())

    class NoServer:
        def __init__(self, *a, **kw):
            pass

        def run(self):
            pass

    monkeypatch.setattr(srvmod.uvicorn, "Server", NoServer)
    monkeypatch.setattr(srvmod, "start_background", lambda *a, **kw: None)   # no watcher or SIGHUP handler here
    monkeypatch.setattr(sys, "argv", ["vault-mcp", "serve", "--config", str(cfg), "--vault", str(tmp_path),
                                      "--audit", str(tmp_path / "a.jsonl"), "--host", "100.64.0.10"])
    srvmod.main()
    assert seen["probe_sources"] == {"100.64.0.10"}


def test_timer_has_no_redundant_on_active_sec():
    from pathlib import Path

    timer = Path("deploy/vault-mcp-health.timer").read_text()
    settings = [l.split("=")[0] for l in timer.splitlines() if "=" in l and not l.startswith("#")]
    assert "OnActiveSec" not in settings
    assert "OnUnitActiveSec=5min" in timer and "OnBootSec=3min" in timer
