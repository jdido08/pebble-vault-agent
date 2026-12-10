"""Per-agent tool-call rate limit (phase 4 extras): about 120 calls a minute per agent, on every listener."""

import asyncio
import json
import socket
import threading
import time

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from vault_mcp.profiles import DEFAULT_CALLS_PER_MINUTE, Profile, Profiles, hash_token
from vault_mcp.public import CallLimiter
from vault_mcp.server import AuditLog, build_app


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


# ---- the limiter --------------------------------------------------------------------------

def test_default_is_120_calls_a_minute():
    assert DEFAULT_CALLS_PER_MINUTE == 120
    assert Profiles([Profile("a")]).calls_per_minute(Profile("a")) == 120


def test_a_minutes_worth_then_refused_then_refills():
    clock = Clock()
    calls = CallLimiter(clock)
    assert all(calls.take("harold", 120) == 0 for _ in range(120))
    wait = calls.take("harold", 120)
    assert wait == pytest.approx(0.5)            # one call refills every half second at 120/min
    clock.now += 0.5
    assert calls.take("harold", 120) == 0
    assert calls.take("harold", 120) > 0


def test_refused_calls_use_up_nothing():
    clock = Clock()
    calls = CallLimiter(clock)
    for _ in range(120):
        calls.take("harold", 120)
    for _ in range(50):                           # hammering while limited doesn't push recovery back
        assert calls.take("harold", 120) > 0
    clock.now += 0.5
    assert calls.take("harold", 120) == 0


def test_agents_have_separate_allowances():
    calls = CallLimiter(Clock())
    for _ in range(120):
        calls.take("duet", 120)
    assert calls.take("duet", 120) > 0
    assert calls.take("claude-code", 120) == 0
    assert calls.take("harold", 120) == 0


def test_steady_rate_over_a_minute_is_capped():
    clock = Clock()
    calls = CallLimiter(clock)
    allowed = 0
    for _ in range(6000):                         # try every 10 ms for a minute
        allowed += calls.take("harold", 120) == 0
        clock.now += 0.01
    assert 235 <= allowed <= 242                  # a minute's burst plus a minute's refill


# ---- profiles.yaml ----------------------------------------------------------------------

def load(tmp_path, text):
    p = tmp_path / "profiles.yaml"
    p.write_text(text)
    return Profiles.load(p)


def test_profiles_yaml_default_and_per_agent_override(tmp_path):
    ps = load(tmp_path, """
calls_per_minute: 60
agents:
  harold: {read_allow: ["/"]}
  duet: {read_allow: ["/"], calls_per_minute: 30}
""")
    assert ps.calls_per_minute(ps.get("harold")) == 60
    assert ps.calls_per_minute(ps.get("duet")) == 30


def test_profiles_yaml_without_setting_uses_120(tmp_path):
    ps = load(tmp_path, "agents:\n  harold: {read_allow: ['/']}\n")
    assert ps.calls_per_minute(ps.get("harold")) == 120


@pytest.mark.parametrize("bad", ["0", "-5", "lots", "true", "1.5", "[]"])
def test_bad_values_are_refused_at_load(tmp_path, bad):
    with pytest.raises(ValueError, match="calls_per_minute"):
        load(tmp_path, f"agents:\n  harold: {{calls_per_minute: {bad}}}\n")
    with pytest.raises(ValueError, match="calls_per_minute"):
        load(tmp_path, f"calls_per_minute: {bad}\nagents: {{}}\n")


# ---- end to end over HTTP ------------------------------------------------------------------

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
    profiles = Profiles([
        Profile("harold", hash_token(TOKEN), read=["about-me/**"], calls_per_minute=3),
        Profile("local", None, read=["about-me/**"], tailnet_ips=["127.0.0.1"], calls_per_minute=3),
    ])
    clock = Clock()
    audit = tmp_path / "audit.jsonl"
    port = free_port()
    app = build_app(vault, profiles, AuditLog(audit), ["127.0.0.1:*"], calls=CallLimiter(clock))
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}/mcp", audit, clock
    srv.should_exit = True
    t.join(timeout=5)


def client(url, token=None):
    if token is None:
        return Client(url)
    return Client(streamable_http_client(url, http_client=httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"})))


def test_agent_over_its_limit_is_refused_and_logged_and_others_are_not(server):
    url, audit, clock = server

    async def go():
        async with client(url, TOKEN) as c:
            for _ in range(3):
                r = await c.call_tool("read_note", {"path": "about-me/profile.md"})
                assert not r.is_error
            r = await c.call_tool("read_note", {"path": "about-me/profile.md"})
            assert r.is_error and "Rate limit: harold may make 3 calls a minute" in r.content[0].text
            r = await c.call_tool("whoami", {})        # every tool counts
            assert r.is_error
        async with client(url) as c:                   # "local", by tailnet address: its own allowance
            r = await c.call_tool("whoami", {})
            assert not r.is_error and json.loads(r.content[0].text)["agent"] == "local"
        clock.now += 20                                # a call refills every 20 s at 3/min
        async with client(url, TOKEN) as c:
            assert not (await c.call_tool("whoami", {})).is_error
            assert (await c.call_tool("whoami", {})).is_error

    asyncio.run(go())
    lines = [json.loads(l) for l in audit.read_text().splitlines()]
    limited = [l for l in lines if l["outcome"] == "rate_limited"]
    assert {l["agent"] for l in limited} == {"harold"}
    assert limited[0]["tool"] == "read_note" and limited[0]["detail"] == "3 calls a minute"
    assert sum(l["outcome"] == "ok" and l["agent"] == "harold" for l in lines) == 4


def test_housekeeping_requests_do_not_count(server):
    """Connecting and listing tools many times uses none of the allowance; only tool calls do."""
    url, _, _ = server

    async def go():
        for _ in range(5):
            async with client(url, TOKEN) as c:
                await c.list_tools()
        async with client(url, TOKEN) as c:
            for _ in range(3):
                assert not (await c.call_tool("whoami", {})).is_error

    asyncio.run(go())
