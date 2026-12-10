"""Phase 4: the public listener that Tailscale Funnel forwards to.

The real app runs with both listeners, as the service does: the tailnet one and the public one on
localhost. Requests for https://thinkpad.example.ts.net are routed to the public listener with their
Host header intact, as Funnel does, and GitHub is the fake from test_oauth.
"""

import asyncio
import socket
import threading
import time

import httpx
import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from test_oauth import (
    ALLOWED_ID,
    CLAUDE_CB,
    GITHUB_CLIENT_ID,
    GITHUB_SECRET,
    FakeGitHub,
    data,
    register,
    sign_in,
    signed_in,
)
from vault_mcp import tokens as tokfile
from vault_mcp.auth import Auth
from vault_mcp.oauth import OAuthSettings, VaultOAuthProvider, redirect_map
from vault_mcp.profiles import Profiles
from vault_mcp.public import (
    PublicConfigError,
    PublicSurface,
    Rate,
    RateLimiter,
    RateLimits,
    client_key,
    parse_listen,
    public_listen_from_env,
)
from vault_mcp.server import AuditLog, PublicListener, build_app, uvicorn_config

PUBLIC_HOST = "thinkpad.example.ts.net"
PUBLIC_URL = f"https://{PUBLIC_HOST}"
HAROLD_IP = "100.64.0.20"

PROFILES = f"""
global_deny: ["Personal/"]
agents:
  harold:
    tailnet_ips: ["{HAROLD_IP}", "127.0.0.1"]   # 127.0.0.1 is where Funnel's requests come from
    read_allow: ["/"]
    write: ["agents/harold/**"]
  claude-code:
    read_allow: ["/"]
    write: ["agents/claude-code/**"]
  duet:
    oauth_redirect_uris: ["{CLAUDE_CB}"]
    read_allow: ["about-me/", "TODOs/"]
    write: []
"""


def _socket():
    return socket.create_server(("127.0.0.1", 0))


class PublicServer:
    """vault-mcp with the tailnet listener and the public (Funnel) listener in one process."""

    def __init__(self, tmp_path, limits: RateLimits | None = None, probe_sources=frozenset()):
        self.vault = tmp_path / "vault"
        for rel, text in {"about-me/profile.md": "John, Pittsburgh", "TODOs/today.md": "- buy milk",
                          "Personal/p.md": "private"}.items():
            (self.vault / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.vault / rel).write_text(text)
        cfg = tmp_path / "profiles.yaml"
        cfg.write_text(PROFILES)
        self.profiles = Profiles.load(cfg)
        self.tokens_path = tmp_path / "tokens.yaml"
        self.audit = tmp_path / "audit.jsonl"
        self.github = FakeGitHub()
        settings = OAuthSettings(public_url=PUBLIC_URL, github_client_id=GITHUB_CLIENT_ID,
                                 github_client_secret=GITHUB_SECRET, allowed_github_id=str(ALLOWED_ID),
                                 state_dir=tmp_path / "oauth", signing_key="test-signing-key-0123456789")
        self.oauth = VaultOAuthProvider(settings, redirect_map(self.profiles),
                                        http_transport=httpx2.MockTransport(self.github.handle))
        self.tailnet_sock, self.public_sock = _socket(), _socket()
        self.tailnet_port = self.tailnet_sock.getsockname()[1]
        self.public_port = self.public_sock.getsockname()[1]
        self.public = PublicListener("127.0.0.1", self.public_port, RateLimiter(limits or RateLimits()))
        auth = Auth(self.profiles, tokfile.TokenStore(self.tokens_path), self.oauth)
        hosts = ["127.0.0.1:*", PUBLIC_HOST, f"{PUBLIC_HOST}:*"]
        app = build_app(self.vault, auth, AuditLog(self.audit), hosts, self.public, probe_sources=probe_sources)
        self.srv = uvicorn.Server(uvicorn_config(app))
        self.thread = threading.Thread(
            target=lambda: asyncio.run(self.srv.serve(sockets=[self.tailnet_sock, self.public_sock])), daemon=True)

    # What test_oauth's helpers use: the public URL, so the whole flow goes through Funnel.
    base = PUBLIC_URL
    mcp_url = PUBLIC_URL + "/mcp"

    @property
    def tailnet(self):
        return f"http://127.0.0.1:{self.tailnet_port}"

    def __enter__(self):
        self.thread.start()
        for _ in range(100):
            if self.srv.started:
                break
            time.sleep(0.05)
        return self

    def __exit__(self, *exc):
        self.srv.should_exit = True
        self.thread.join(timeout=5)

    def audit_lines(self):
        import json
        return [json.loads(l) for l in self.audit.read_text().splitlines()] if self.audit.exists() else []


def _to_public(request, port):
    """Funnel: the request for https://<public host>/… arrives on the public listener, Host intact."""
    url = request.url.copy_with(scheme="http", host="127.0.0.1", port=port)
    return url


@pytest.fixture
def funnel(monkeypatch):
    """Send httpx requests for the public host to the running test server's public listener."""
    ports: dict[str, int] = {}
    real = httpx.HTTPTransport.handle_request
    direct = httpx.HTTPTransport()  # never through an HTTP proxy from the environment

    def handle(self, request):
        if request.url.host == PUBLIC_HOST and "port" in ports:
            inner = httpx.Request(request.method, _to_public(request, ports["port"]),
                                  headers=request.headers, content=request.read())
            return real(direct, inner)
        return real(self, request)

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", handle)
    return ports


@pytest.fixture
def server(tmp_path, funnel):
    with PublicServer(tmp_path) as s:
        funnel["port"] = s.public_port
        yield s


def limited(tmp_path, funnel, probe_sources=frozenset(), **limits):
    s = PublicServer(tmp_path, RateLimits(**limits), probe_sources=probe_sources)
    funnel["port"] = s.public_port
    return s


class _FunnelTransport(httpx2.AsyncHTTPTransport):
    def __init__(self, port):
        super().__init__(trust_env=False) if "trust_env" in httpx2.AsyncHTTPTransport.__init__.__code__.co_varnames \
            else super().__init__()
        self.port = port

    async def handle_async_request(self, request):
        if request.url.host == PUBLIC_HOST:
            request = httpx2.Request(request.method, request.url.copy_with(scheme="http", host="127.0.0.1",
                                                                           port=self.port),
                                     headers=request.headers, content=await request.aread())
        return await super().handle_async_request(request)


def whoami_public(s: PublicServer, token) -> dict:
    async def go():
        http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"},
                                  transport=_FunnelTransport(s.public_port))
        async with Client(streamable_http_client(s.mcp_url, http_client=http)) as c:
            return data(await c.call_tool("whoami", {}))
    return asyncio.run(go())


def post_mcp(url, token=None, xff=None, host=None):
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if xff:
        headers["X-Forwarded-For"] = xff
    if host:
        headers["Host"] = host
    return httpx.post(url, json={}, headers=headers)


# ---- the surface ------------------------------------------------------------------------

def test_public_surface_is_exactly_sign_in_and_mcp(server):
    surface = PublicSurface.build(PUBLIC_URL, server.oauth.get_routes("/mcp"), "/mcp")
    assert set(surface.routes) == {
        "/.well-known/oauth-authorization-server", "/.well-known/oauth-protected-resource/mcp",
        "/register", "/authorize", "/consent", "/auth/callback", "/token", "/mcp"}
    assert surface.routes["/mcp"] == {"GET", "POST", "DELETE"}


@pytest.mark.parametrize("path", ["/", "/robots.txt", "/.env", "/mcp/", "/mcp/x", "/docs", "/admin",
                                  "/.well-known/oauth-protected-resource", "/revoke", "/auth/callback/x"])
def test_other_paths_are_not_found(server, path):
    assert httpx.get(PUBLIC_URL + path).status_code == 404
    assert httpx.post(PUBLIC_URL + path).status_code == 404


def test_wrong_method_is_refused(server):
    assert httpx.put(PUBLIC_URL + "/mcp").status_code == 405
    assert httpx.delete(PUBLIC_URL + "/token").status_code == 405
    assert httpx.get(PUBLIC_URL + "/register").status_code == 405


def test_wrong_host_is_not_found(server):
    r = httpx.get(f"http://127.0.0.1:{server.public_port}/.well-known/oauth-authorization-server")
    assert r.status_code == 404
    r = post_mcp(f"http://127.0.0.1:{server.public_port}/mcp", host="evil.example.com")
    assert r.status_code == 404
    assert httpx.get(PUBLIC_URL + "/.well-known/oauth-authorization-server").status_code == 200
    assert httpx.get(f"http://127.0.0.1:{server.public_port}/.well-known/oauth-authorization-server",
                     headers={"Host": PUBLIC_HOST + ":443"}).status_code == 200


def test_discovery_points_at_the_public_url(server):
    r = post_mcp(server.mcp_url)
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == \
        f'Bearer resource_metadata="{PUBLIC_URL}/.well-known/oauth-protected-resource/mcp"'
    meta = httpx.get(PUBLIC_URL + "/.well-known/oauth-authorization-server").json()
    assert meta["authorization_endpoint"] == PUBLIC_URL + "/authorize"


# ---- who gets in -------------------------------------------------------------------------

def test_sign_in_through_funnel_reaches_the_duet_profile(server):
    _, tok = signed_in(server)
    me = whoami_public(server, tok["access_token"])
    assert me["agent"] == "duet" and me["identified_by"] == "oauth"
    assert me["read_allow"] == ["TODOs/", "about-me/"] and me["write"] == []
    line = [l for l in server.audit_lines() if l["tool"] == "whoami"][-1]
    assert line["agent"] == "duet" and line["outcome"] == "ok"


def test_vault_token_is_refused_on_the_public_listener(server):
    token, _ = tokfile.issue(server.tokens_path, "claude-code", "test")
    r = post_mcp(server.mcp_url, token)
    assert r.status_code == 401
    assert server.audit_lines()[-1]["detail"] == "not_public"
    # The same token still works on the tailnet listener.
    r = httpx.post(server.tailnet + "/mcp", json={}, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code != 401


@pytest.mark.parametrize("xff", [None, HAROLD_IP, "127.0.0.1", f"1.2.3.4, {HAROLD_IP}"])
def test_no_one_is_identified_by_address_on_the_public_listener(server, xff):
    # Funnel's connections come from 127.0.0.1, which harold lists here, and a forged
    # X-Forwarded-For can name harold's tailnet address. Neither gets in.
    r = post_mcp(server.mcp_url, xff=xff)
    assert r.status_code == 401
    assert server.audit_lines()[-1]["detail"] == "no_credentials"


def test_tailnet_listener_still_identifies_by_address(server):
    # The tailnet listener is unchanged: a connection from 127.0.0.1 is harold (listed above).
    r = httpx.post(server.tailnet + "/mcp", json={})
    assert r.status_code != 401


def test_audit_records_the_forwarded_client(server):
    post_mcp(server.mcp_url, xff="203.0.113.9")
    line = server.audit_lines()[-1]
    assert line["via"] == "funnel" and line["client"] == "203.0.113.9" and line["outcome"] == "unauthenticated"


# ---- rate limits -------------------------------------------------------------------------

def test_unauthenticated_requests_get_429_past_the_limit(tmp_path, funnel):
    with limited(tmp_path, funnel, unauthenticated_per_client=Rate(3, 1)) as s:
        codes = [post_mcp(s.mcp_url, xff="203.0.113.9").status_code for _ in range(5)]
        assert codes == [401, 401, 401, 429, 429]
        r = post_mcp(s.mcp_url, xff="203.0.113.9")
        assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
        # Another client isn't affected, and the audit log stopped at the limit.
        assert post_mcp(s.mcp_url, xff="198.51.100.7").status_code == 401
        assert len([l for l in s.audit_lines() if l["outcome"] == "unauthenticated"]) == 4


def test_strangers_cannot_use_up_duets_allowance(tmp_path, funnel):
    with limited(tmp_path, funnel, unauthenticated_per_client=Rate(2, 1), unauthenticated_total=Rate(2, 1)) as s:
        _, tok = signed_in(s)
        for _ in range(5):
            post_mcp(s.mcp_url)  # same client key as Duet here: no X-Forwarded-For at all
        assert post_mcp(s.mcp_url).status_code == 429
        assert whoami_public(s, tok["access_token"])["agent"] == "duet"


def test_signed_in_agent_is_limited_per_agent(tmp_path, funnel):
    with limited(tmp_path, funnel, per_agent=Rate(2, 1)) as s:
        _, tok = signed_in(s)
        codes = [post_mcp(s.mcp_url, tok["access_token"]).status_code for _ in range(3)]
        assert codes[:2] != [429, 429] and codes[2] == 429
        assert s.audit_lines()[-1]["outcome"] == "rate_limited" and s.audit_lines()[-1]["agent"] == "duet"


def test_registration_is_tightly_limited(tmp_path, funnel):
    with limited(tmp_path, funnel, register_per_client=Rate(2, 1), register_total=Rate(3, 1)) as s:
        def reg(xff):
            return httpx.post(PUBLIC_URL + "/register", headers={"X-Forwarded-For": xff}, json={
                "redirect_uris": [CLAUDE_CB], "client_name": "x", "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code"], "response_types": ["code"]}).status_code

        assert [reg("203.0.113.9") for _ in range(3)] == [201, 201, 429]
        assert reg("198.51.100.7") == 201          # another client, within the total
        assert reg("192.0.2.1") == 429             # the total is used up


def test_sign_in_routes_are_limited_per_client(tmp_path, funnel):
    with limited(tmp_path, funnel, signin_per_client=Rate(3, 1)) as s:
        url = PUBLIC_URL + "/.well-known/oauth-authorization-server"
        codes = [httpx.get(url, headers={"X-Forwarded-For": "203.0.113.9"}).status_code for _ in range(4)]
        assert codes == [200, 200, 200, 429]
        assert httpx.get(url, headers={"X-Forwarded-For": "198.51.100.7"}).status_code == 200


def test_tailnet_listener_is_not_rate_limited(tmp_path, funnel):
    with limited(tmp_path, funnel, unauthenticated_per_client=Rate(1, 1), unauthenticated_total=Rate(1, 1)) as s:
        codes = [httpx.post(s.tailnet + "/mcp", json={}, headers={"Authorization": "Bearer nope"}).status_code
                 for _ in range(5)]
        assert 429 not in codes


# ---- pieces ---------------------------------------------------------------------------------

def test_rate_limiter_refills():
    now = [0.0]
    lim = RateLimiter(RateLimits(per_agent=Rate(burst=2, per_minute=60)), clock=lambda: now[0])
    assert lim.agent("duet") == 0 and lim.agent("duet") == 0
    assert lim.agent("duet") == pytest.approx(1.0)
    now[0] += 1.0
    assert lim.agent("duet") == 0
    assert lim.agent("harold") == 0  # separate key


def test_rate_limiter_forgets_old_keys():
    from vault_mcp.public import _Buckets
    b = _Buckets(Rate(1, 1), clock=lambda: 0.0, max_keys=3)
    for k in "abcde":
        b.wait(k)
    assert list(b._b) == ["c", "d", "e"]


@pytest.mark.parametrize("headers,peer,key", [
    ({}, "127.0.0.1", "127.0.0.1"),
    ({"x-forwarded-for": "203.0.113.9"}, "127.0.0.1", "203.0.113.9"),
    ({"x-forwarded-for": "6.6.6.6, 203.0.113.9"}, "127.0.0.1", "203.0.113.9"),   # last entry is tailscaled's
    ({"x-forwarded-for": "2001:db8:1:2:3:4:5:6"}, "127.0.0.1", "2001:db8:1:2::/64"),
    ({"x-forwarded-for": "::ffff:203.0.113.9"}, "127.0.0.1", "203.0.113.9"),
    ({"x-forwarded-for": "not-an-ip"}, "127.0.0.1", "unknown"),
])
def test_client_key(headers, peer, key):
    assert client_key(headers, peer) == key


def test_parse_listen():
    assert parse_listen("127.0.0.1:8780") == ("127.0.0.1", 8780)
    assert parse_listen("[::1]:8780") == ("::1", 8780)
    for bad in ["0.0.0.0:8780", "100.64.0.10:8780", "localhost:8780", "127.0.0.1", "127.0.0.1:x",
                "127.0.0.1:70000"]:
        with pytest.raises(PublicConfigError):
            parse_listen(bad)
    assert public_listen_from_env({}) is None
    assert public_listen_from_env({"VAULT_MCP_PUBLIC_LISTEN": "127.0.0.1:8780"}) == ("127.0.0.1", 8780)


def test_public_listener_needs_oauth(tmp_path):
    cfg = tmp_path / "profiles.yaml"
    cfg.write_text(PROFILES)
    with pytest.raises(PublicConfigError):
        build_app(tmp_path, Profiles.load(cfg), AuditLog(tmp_path / "a.jsonl"), ["127.0.0.1:*"],
                  PublicListener("127.0.0.1", 8780))


def test_serve_refuses_public_listener_without_oauth(tmp_path, monkeypatch):
    import sys
    from vault_mcp import server as srv
    cfg = tmp_path / "profiles.yaml"
    cfg.write_text("agents: {}\n")
    for name in ("VAULT_MCP_PUBLIC_URL", "VAULT_MCP_GITHUB_CLIENT_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("VAULT_MCP_PUBLIC_LISTEN", "127.0.0.1:8780")
    monkeypatch.setattr(sys, "argv", ["vault-mcp", "serve", "--config", str(cfg), "--vault", str(tmp_path),
                                      "--audit", str(tmp_path / "a.jsonl")])
    with pytest.raises(SystemExit) as e:
        srv.main()
    assert "needs OAuth on" in str(e.value)


def test_uvicorn_never_trusts_forwarded_headers():
    cfg = uvicorn_config(lambda *a: None)
    cfg.load()
    assert cfg.proxy_headers is False
    assert "ProxyHeadersMiddleware" not in type(cfg.loaded_app).__name__
