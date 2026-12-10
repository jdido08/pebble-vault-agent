"""Phase 3: OAuth for cloud agents through FastMCP's OAuth proxy, with a fake GitHub.

The real app runs on a local port. GitHub's endpoints (authorize, access_token, /user, /user/repos)
are a fake behind an httpx2 MockTransport, and the "browser" is an httpx client that keeps cookies,
so the whole flow runs: discovery, dynamic client registration, consent, GitHub sign-in, callback,
code exchange with PKCE, MCP calls, and refresh where GitHub issues refresh tokens.
"""

import asyncio
import base64
import hashlib
import json
import re
import secrets
import socket
import threading
import time
from urllib.parse import parse_qs, urlencode, urlparse

import httpx
import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from vault_mcp import tokens as tokfile
from vault_mcp.auth import Auth
from vault_mcp.oauth import (
    OAuthConfigError,
    check_no_loopback_addresses,
    OAuthSettings,
    VaultOAuthProvider,
    looks_like_jwt,
    redirect_map,
    client_id_map,
)
from vault_mcp.profiles import Profiles
from vault_mcp.server import AuditLog, build_app
from vault_mcp.tokens import TokenStore

ALLOWED_ID = 4242            # the owner's numeric GitHub user ID
OTHER_ID = 777
CLAUDE_CB = "https://claude.ai/api/mcp/auth_callback"
GITHUB_CLIENT_ID = "Ov23liTestClient"
GITHUB_SECRET = "test-github-secret"

PROFILES = f"""
global_deny: ["Personal/"]
agents:
  harold:
    tailnet_ips: ["127.0.0.2"]   # stands in for Harold's tailnet address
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


# ---- fake GitHub -------------------------------------------------------------------

class FakeGitHub:
    """Just enough of GitHub: authorize (simulated sign-in), access_token, /user and /user/repos.

    By default it behaves like an OAuth app with "Expire user access tokens" on (GitHub's default):
    8-hour access tokens, rotating refresh tokens that last about 6 months. With expiring=False, the
    setting is off: tokens never expire and come with no refresh token."""

    def __init__(self, expiring: bool = True, access_ttl: int = 28800):
        self.expiring = expiring
        self.access_ttl = access_ttl
        self.refresh_ttl = 15897600             # GitHub's refresh_token_expires_in (about 6 months)
        self.logins = {ALLOWED_ID: "owner", OTHER_ID: "someone-else"}
        self.codes: dict[str, dict] = {}        # code -> {user, challenge, redirect_uri, scope}
        self.access: dict[str, dict] = {}       # access token -> {user, exp, scope}
        self.refresh: dict[str, int] = {}       # refresh token -> user id
        self.token_calls: list[dict] = []
        self.authorize_queries: list[dict] = []
        self.grant_scope = ""                   # what GitHub says it granted ("" = no scopes)

    def sign_in(self, authorize_url: str, user_id: int) -> str:
        """The user signs in at GitHub as `user_id`; returns where GitHub sends the browser back."""
        u = urlparse(authorize_url)
        assert (u.scheme, u.netloc, u.path) == ("https", "github.com", "/login/oauth/authorize")
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        self.authorize_queries.append(q)
        assert q["client_id"] == GITHUB_CLIENT_ID and q["response_type"] == "code"
        assert q["code_challenge_method"] == "S256"
        code = secrets.token_hex(10)
        self.codes[code] = {"user": user_id, "challenge": q["code_challenge"], "redirect_uri": q["redirect_uri"]}
        return q["redirect_uri"] + "?" + urlencode({"code": code, "state": q["state"]})

    def _issue(self, user_id: int) -> dict:
        at = "gho_" + secrets.token_urlsafe(24)
        exp = time.time() + self.access_ttl if self.expiring else float("inf")
        self.access[at] = {"user": user_id, "exp": exp, "scope": self.grant_scope}
        out = {"access_token": at, "token_type": "bearer", "scope": self.grant_scope}
        if self.expiring:
            rt = "ghr_" + secrets.token_urlsafe(24)
            self.refresh[rt] = user_id
            out.update(refresh_token=rt, expires_in=self.access_ttl, refresh_token_expires_in=self.refresh_ttl)
        return out

    def revoke_all(self):
        self.access.clear()
        self.refresh.clear()

    def handle(self, request: httpx2.Request) -> httpx2.Response:
        url = request.url
        if url.host == "github.com" and url.path == "/login/oauth/access_token":
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            self.token_calls.append(form)
            if form["grant_type"] == "authorization_code":
                entry = self.codes.pop(form["code"], None)
                if entry is None or entry["redirect_uri"] != form["redirect_uri"]:
                    return httpx2.Response(200, json={"error": "bad_verification_code"})
                digest = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest())
                if digest.rstrip(b"=").decode() != entry["challenge"]:
                    return httpx2.Response(200, json={"error": "bad_verification_code"})
                return httpx2.Response(200, json=self._issue(entry["user"]))
            if form["grant_type"] == "refresh_token":
                user = self.refresh.pop(form["refresh_token"], None)
                if user is None:
                    return httpx2.Response(400, json={"error": "invalid_grant"})
                return httpx2.Response(200, json=self._issue(user))
            return httpx2.Response(400, json={"error": "unsupported_grant_type"})
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        info = self.access.get(token)
        if info is None or info["exp"] < time.time():
            return httpx2.Response(401, json={"message": "Bad credentials"})
        if url.host == "api.github.com" and url.path == "/user":
            uid = info["user"]
            return httpx2.Response(200, json={"id": uid, "login": self.logins[uid], "name": None, "email": None})
        if url.host == "api.github.com" and url.path == "/user/repos":
            return httpx2.Response(200, json=[], headers={"X-OAuth-Scopes": info["scope"]})
        return httpx2.Response(404)


# ---- server ------------------------------------------------------------------------

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, tmp_path, profiles_text=PROFILES, expiring=True, access_ttl=28800,
                 signing_key="test-signing-key-0123456789", port=None):
        self.tmp = tmp_path
        self.vault = tmp_path / "vault"
        for rel, text in {"about-me/profile.md": "John, Pittsburgh", "TODOs/today.md": "- buy milk",
                          "Ideas/idea.md": "secret idea", "Personal/p.md": "private"}.items():
            (self.vault / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.vault / rel).write_text(text)
        cfg = tmp_path / "profiles.yaml"
        cfg.write_text(profiles_text)
        self.profiles = Profiles.load(cfg)
        self.tokens_path = tmp_path / "tokens.yaml"
        self.audit = tmp_path / "audit.jsonl"
        self.port = port or free_port()  # a fixed port lets a test restart the server at the same URL
        self.base = f"http://127.0.0.1:{self.port}"
        self.github = FakeGitHub(expiring, access_ttl)
        settings = OAuthSettings(public_url=self.base, github_client_id=GITHUB_CLIENT_ID,
                                 github_client_secret=GITHUB_SECRET, allowed_github_id=str(ALLOWED_ID),
                                 state_dir=tmp_path / "oauth", signing_key=signing_key)
        self.oauth = VaultOAuthProvider(settings, redirect_map(self.profiles), client_id_map=client_id_map(self.profiles),
                                        http_transport=httpx2.MockTransport(self.github.handle))
        auth = self.auth = Auth(self.profiles, TokenStore(self.tokens_path), self.oauth)
        app = build_app(self.vault, auth, AuditLog(self.audit), ["127.0.0.1:*"])
        self.srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error"))
        self.thread = threading.Thread(target=self.srv.run, daemon=True)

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

    @property
    def mcp_url(self):
        return self.base + "/mcp"

    def audit_lines(self):
        return [json.loads(l) for l in self.audit.read_text().splitlines()] if self.audit.exists() else []


@pytest.fixture
def server(tmp_path):
    with Server(tmp_path) as s:
        yield s


@pytest.fixture
def no_expiry(tmp_path):
    """The OAuth app with "Expire user access tokens" off: no expiry, no refresh token."""
    with Server(tmp_path, expiring=False) as s:
        yield s


# ---- the client side (what claude.ai does) -----------------------------------------------

def pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def register(s: Server, redirect_uris, name="claude.ai", scope=None) -> httpx.Response:
    body = {"redirect_uris": redirect_uris, "client_name": name, "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]}
    if scope is not None:
        body["scope"] = scope
    return httpx.post(s.base + "/register", json=body)


def sign_in(s: Server, user=ALLOWED_ID, redirect_uri=CLAUDE_CB, client_id=None, scope=None):
    """Full browser flow. Returns (client_id, verifier, final Location, code or None)."""
    if client_id is None:
        r = register(s, [redirect_uri], scope=scope)
        assert r.status_code == 201, r.text
        client_id = r.json()["client_id"]
    verifier, challenge = pkce()
    browser = httpx.Client(follow_redirects=False)
    params = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri,
              "code_challenge": challenge, "code_challenge_method": "S256", "state": "st-123"}
    if scope is not None:
        params["scope"] = scope
    r = browser.get(s.base + "/authorize", params=params)
    assert r.status_code == 302, r.text
    consent = r.headers["location"]
    assert consent.startswith(s.base + "/consent?txn_id=")
    page = browser.get(consent, headers={"Sec-Fetch-Site": "none"})
    assert page.status_code == 200
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    txn = parse_qs(urlparse(consent).query)["txn_id"][0]
    r = browser.post(s.base + "/consent", data={"txn_id": txn, "action": "approve", "csrf_token": csrf})
    assert r.status_code == 302, r.text
    github = r.headers["location"]
    # GitHub is asked for no scopes at all, whatever the client asked for.
    assert not parse_qs(urlparse(github).query, keep_blank_values=True).get("scope", [""])[0]
    callback = s.github.sign_in(github, user)
    assert callback.startswith(s.base + "/auth/callback?")
    r = browser.get(callback)
    assert r.status_code == 302, r.text
    final = r.headers["location"]
    q = parse_qs(urlparse(final).query)
    return client_id, verifier, final, (q.get("code") or [None])[0]


def exchange(s: Server, client_id, verifier, code, redirect_uri=CLAUDE_CB) -> httpx.Response:
    return httpx.post(s.base + "/token", data={
        "grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
        "client_id": client_id, "code_verifier": verifier})


def refresh(s: Server, client_id, refresh_token) -> httpx.Response:
    return httpx.post(s.base + "/token", data={
        "grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": client_id})


def refused(r: httpx.Response, error: str | None = None) -> bool:
    """An OAuth error response (the MCP SDK uses 400 or 401 depending on the step)."""
    if r.status_code not in (400, 401):
        return False
    return error is None or r.json().get("error") == error


def connect(s: Server, token):
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"})
    return Client(streamable_http_client(s.mcp_url, http_client=http))


def data(result):
    return json.loads(result.content[0].text)


def whoami(s: Server, token) -> dict:
    async def go():
        async with connect(s, token) as c:
            return data(await c.call_tool("whoami", {}))
    return asyncio.run(go())


def mcp_status(s: Server, token) -> int:
    return httpx.post(s.mcp_url, json={}, headers={"Authorization": f"Bearer {token}"}).status_code


def signed_in(s: Server):
    client_id, verifier, final, code = sign_in(s)
    r = exchange(s, client_id, verifier, code)
    assert r.status_code == 200, r.text
    return client_id, r.json()


# ---- discovery -------------------------------------------------------------------------

def test_unauthenticated_mcp_points_to_oauth_metadata(server):
    r = httpx.post(server.mcp_url, json={})
    assert r.status_code == 401
    challenge = r.headers["www-authenticate"]
    assert challenge == f'Bearer resource_metadata="{server.base}/.well-known/oauth-protected-resource/mcp"'

    prm = httpx.get(server.base + "/.well-known/oauth-protected-resource/mcp").json()
    assert prm["resource"] == server.mcp_url
    assert [a.rstrip("/") for a in prm["authorization_servers"]] == [server.base]

    meta = httpx.get(server.base + "/.well-known/oauth-authorization-server").json()
    assert meta["registration_endpoint"] == server.base + "/register"
    assert meta["token_endpoint"] == server.base + "/token"
    assert "S256" in meta["code_challenge_methods_supported"]
    assert "refresh_token" in meta["grant_types_supported"]


def test_wrong_token_gets_invalid_token_challenge(server):
    r = httpx.post(server.mcp_url, json={}, headers={"Authorization": "Bearer eyJx.eyJy.zzz"})
    assert r.status_code == 401
    assert r.headers["www-authenticate"].startswith('Bearer error="invalid_token", resource_metadata=')


# ---- the happy path --------------------------------------------------------------------

def test_mocked_oauth_flow_completes_and_duet_profile_applies(server):
    client_id, verifier, final, code = sign_in(server)
    assert final.startswith(CLAUDE_CB + "?")
    q = parse_qs(urlparse(final).query)
    assert q["state"] == ["st-123"] and code
    # GitHub got the proxy's own PKCE verifier and fixed callback, not the client's.
    r = exchange(server, client_id, verifier, code)
    assert r.status_code == 200, r.text
    tok = r.json()
    assert tok["token_type"].lower() == "bearer"
    assert looks_like_jwt(tok["access_token"])
    assert tok["access_token"] not in server.github.access  # vault-mcp's token, not GitHub's

    async def go():
        async with connect(server, tok["access_token"]) as c:
            me = data(await c.call_tool("whoami", {}))
            assert me["agent"] == "duet" and me["identified_by"] == "oauth"
            assert me["token_id"] == f"oauth:{client_id}"
            assert me["read_allow"] == ["TODOs/", "about-me/"] and me["write"] == []

            note = data(await c.call_tool("read_note", {"path": "TODOs/today.md"}))
            assert note["content"] == "- buy milk"
            # Same folder limits as any other way in: outside the allow list looks missing.
            for path in ("Ideas/idea.md", "Personal/p.md"):
                r = await c.call_tool("read_note", {"path": path})
                assert r.is_error and r.content[0].text.endswith(f"No note at '{path}'.")
            hits = data(await c.call_tool("search_notes", {"query": "secret"}))
            assert hits["results"] == []
            w = await c.call_tool("write_note", {"path": "about-me/x.md", "content": "x"})
            assert w.is_error

    asyncio.run(go())
    reads = [l for l in server.audit_lines() if l["tool"] == "read_note"]
    assert {l["agent"] for l in reads} == {"duet"}
    assert all(l["token_id"] == f"oauth:{client_id}" for l in reads)


def test_code_is_single_use_and_needs_the_pkce_verifier(server):
    client_id, verifier, _, code = sign_in(server)
    assert refused(exchange(server, client_id, "wrong-verifier-" + "x" * 40, code), "invalid_grant")
    assert exchange(server, client_id, verifier, code).status_code == 200
    assert refused(exchange(server, client_id, verifier, code), "invalid_grant")


# ---- one GitHub account, by numeric ID ---------------------------------------------------

def test_another_github_account_is_refused(server):
    client_id, verifier, final, code = sign_in(server, user=OTHER_ID)
    r = exchange(server, client_id, verifier, code)
    assert refused(r, "invalid_grant")
    # And the code is spent: the right verifier doesn't help a second time.
    assert refused(exchange(server, client_id, verifier, code))


def test_allowlist_is_by_id_not_username(server):
    # Someone else takes the owner's old username: still refused, because their ID differs.
    server.github.logins[OTHER_ID] = "owner"
    client_id, verifier, _, code = sign_in(server, user=OTHER_ID)
    assert refused(exchange(server, client_id, verifier, code), "invalid_grant")
    # The owner renames their account: still allowed, because the ID is the same.
    server.github.logins[ALLOWED_ID] = "owner-renamed"
    client_id, verifier, _, code = sign_in(server)
    assert exchange(server, client_id, verifier, code).status_code == 200


def test_github_account_is_checked_on_every_request(server):
    _, tok = signed_in(server)
    assert mcp_status(server, tok["access_token"]) != 401
    # John revokes the app's access on GitHub: the vault-mcp token stops working at once.
    server.github.revoke_all()
    assert mcp_status(server, tok["access_token"]) == 401
    assert any(l.get("detail") == "oauth_invalid" for l in server.audit_lines())


def test_token_whose_github_account_changes_is_refused(server):
    _, tok = signed_in(server)
    for info in server.github.access.values():
        info["user"] = OTHER_ID
    assert mcp_status(server, tok["access_token"]) == 401


# ---- no GitHub scopes -------------------------------------------------------------------

def test_github_is_asked_for_no_scopes_even_if_the_client_asks(server):
    # A client that registers and authorizes asking for scopes still works, but nothing is forwarded.
    client_id, verifier, _, code = sign_in(server, scope="repo user")
    assert "scope" not in server.github.authorize_queries[-1]
    r = exchange(server, client_id, verifier, code)
    assert r.status_code == 200, r.text
    assert not r.json().get("scope")
    assert whoami(server, r.json()["access_token"])["agent"] == "duet"


def test_metadata_advertises_no_scopes(server):
    prm = httpx.get(server.base + "/.well-known/oauth-protected-resource/mcp").json()
    assert not prm.get("scopes_supported")
    meta = httpx.get(server.base + "/.well-known/oauth-authorization-server").json()
    assert not meta.get("scopes_supported")


def test_github_token_with_scopes_is_refused(server):
    # If GitHub hands back a token carrying scopes (an earlier, wider grant), it isn't used.
    server.github.grant_scope = "repo,user"
    client_id, verifier, _, code = sign_in(server)
    r = exchange(server, client_id, verifier, code)
    assert refused(r, "invalid_grant")
    assert "scopes" in r.json().get("error_description", "")
    assert refused(exchange(server, client_id, verifier, code))


# ---- clients and redirect URIs ----------------------------------------------------------

@pytest.mark.parametrize("uri", [
    "https://evil.example/callback",
    "https://claude.ai/api/mcp/auth_callback?next=https://evil.example",
    "https://claude.ai/api/mcp/auth_callback/extra",
    "https://claude.ai/api/mcp/auth_callback/",
    "http://claude.ai/api/mcp/auth_callback",
    "https://claude.ai.evil.example/api/mcp/auth_callback",
    "https://user@claude.ai/api/mcp/auth_callback",
    "https://claude.ai:8443/api/mcp/auth_callback",
    "https://claude.ai/api/mcp/AUTH_CALLBACK",
    "http://localhost:6274/oauth/callback",
])
def test_unmapped_redirect_uri_cannot_register(server, uri):
    r = register(server, [uri])
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_redirect_uri"


def test_registration_needs_a_redirect_uri_and_all_must_be_mapped(server):
    assert register(server, [CLAUDE_CB, "https://evil.example/cb"]).status_code == 400


def test_registered_client_cannot_authorize_with_another_redirect_uri(server):
    client_id = register(server, [CLAUDE_CB]).json()["client_id"]
    _, challenge = pkce()
    for uri in ("https://evil.example/cb", CLAUDE_CB + "?x=1"):
        r = httpx.get(server.base + "/authorize", params={
            "response_type": "code", "client_id": client_id, "redirect_uri": uri,
            "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"})
        assert r.status_code == 400, (uri, r.status_code, r.headers.get("location"))
        assert "evil.example" not in r.headers.get("location", "")


def test_unknown_client_id_is_refused(server):
    _, challenge = pkce()
    r = httpx.get(server.base + "/authorize", params={
        "response_type": "code", "client_id": "never-registered", "redirect_uri": CLAUDE_CB,
        "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"})
    assert r.status_code == 400


def test_code_cannot_be_redeemed_with_a_different_redirect_uri(server):
    client_id, verifier, _, code = sign_in(server)
    assert refused(exchange(server, client_id, verifier, code, redirect_uri="https://evil.example/cb"))


def test_client_whose_mapping_is_removed_gets_nothing(tmp_path):
    with Server(tmp_path) as s:
        client_id, tok = signed_in(s)
        assert whoami(s, tok["access_token"])["agent"] == "duet"
        # profiles.yaml no longer maps claude.ai's callback (applied at restart): the same token,
        # and its refresh token, stop working.
        s.oauth._redirect_map.clear()
        assert mcp_status(s, tok["access_token"]) == 401
        assert any(l.get("detail") == "oauth_unmapped" for l in s.audit_lines())
        assert refused(refresh(s, client_id, tok["refresh_token"]))


def test_no_mapping_at_all_means_no_oauth_client_can_register(tmp_path):
    with Server(tmp_path, PROFILES.replace(f'oauth_redirect_uris: ["{CLAUDE_CB}"]', "")) as s:
        assert register(s, [CLAUDE_CB]).status_code == 400


def test_token_for_a_profile_that_was_deleted_is_refused(tmp_path):
    with Server(tmp_path) as s:
        _, tok = signed_in(s)
        s.oauth._redirect_map = {CLAUDE_CB: "ghost"}  # mapped to an agent with no profile
        assert mcp_status(s, tok["access_token"]) == 401
        assert any(l.get("detail") == "unknown_agent" for l in s.audit_lines())


# ---- token lifetimes and refresh ---------------------------------------------------------

def test_without_github_expiry_tokens_last_30_days_with_no_refresh(no_expiry):
    # "Expire user access tokens" off: GitHub's token never expires and has no refresh token, so
    # vault-mcp's token lasts 30 days, then the client signs in again.
    import jwt as pyjwt
    _, tok = signed_in(no_expiry)
    assert not tok.get("refresh_token")
    access = pyjwt.decode(tok["access_token"], options={"verify_signature": False})
    assert 30 * 86400 - 5 <= access["exp"] - access["iat"] <= 30 * 86400 + 5


def test_refresh_works_and_rotates(server):
    s = server
    client_id, tok = signed_in(s)
    r = refresh(s, client_id, tok["refresh_token"])
    assert r.status_code == 200, r.text
    new = r.json()
    assert new["access_token"] != tok["access_token"] and new["refresh_token"] != tok["refresh_token"]
    assert whoami(s, new["access_token"])["agent"] == "duet"
    assert any(c["grant_type"] == "refresh_token" for c in s.github.token_calls)
    # The old refresh token is single-use.
    assert refused(refresh(s, client_id, tok["refresh_token"]))
    # And the new one refreshes again.
    assert refresh(s, client_id, new["refresh_token"]).status_code == 200


def test_refresh_token_is_bound_to_its_client(server):
    _, tok = signed_in(server)
    other = register(server, [CLAUDE_CB]).json()["client_id"]
    assert refused(refresh(server, other, tok["refresh_token"]))


def test_refresh_after_github_token_expires(server):
    s = server
    client_id, tok = signed_in(s)
    for info in s.github.access.values():  # GitHub's access token has expired
        info["exp"] = 0
    assert mcp_status(s, tok["access_token"]) == 401
    r = refresh(s, client_id, tok["refresh_token"])
    assert r.status_code == 200, r.text
    assert whoami(s, r.json()["access_token"])["agent"] == "duet"


def test_refresh_token_is_not_an_access_token(server):
    _, tok = signed_in(server)
    assert mcp_status(server, tok["refresh_token"]) == 401


def _lifetime(jwt_token):
    import jwt as pyjwt
    claims = pyjwt.decode(jwt_token, options={"verify_signature": False})
    return claims["exp"] - claims["iat"]


def test_refresh_lifetime_is_capped_at_90_days(server):
    # GitHub's refresh token lasts about 6 months; vault-mcp's lasts 90 days. Access follows GitHub's 8 hours.
    client_id, tok = signed_in(server)
    assert abs(_lifetime(tok["refresh_token"]) - 90 * 86400) <= 5
    assert abs(_lifetime(tok["access_token"]) - 28800) <= 5
    new = refresh(server, client_id, tok["refresh_token"]).json()
    assert abs(_lifetime(new["refresh_token"]) - 90 * 86400) <= 5


def test_refresh_lifetime_starts_again_on_every_refresh(server):
    # The 90 days count from the latest refresh (taken from GitHub's answer each time), not from the
    # first sign-in, so a client in use stays signed in. Shown with short GitHub lifetimes.
    server.github.refresh_ttl = 100
    client_id, tok = signed_in(server)
    assert abs(_lifetime(tok["refresh_token"]) - 100) <= 2
    server.github.refresh_ttl = 200
    new = refresh(server, client_id, tok["refresh_token"]).json()
    assert abs(_lifetime(new["refresh_token"]) - 200) <= 2


def test_refreshed_github_token_with_scopes_is_refused(server):
    client_id, tok = signed_in(server)
    server.github.grant_scope = "repo"
    assert refused(refresh(server, client_id, tok["refresh_token"]), "invalid_grant")


# ---- existing ways in keep working -----------------------------------------------------

def test_tokens_and_tailnet_address_still_work_with_oauth_on(server):
    token, entry = tokfile.issue(server.tokens_path, "claude-code")
    me = whoami(server, token)
    assert (me["agent"], me["identified_by"], me["token_id"]) == ("claude-code", "token", entry.id)

    async def by_address():
        # No token, from Harold's address (127.0.0.2 here).
        http = httpx2.AsyncClient(transport=httpx2.AsyncHTTPTransport(local_address="127.0.0.2"))
        async with Client(streamable_http_client(server.mcp_url, http_client=http)) as c:
            return data(await c.call_tool("whoami", {}))

    me = asyncio.run(by_address())
    assert (me["agent"], me["identified_by"]) == ("harold", "tailnet_address")
    # A wrong vault token is still refused outright, even from the listed address.
    with httpx.Client(transport=httpx.HTTPTransport(local_address="127.0.0.2")) as h:
        r = h.post(server.mcp_url, json={}, headers={"Authorization": "Bearer vmcp_wrong"})
        assert r.status_code == 401


def test_vault_token_cannot_be_used_at_the_oauth_endpoints(server):
    token, _ = tokfile.issue(server.tokens_path, "claude-code")
    client_id = register(server, [CLAUDE_CB]).json()["client_id"]
    assert refused(refresh(server, client_id, token))


def test_forged_jwt_is_refused(server):
    import jwt as pyjwt
    _, tok = signed_in(server)
    claims = pyjwt.decode(tok["access_token"], options={"verify_signature": False})
    forged = pyjwt.encode(claims, "not-the-signing-key-" + "x" * 32, algorithm="HS256")
    assert mcp_status(server, forged) == 401


def test_jwt_is_refused_when_oauth_is_off(tmp_path):
    auth = Auth(_profiles(tmp_path))
    who = asyncio.run(auth.identify_request("eyJa.eyJb.c", None))
    assert who.reason == "oauth_off"


def _profiles(tmp_path):
    p = tmp_path / "profiles.yaml"
    p.write_text(PROFILES)
    return Profiles.load(p)


# ---- configuration ---------------------------------------------------------------------

BASE_ENV = {
    "VAULT_MCP_PUBLIC_URL": "https://vault.example.com",
    "VAULT_MCP_GITHUB_CLIENT_ID": GITHUB_CLIENT_ID,
    "VAULT_MCP_GITHUB_CLIENT_SECRET": GITHUB_SECRET,
    "VAULT_MCP_OAUTH_ALLOWED_GITHUB_ID": str(ALLOWED_ID),
}


def test_oauth_is_off_without_env():
    assert OAuthSettings.from_env({}) is None


def test_settings_from_env(tmp_path):
    secret = tmp_path / "secret"
    secret.write_text(GITHUB_SECRET + "\n")
    env = {**BASE_ENV, "VAULT_MCP_GITHUB_CLIENT_SECRET": "", "VAULT_MCP_GITHUB_CLIENT_SECRET_FILE": str(secret),
           "VAULT_MCP_OAUTH_STATE_DIR": str(tmp_path / "state")}
    s = OAuthSettings.from_env(env)
    assert (s.public_url, s.github_client_secret, s.allowed_github_id) == (
        "https://vault.example.com", GITHUB_SECRET, str(ALLOWED_ID))
    assert s.state_dir == tmp_path / "state"


@pytest.mark.parametrize("change", [
    {"VAULT_MCP_OAUTH_ALLOWED_GITHUB_ID": ""},                   # no account means nobody, refuse to start
    {"VAULT_MCP_OAUTH_ALLOWED_GITHUB_ID": "owner"},              # a username, not the numeric ID
    {"VAULT_MCP_OAUTH_ALLOWED_GITHUB_ID": "owner@example.com"},  # an email, not the numeric ID
    {"VAULT_MCP_OAUTH_ALLOWED_GITHUB_ID": "4242,777"},
    {"VAULT_MCP_OAUTH_ALLOWED_GITHUB_ID": "-4242"},
    {"VAULT_MCP_OAUTH_ALLOWED_GITHUB_ID": "０４２"},             # non-ASCII digits
    {"VAULT_MCP_GITHUB_CLIENT_SECRET": ""},
    {"VAULT_MCP_GITHUB_CLIENT_ID": ""},
    {"VAULT_MCP_PUBLIC_URL": "http://vault.example.com"},        # https only, except loopback
    {"VAULT_MCP_PUBLIC_URL": "https://vault.example.com/sub"},
])
def test_bad_or_partial_config_refuses_to_start(change):
    with pytest.raises(OAuthConfigError):
        OAuthSettings.from_env({**BASE_ENV, **change})


def test_redirect_uri_mapped_to_two_agents_is_an_error(tmp_path):
    p = tmp_path / "profiles.yaml"
    p.write_text(f"""
agents:
  a: {{oauth_redirect_uris: ["{CLAUDE_CB}"]}}
  b: {{oauth_redirect_uris: ["{CLAUDE_CB}"]}}
""")
    with pytest.raises(OAuthConfigError):
        redirect_map(Profiles.load(p))


def test_wildcard_redirect_uri_is_an_error(tmp_path):
    settings = OAuthSettings.from_env({**BASE_ENV, "VAULT_MCP_OAUTH_STATE_DIR": str(tmp_path)})
    with pytest.raises(OAuthConfigError):
        VaultOAuthProvider(settings, {"https://claude.ai/*": "duet"})


@pytest.mark.parametrize("ip", ["127.0.0.1", "::1", "localhost", "127.0.0.2"])
def test_loopback_tailnet_address_is_refused_with_oauth_on(tmp_path, ip):
    p = tmp_path / "profiles.yaml"
    p.write_text(f'agents:\n  harold: {{tailnet_ips: ["{ip}"], read_allow: ["/"]}}\n')
    with pytest.raises(OAuthConfigError):
        check_no_loopback_addresses(Profiles.load(p))
    p.write_text('agents:\n  harold: {tailnet_ips: ["100.64.0.20"], read_allow: ["/"]}\n')
    check_no_loopback_addresses(Profiles.load(p))


def test_serve_refuses_half_configured_oauth(tmp_path):
    import subprocess, sys, os
    cfg = tmp_path / "profiles.yaml"
    cfg.write_text(PROFILES)
    env = {**os.environ, **BASE_ENV, "VAULT_MCP_OAUTH_ALLOWED_GITHUB_ID": ""}
    r = subprocess.run([sys.executable, "-m", "vault_mcp.server", "serve", "--config", str(cfg),
                        "--vault", str(tmp_path), "--audit", str(tmp_path / "a.jsonl"), "--port", "0"],
                       env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode != 0 and "VAULT_MCP_OAUTH_ALLOWED_GITHUB_ID" in r.stderr


def test_looks_like_jwt():
    assert not looks_like_jwt("vmcp_abc-def_ghi")
    assert not looks_like_jwt("a.b.c")
    assert looks_like_jwt("eyJhbGciOi.eyJzdWIi.sig")
