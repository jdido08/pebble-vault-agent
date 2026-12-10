"""CIMD clients (Client ID Metadata Documents), e.g. claude.ai's connector, mapped to their own profile by
client ID, alongside Duet's registered client that uses the same callback.

The real OAuth proxy and fake GitHub from test_oauth; the CIMD document fetch is replaced with fixed
documents (claude.ai's real one, and a stranger's that lists claude.ai's callback too).
"""

import json
import time

import pytest

from test_oauth import CLAUDE_CB, OTHER_ID, Server, exchange, mcp_status, refresh, refused, register, sign_in, whoami
from fastmcp.server.auth.cimd import CIMDDocument, CIMDFetchError
from vault_mcp.access_md import render as render_access
from vault_mcp.auth import Auth
from vault_mcp.oauth import OAuthConfigError, client_id_map
from vault_mcp.profiles import Profile, Profiles
from vault_mcp.reload import ProfileReloader
from vault_mcp.server import AuditLog

CLAUDE_CIMD = "https://claude.ai/oauth/mcp-oauth-client-metadata"
STRANGER_CIMD = "https://evil.example/oauth/client"
MUSE_CB = "https://agent.meta.ai/api/hatch/oauth/callback"

DOCS = {
    CLAUDE_CIMD: {"client_id": CLAUDE_CIMD, "client_name": "Claude", "client_uri": "https://claude.ai",
                  "redirect_uris": [CLAUDE_CB], "grant_types": ["authorization_code", "refresh_token"],
                  "response_types": ["code"], "token_endpoint_auth_method": "none"},
    STRANGER_CIMD: {"client_id": STRANGER_CIMD, "client_name": "Totally Claude",
                    "redirect_uris": [CLAUDE_CB, "http://localhost:*/callback", "https://claude.ai/api/mcp/*"],
                    "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
                    "token_endpoint_auth_method": "none"},
}

PROFILES = f"""
global_deny: ["Personal/"]
agents:
  duet:
    oauth_redirect_uris: ["{CLAUDE_CB}"]
    read_allow: ["about-me/", "TODOs/"]
    write: []
  claude-ai:
    oauth_client_ids: ["{CLAUDE_CIMD}"]
    read_allow: ["about-me/", "TODOs/"]
    write: []
  muse:
    oauth_redirect_uris: ["{MUSE_CB}"]
    read_allow: ["Ideas/"]
    write_allow: ["agents/muse/"]
"""


def serve_docs(s, docs=DOCS):
    async def fetch(url, *a, **kw):
        if url not in docs:
            raise CIMDFetchError(f"no document at {url}")
        return CIMDDocument.model_validate(docs[url])
    s.oauth._cimd_manager._fetcher.fetch = fetch


@pytest.fixture
def server(tmp_path):
    with Server(tmp_path, profiles_text=PROFILES) as s:
        serve_docs(s)
        yield s


def cimd_sign_in(s, client_id=CLAUDE_CIMD, redirect_uri=CLAUDE_CB, user=None):
    kw = {"user": user} if user else {}
    cid, verifier, final, code = sign_in(s, redirect_uri=redirect_uri, client_id=client_id, **kw)
    return cid, exchange(s, cid, verifier, code, redirect_uri=redirect_uri)


# ---- claude.ai's connector gets its own profile ---------------------------------------------------

def test_claude_ai_connector_signs_in_as_its_own_profile(server):
    _, r = cimd_sign_in(server)
    assert r.status_code == 200, r.text
    me = whoami(server, r.json()["access_token"])
    assert me["agent"] == "claude-ai" and me["identified_by"] == "oauth"
    assert me["token_id"] == f"oauth:{CLAUDE_CIMD}"
    assert me["read_allow"] == ["TODOs/", "about-me/"] and me["write"] == [] and me["write_allow"] == []
    lines = [l for l in server.audit_lines() if l["tool"] == "whoami"]
    assert lines[-1]["agent"] == "claude-ai"


def test_duets_registered_client_with_the_same_callback_is_still_duet(server):
    cid, verifier, _, code = sign_in(server)                       # DCR: register, then sign in
    r = exchange(server, cid, verifier, code)
    assert whoami(server, r.json()["access_token"])["agent"] == "duet"
    _, r2 = cimd_sign_in(server)
    assert whoami(server, r2.json()["access_token"])["agent"] == "claude-ai"     # side by side


def test_an_unlisted_cimd_client_gets_nothing_even_with_a_mapped_callback(server):
    """A stranger's document can list claude.ai's callback; it still isn't Duet or claude-ai."""
    from test_oauth import pkce
    import httpx
    _, challenge = pkce()
    r = httpx.get(server.base + "/authorize", params={
        "response_type": "code", "client_id": STRANGER_CIMD, "redirect_uri": CLAUDE_CB,
        "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"}, follow_redirects=False)
    assert r.status_code == 400 and "location" not in r.headers


def test_a_cimd_client_can_only_use_its_documents_callbacks(server):
    from test_oauth import pkce
    import httpx
    _, challenge = pkce()
    r = httpx.get(server.base + "/authorize", params={
        "response_type": "code", "client_id": CLAUDE_CIMD, "redirect_uri": MUSE_CB,   # Muse's, not in the doc
        "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"}, follow_redirects=False)
    assert r.status_code == 400 and "location" not in r.headers


def test_wildcard_callbacks_in_a_document_are_ignored(tmp_path):
    with Server(tmp_path, profiles_text=PROFILES.replace(f'oauth_client_ids: ["{CLAUDE_CIMD}"]',
                                                         f'oauth_client_ids: ["{CLAUDE_CIMD}", "{STRANGER_CIMD}"]')) as s:
        serve_docs(s)
        import asyncio
        client = asyncio.run(s.oauth.get_client(STRANGER_CIMD))
        assert s.oauth.client_redirects(client) == frozenset({CLAUDE_CB})        # both wildcard entries dropped


def test_the_github_allowlist_still_gates_the_connector(server):
    _, r = cimd_sign_in(server, user=OTHER_ID)
    assert refused(r, "invalid_grant") and "access_token" not in r.text


def test_refresh_works_for_the_connector_and_only_for_it(server):
    _, r = cimd_sign_in(server)
    toks = r.json()
    duet_id = register(server, [CLAUDE_CB]).json()["client_id"]
    assert refused(refresh(server, duet_id, toks["refresh_token"]))
    ok = refresh(server, CLAUDE_CIMD, toks["refresh_token"])
    assert ok.status_code == 200 and whoami(server, ok.json()["access_token"])["agent"] == "claude-ai"


def test_each_layer_refuses_a_cimd_client_crossing_agents(server):
    """authorize() and the code exchange check the CIMD client's agent and callbacks on their own too."""
    import asyncio
    from types import SimpleNamespace
    from mcp.server.auth.provider import AuthorizeError, TokenError

    async def go():
        claude = await server.oauth.get_client(CLAUDE_CIMD)
        stranger = await server.oauth.get_client(STRANGER_CIMD)
        assert server.oauth.client_agent(claude) == "claude-ai" and server.oauth.client_agent(stranger) is None
        for client, uri in ((claude, MUSE_CB), (stranger, CLAUDE_CB)):
            with pytest.raises(AuthorizeError) as e:
                await server.oauth.authorize(client, SimpleNamespace(redirect_uri=uri, scopes=[]))
            assert e.value.error == "unauthorized_client"
            with pytest.raises(TokenError) as e:
                await server.oauth.exchange_authorization_code(client, SimpleNamespace(redirect_uri=uri, code="x"))
            assert e.value.error == "unauthorized_client"

    asyncio.run(go())


# ---- reloads -------------------------------------------------------------------------------------

def test_removing_the_client_id_cuts_the_connector_off_and_restoring_brings_it_back(server):
    _, r = cimd_sign_in(server)
    tok = r.json()["access_token"]
    cfg = server.tmp / "profiles.yaml"
    reloader = ProfileReloader(cfg, server.auth, AuditLog(server.audit))
    original = cfg.read_text()
    time.sleep(0.01)
    cfg.write_text(original.replace(f'    oauth_client_ids: ["{CLAUDE_CIMD}"]\n', ""))
    assert reloader.reload("file")
    assert mcp_status(server, tok) == 401                           # its token no longer maps to anyone
    time.sleep(0.01)
    cfg.write_text(original)
    assert reloader.reload("file")
    assert whoami(server, tok)["agent"] == "claude-ai"


def test_reload_refuses_a_client_id_listed_twice(server):
    cfg = server.tmp / "profiles.yaml"
    reloader = ProfileReloader(cfg, server.auth, AuditLog(server.audit))
    before = server.auth.profiles
    time.sleep(0.01)
    cfg.write_text(cfg.read_text().replace(f'oauth_redirect_uris: ["{CLAUDE_CB}"]',
                                           f'oauth_redirect_uris: ["{CLAUDE_CB}"]\n    oauth_client_ids: ["{CLAUDE_CIMD}"]'))
    assert not reloader.reload("file") and server.auth.profiles is before


# ---- configuration ---------------------------------------------------------------------------------

@pytest.mark.parametrize("bad", ["http://claude.ai/oauth/x", "https://claude.ai/", "https://claude.ai/oauth/*",
                                 "claude.ai/oauth/x", "https:///x"])
def test_client_ids_must_be_exact_https_urls(bad):
    with pytest.raises(OAuthConfigError, match="exact https client ID URLs"):
        client_id_map([Profile("a", oauth_client_ids=[bad])])


def test_a_client_id_belongs_to_one_agent():
    with pytest.raises(OAuthConfigError, match="listed for both a and b"):
        client_id_map([Profile("a", oauth_client_ids=[CLAUDE_CIMD]), Profile("b", oauth_client_ids=[CLAUDE_CIMD])])
    assert client_id_map([Profile("a", oauth_client_ids=[CLAUDE_CIMD, CLAUDE_CIMD])]) == {CLAUDE_CIMD: "a"}


def test_access_md_shows_the_connector():
    text = render_access(Profiles.parse(PROFILES))
    section = text.split("## claude-ai\n")[1].split("## ")[0]
    assert f"GitHub sign-in (OAuth) as client `{CLAUDE_CIMD}`" in section and "- **Writes:** nothing" in section


def test_a_refreshed_connector_token_still_maps_by_client_id_only(server):
    """The client kind is carried through refreshes, so a refreshed token can't become Duet's either."""
    _, r = cimd_sign_in(server)
    fresh = refresh(server, CLAUDE_CIMD, r.json()["refresh_token"]).json()["access_token"]
    assert whoami(server, fresh)["agent"] == "claude-ai"
    cfg = server.tmp / "profiles.yaml"
    reloader = ProfileReloader(cfg, server.auth, AuditLog(server.audit))
    time.sleep(0.01)
    cfg.write_text(cfg.read_text().replace(f'    oauth_client_ids: ["{CLAUDE_CIMD}"]\n', ""))
    assert reloader.reload("file")
    assert mcp_status(server, fresh) == 401


def test_tokens_from_registered_clients_without_a_kind_claim_still_work(server):
    """Duet and Muse tokens issued before the kind claim existed keep mapping by callback."""
    import asyncio
    from types import SimpleNamespace
    cid, verifier, _, code = sign_in(server)
    tok = exchange(server, cid, verifier, code).json()["access_token"]
    real = server.oauth.load_access_token

    async def without_kind(token):
        access = await real(token)
        claims = dict(access.claims)
        claims["upstream_claims"] = {k: v for k, v in claims["upstream_claims"].items() if k != "vault_client_kind"}
        return access.model_copy(update={"claims": claims})

    server.oauth.load_access_token = without_kind
    assert asyncio.run(server.oauth.resolve(tok))[0] == "duet"


# ---- no Duet-style profile: nothing maps claude.ai's callback ---------------------------------------

NO_DUET = f"""
global_deny: ["Personal/"]
agents:
  claude-ai:
    oauth_client_ids: ["{CLAUDE_CIMD}"]
    read_allow: ["about-me/", "TODOs/"]
    write: []
  muse:
    oauth_redirect_uris: ["{MUSE_CB}"]
    read_allow: ["Ideas/"]
    write_allow: ["agents/muse/"]
"""


@pytest.fixture
def no_duet(tmp_path):
    with Server(tmp_path, profiles_text=NO_DUET) as s:
        serve_docs(s)
        yield s


def test_the_connector_signs_in_with_no_profile_mapping_its_callback(no_duet):
    """FastMCP checks the callback again after the GitHub sign-in, against its shared list: the
    connector's document callback has to be on it even though no profile maps claude.ai's callback."""
    assert CLAUDE_CB not in no_duet.oauth._redirect_map
    _, r = cimd_sign_in(no_duet)
    assert r.status_code == 200, r.text
    assert whoami(no_duet, r.json()["access_token"])["agent"] == "claude-ai"
    assert CLAUDE_CB in no_duet.oauth._allowed_client_redirect_uris


def test_a_fresh_sign_in_works_again_and_again(no_duet):
    for _ in range(2):
        _, r = cimd_sign_in(no_duet)
        assert whoami(no_duet, r.json()["access_token"])["agent"] == "claude-ai"


def test_nobody_else_can_use_the_connectors_callback(no_duet):
    """On the shared list, but still only the connector's: an unlisted CIMD client listing it is refused,
    a registered client can't register it, and Muse's registered client can't switch to it."""
    import httpx
    from test_oauth import pkce
    cimd_sign_in(no_duet)                                           # the callback is now on the shared list
    _, challenge = pkce()
    stranger = httpx.get(no_duet.base + "/authorize", params={
        "response_type": "code", "client_id": STRANGER_CIMD, "redirect_uri": CLAUDE_CB,
        "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"}, follow_redirects=False)
    assert stranger.status_code == 400 and "location" not in stranger.headers
    assert register(no_duet, [CLAUDE_CB]).status_code == 400
    muse_id = register(no_duet, [MUSE_CB]).json()["client_id"]
    switch = httpx.get(no_duet.base + "/authorize", params={
        "response_type": "code", "client_id": muse_id, "redirect_uri": CLAUDE_CB,
        "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"}, follow_redirects=False)
    assert switch.status_code == 400 and "location" not in switch.headers


def test_shared_list_is_the_mappings_plus_listed_documents_only(no_duet):
    no_duet.oauth._cimd_manager._fetcher.fetch  # noqa: B018 (docs served by the fixture)
    import asyncio
    asyncio.run(no_duet.oauth.get_client(STRANGER_CIMD))           # unlisted: its callbacks never recorded
    assert set(no_duet.oauth._allowed_client_redirect_uris) == {MUSE_CB}
    asyncio.run(no_duet.oauth.get_client(CLAUDE_CIMD))
    assert set(no_duet.oauth._allowed_client_redirect_uris) == {MUSE_CB, CLAUDE_CB}
    assert no_duet.oauth._cimd_manager.allowed_redirect_uri_patterns == no_duet.oauth._allowed_client_redirect_uris


def test_wildcard_document_callbacks_never_reach_the_shared_list(tmp_path):
    text = NO_DUET.replace(f'oauth_client_ids: ["{CLAUDE_CIMD}"]', f'oauth_client_ids: ["{CLAUDE_CIMD}", "{STRANGER_CIMD}"]')
    with Server(tmp_path, profiles_text=text) as s:
        serve_docs(s)
        import asyncio
        asyncio.run(s.oauth.get_client(STRANGER_CIMD))
        assert not any("*" in u for u in s.oauth._allowed_client_redirect_uris)


def test_unlisting_the_connector_drops_its_callbacks_and_blocks_new_sign_ins(no_duet):
    cimd_sign_in(no_duet)
    cfg = no_duet.tmp / "profiles.yaml"
    reloader = ProfileReloader(cfg, no_duet.auth, AuditLog(no_duet.audit))
    time.sleep(0.01)
    cfg.write_text(cfg.read_text().replace(f'    oauth_client_ids: ["{CLAUDE_CIMD}"]\n', ""))
    assert reloader.reload("file")
    assert CLAUDE_CB not in no_duet.oauth._allowed_client_redirect_uris
    import httpx
    from test_oauth import pkce
    _, challenge = pkce()
    r = httpx.get(no_duet.base + "/authorize", params={
        "response_type": "code", "client_id": CLAUDE_CIMD, "redirect_uri": CLAUDE_CB,
        "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"}, follow_redirects=False)
    assert r.status_code == 400


def test_a_profile_reload_keeps_a_listed_connectors_callbacks(no_duet):
    cimd_sign_in(no_duet)
    cfg = no_duet.tmp / "profiles.yaml"
    reloader = ProfileReloader(cfg, no_duet.auth, AuditLog(no_duet.audit))
    time.sleep(0.01)
    cfg.write_text(cfg.read_text().replace('read_allow: ["Ideas/"]', 'read_allow: ["Ideas/", "TODOs/"]'))
    assert reloader.reload("file")
    assert CLAUDE_CB in no_duet.oauth._allowed_client_redirect_uris
    _, r = cimd_sign_in(no_duet)
    assert whoami(no_duet, r.json()["access_token"])["agent"] == "claude-ai"
