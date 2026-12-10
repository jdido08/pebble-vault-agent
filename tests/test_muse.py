"""Phase 5: Muse connects like Duet, through GitHub sign-in, mapped by its own callback to its own profile.

Muse's callback (https://agent.meta.ai/api/hatch/oauth/callback) is shared by every Meta AI user, so the
callback only decides *which profile* a sign-in gets; the GitHub account allowlist decides *whether* anyone
gets in. Both are tested here with the real OAuth proxy and a fake GitHub.
"""

import asyncio

import pytest

from test_oauth import (
    ALLOWED_ID,
    CLAUDE_CB,
    OTHER_ID,
    Server,
    connect,
    data,
    exchange,
    mcp_status,
    pkce,
    refused,
    register,
    sign_in,
    whoami,
)
from vault_mcp.oauth import OAuthConfigError, redirect_map
from vault_mcp.profiles import Profile

MUSE_CB = "https://agent.meta.ai/api/hatch/oauth/callback"

PROFILES = f"""
global_deny: ["Personal/"]
agents:
  harold:
    tailnet_ips: ["127.0.0.2"]
    read_allow: ["/"]
    write: ["agents/harold/**", "agents/inbox/**"]
  duet:
    oauth_redirect_uris: ["{CLAUDE_CB}"]
    read_allow: ["AGENTS.md", "index.md", "about-me/", "TODOs/", "Ideas/", "agents/inbox/"]
    write: []
  muse:
    oauth_redirect_uris: ["{MUSE_CB}"]
    read_allow: ["index.md", "about-me/", "Ideas/"]
    write: ["agents/muse/**"]
"""


@pytest.fixture
def server(tmp_path):
    with Server(tmp_path, profiles_text=PROFILES) as s:
        for rel, text in {"index.md": "# Vault index", "AGENTS.md": "rules", "agents/inbox/n.md": "for John",
                          "Personal/Health.md": "private", "Personal/x/index.md": "private"}.items():
            (s.vault / rel).parent.mkdir(parents=True, exist_ok=True)
            (s.vault / rel).write_text(text)
        yield s


def signed_in_as(s, redirect_uri, user=ALLOWED_ID):
    client_id, verifier, final, code = sign_in(s, user=user, redirect_uri=redirect_uri)
    assert final.startswith(redirect_uri + "?"), final       # the code goes back to that client's callback
    r = exchange(s, client_id, verifier, code, redirect_uri=redirect_uri)
    return client_id, r


def calls(s, token, *steps):
    async def go():
        async with connect(s, token) as c:
            out = []
            for tool, args in steps:
                r = await c.call_tool(tool, args)
                out.append(("error", r.content[0].text) if r.is_error else ("ok", data(r)))
            return out
    return asyncio.run(go())


# ---- Muse's callback maps to the muse profile, and only to it ---------------------------------

def test_muse_signs_in_as_muse_with_exactly_its_scope(server):
    client_id, r = signed_in_as(server, MUSE_CB)
    assert r.status_code == 200, r.text
    tok = r.json()["access_token"]
    me = whoami(server, tok)
    assert me["agent"] == "muse" and me["identified_by"] == "oauth" and me["token_id"] == f"oauth:{client_id}"
    assert me["read_allow"] == ["Ideas/", "about-me/", "index.md"] and me["write"] == ["agents/muse/**"]
    got = calls(server, tok,
                ("read_note", {"path": "index.md"}),
                ("read_note", {"path": "about-me/profile.md"}),
                ("read_note", {"path": "Ideas/idea.md"}),
                ("read_note", {"path": "TODOs/today.md"}),          # Duet's, not Muse's
                ("read_note", {"path": "AGENTS.md"}),              # Duet's, not Muse's
                ("read_note", {"path": "agents/inbox/n.md"}),      # Duet's, not Muse's
                ("read_note", {"path": "Personal/Health.md"}),     # global deny
                ("write_note", {"path": "agents/muse/hello.md", "content": "hi"}),
                ("write_note", {"path": "agents/inbox/x.md", "content": "x"}),
                ("write_note", {"path": "agents/harold/x.md", "content": "x"}),
                ("write_note", {"path": "index.md", "content": "x"}),
                ("write_note", {"path": "Ideas/x.md", "content": "x"}))
    assert [k for k, _ in got] == ["ok", "ok", "ok", "error", "error", "error", "error",
                                   "ok", "error", "error", "error", "error"]
    assert (server.vault / "agents/muse/hello.md").read_text() == "hi"   # its folder is created on first write
    assert not (server.vault / "agents/inbox/x.md").exists()


def test_muse_and_duet_side_by_side_each_get_their_own_profile(server):
    _, m = signed_in_as(server, MUSE_CB)
    _, d = signed_in_as(server, CLAUDE_CB)
    assert whoami(server, m.json()["access_token"])["agent"] == "muse"
    assert whoami(server, d.json()["access_token"])["agent"] == "duet"
    # Duet still can't write anything, Muse can't read Duet's TODOs/.
    assert calls(server, d.json()["access_token"], ("write_note", {"path": "agents/muse/x.md", "content": "x"}))[0][0] == "error"
    assert calls(server, m.json()["access_token"], ("read_note", {"path": "TODOs/today.md"}))[0][0] == "error"


def test_one_client_cannot_hold_both_callbacks(server):
    r = register(server, [MUSE_CB, CLAUDE_CB])
    assert r.status_code == 400 and "one agent" in r.text


def test_a_muse_client_cannot_switch_to_duets_callback_or_back(server):
    for registered, other in ((MUSE_CB, CLAUDE_CB), (CLAUDE_CB, MUSE_CB)):
        client_id = register(server, [registered]).json()["client_id"]
        _, challenge = pkce()
        r = __import__("httpx").get(server.base + "/authorize", params={
            "response_type": "code", "client_id": client_id, "redirect_uri": other,
            "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"}, follow_redirects=False)
        assert r.status_code == 400                     # refused outright, never redirected to `other`
        assert "location" not in r.headers


def test_a_muse_code_cannot_be_redeemed_as_duet(server):
    client_id, verifier, _, code = sign_in(server, redirect_uri=MUSE_CB)
    assert refused(exchange(server, client_id, verifier, code, redirect_uri=CLAUDE_CB))


@pytest.mark.parametrize("variant", [MUSE_CB + "/", MUSE_CB + "?next=x", MUSE_CB + "#f",
                                     "https://agent.meta.ai/api/hatch/oauth/callback2",
                                     "https://evil.meta.ai/api/hatch/oauth/callback",
                                     "http://agent.meta.ai/api/hatch/oauth/callback"])
def test_near_miss_callbacks_are_refused(server, variant):
    assert register(server, [variant]).status_code == 400


def test_same_url_spelled_differently_still_maps_to_muse(server):
    """Only spellings that are the same URL once parsed (host case, an explicit :443) count as Muse's."""
    for spelling in ("https://AGENT.META.AI/api/hatch/oauth/callback", "https://agent.meta.ai:443/api/hatch/oauth/callback"):
        assert register(server, [spelling]).status_code == 201


def test_each_layer_refuses_another_agents_callback_on_its_own(server):
    """Defence in depth: the code exchange and authorize() also check the client's agent, not just /authorize's
    redirect validation, so a client registered with Muse's callback can't become Duet at any step."""
    from types import SimpleNamespace

    from mcp.server.auth.provider import AuthorizeError, TokenError

    async def go():
        muse_client = await server.oauth.get_client(register(server, [MUSE_CB]).json()["client_id"])
        duet_client = await server.oauth.get_client(register(server, [CLAUDE_CB]).json()["client_id"])
        assert server.oauth.client_agent(muse_client) == "muse" and server.oauth.client_agent(duet_client) == "duet"
        # 1. redirect validation: only the client's own registered URI
        for client, other in ((muse_client, CLAUDE_CB), (duet_client, MUSE_CB)):
            with pytest.raises(Exception):
                client.validate_redirect_uri(__import__("pydantic").AnyUrl(other))
        # 2. authorize()
        params = SimpleNamespace(redirect_uri=CLAUDE_CB, scopes=[])
        with pytest.raises(AuthorizeError) as e:
            await server.oauth.authorize(muse_client, params)
        assert e.value.error == "unauthorized_client"
        # 3. the code exchange
        # (a refusal for this reason, not merely "code not found" for the made-up code)
        for client, uri in ((muse_client, CLAUDE_CB), (duet_client, MUSE_CB)):
            with pytest.raises(TokenError) as e:
                await server.oauth.exchange_authorization_code(client, SimpleNamespace(redirect_uri=uri, code="whatever"))
            assert e.value.error == "unauthorized_client"
        with pytest.raises(TokenError) as e:              # its own callback gets past this check
            await server.oauth.exchange_authorization_code(muse_client, SimpleNamespace(redirect_uri=MUSE_CB, code="whatever"))
        assert e.value.error == "invalid_grant"

    asyncio.run(go())


def test_a_muse_refresh_token_cannot_be_used_by_a_duet_client(server):
    client_id, r = signed_in_as(server, MUSE_CB)
    duet_id = register(server, [CLAUDE_CB]).json()["client_id"]
    from test_oauth import refresh
    assert refused(refresh(server, duet_id, r.json()["refresh_token"]))
    ok = refresh(server, client_id, r.json()["refresh_token"])
    assert ok.status_code == 200 and whoami(server, ok.json()["access_token"])["agent"] == "muse"


@pytest.mark.parametrize("remap", [False, True])
def test_refresh_stops_if_the_clients_callbacks_no_longer_all_belong_to_muse(tmp_path, remap):
    """A client registered with two of Muse's callbacks; John later moves one to Duet. The client is no
    longer purely Muse's, so its Muse refresh token stops working (rather than carrying on as Muse).
    remap=False is the control: same config after the restart, and the refresh works."""
    from test_oauth import refresh
    alt = "https://agent.meta.ai/api/hatch/oauth/callback-alt"
    before = PROFILES.replace(f'oauth_redirect_uris: ["{MUSE_CB}"]', f'oauth_redirect_uris: ["{MUSE_CB}", "{alt}"]')
    after = before.replace(f'oauth_redirect_uris: ["{MUSE_CB}", "{alt}"]', f'oauth_redirect_uris: ["{MUSE_CB}"]') \
                  .replace(f'oauth_redirect_uris: ["{CLAUDE_CB}"]', f'oauth_redirect_uris: ["{CLAUDE_CB}", "{alt}"]')
    with Server(tmp_path, profiles_text=before) as s:
        cid = register(s, [MUSE_CB, alt]).json()["client_id"]
        client_id, verifier, _, code = sign_in(s, redirect_uri=MUSE_CB, client_id=cid)
        tokens = exchange(s, client_id, verifier, code, redirect_uri=MUSE_CB).json()
        assert whoami(s, tokens["access_token"])["agent"] == "muse"
        github_state = dict(s.github.__dict__)
    with Server(tmp_path, profiles_text=after if remap else before, port=s.port) as s:   # restart, same URL
        s.github.__dict__.update(github_state)      # same GitHub (it still knows the upstream tokens)
        r = refresh(s, cid, tokens["refresh_token"])
        if remap:
            assert refused(r, "invalid_grant") and "no longer mapped" in r.text
        else:
            assert r.status_code == 200 and whoami(s, r.json()["access_token"])["agent"] == "muse"


# ---- the GitHub allowlist is the real gate: the callback is shared by every Meta AI user -----------

def test_another_github_account_through_muses_callback_gets_nothing(server):
    client_id, verifier, final, code = sign_in(server, user=OTHER_ID, redirect_uri=MUSE_CB)
    r = exchange(server, client_id, verifier, code, redirect_uri=MUSE_CB)
    assert refused(r, "invalid_grant") and "access_token" not in r.text
    assert refused(exchange(server, client_id, verifier, code, redirect_uri=MUSE_CB))   # and the code is spent


def test_any_meta_ai_user_can_register_but_only_johns_github_account_gets_a_token(server):
    """Registering a client with Muse's callback is open to anyone (it's how Meta AI connects), so it
    proves nothing; each stranger's sign-in still ends at the account check."""
    strangers = [register(server, [MUSE_CB]).json()["client_id"] for _ in range(3)]
    for cid in strangers:
        _, verifier, _, code = sign_in(server, user=OTHER_ID, redirect_uri=MUSE_CB, client_id=cid)
        assert refused(exchange(server, cid, verifier, code, redirect_uri=MUSE_CB))
    assert not any(l.get("agent") == "muse" for l in server.audit_lines())


def test_muse_token_dies_when_github_access_is_revoked(server):
    _, r = signed_in_as(server, MUSE_CB)
    tok = r.json()["access_token"]
    assert mcp_status(server, tok) != 401
    server.github.revoke_all()                       # GitHub > Settings > Applications > vault-mcp > Revoke
    assert mcp_status(server, tok) == 401


def test_muse_calls_show_in_the_audit_log_as_muse(server):
    client_id, r = signed_in_as(server, MUSE_CB)
    calls(server, r.json()["access_token"], ("read_note", {"path": "index.md"}),
          ("read_note", {"path": "Personal/Health.md"}))
    lines = [l for l in server.audit_lines() if l["tool"] == "read_note"]
    assert [(l["agent"], l["path"], l["outcome"]) for l in lines] == [
        ("muse", "index.md", "ok"), ("muse", "Personal/Health.md", "denied")]
    assert all(l["token_id"] == f"oauth:{client_id}" for l in lines)


# ---- the config: one callback, one agent, compared the way it is matched ---------------------------

def test_the_same_callback_spelled_two_ways_for_two_agents_is_refused():
    """Before: this loaded without error and mapped Muse's callback to whichever profile came last."""
    ps = [Profile("muse", oauth_redirect_uris=[MUSE_CB]),
          Profile("duet", oauth_redirect_uris=[CLAUDE_CB, "HTTPS://Agent.Meta.AI/api/hatch/oauth/callback"])]
    with pytest.raises(OAuthConfigError, match="both muse and duet"):
        redirect_map(ps)
    ps = [Profile("muse", oauth_redirect_uris=[MUSE_CB]),
          Profile("duet", oauth_redirect_uris=["https://agent.meta.ai:443/api/hatch/oauth/callback"])]
    with pytest.raises(OAuthConfigError, match="both muse and duet"):
        redirect_map(ps)


def test_listing_a_callback_twice_for_the_same_agent_is_fine():
    m = redirect_map([Profile("muse", oauth_redirect_uris=[MUSE_CB, "https://AGENT.meta.ai/api/hatch/oauth/callback"])])
    assert m == {MUSE_CB: "muse"}


def test_an_invalid_callback_is_a_config_error():
    with pytest.raises(OAuthConfigError, match="isn't a valid URL"):
        redirect_map([Profile("muse", oauth_redirect_uris=["not a url"])])
