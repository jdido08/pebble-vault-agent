"""global_deny_read_exempt: one profile may READ a global_deny folder (e.g. Personal/); writes stay blocked and
every other profile is unaffected. global_deny itself (and the file-permission side) doesn't change."""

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

from vault_mcp.access_md import render as render_access
from vault_mcp.auth import Auth
from vault_mcp.guide import render as render_guide
from vault_mcp.profiles import Profiles, hash_token
from vault_mcp.reload import ProfileReloader
from vault_mcp.server import AuditLog, build_app, read_only_paths
from vault_mcp.vault import NotFound, Vault, WriteDenied

PROFILES = f"""
global_deny: ["Personal/"]
agents:
  claude-ai:
    token_sha256: {hash_token("t-ai")}
    read_allow: all
    write_allow: all
    write_deny: ["about-me/"]
    global_deny_read_exempt: ["Personal/"]
    write: []
  claude-code:
    token_sha256: {hash_token("t-cc")}
    read_allow: all
    write_allow: ["agents/claude-code/"]
  muse:
    token_sha256: {hash_token("t-muse")}
    read_allow: ["Ideas/"]
    write_allow: ["agents/muse/"]
"""


@pytest.fixture
def ps():
    return Profiles.parse(PROFILES)


@pytest.fixture
def vault(tmp_path):
    root = tmp_path / "v"
    for rel, text in {"Personal/Taxes/2025.md": "taxes needle\n", "Personal/Annual Reviews/r.md": "review\n",
                      "Ideas/i.md": "idea\n", "agents/claude-code/n.md": "cc\n", ".git/config": "x",
                      ".obsidian/app.json": "{}"}.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return root


# ---- the rules -------------------------------------------------------------------------------------

@pytest.mark.parametrize("path", ["Personal/Taxes/2025.md", "personal/taxes/2025.md", "PERSONAL/x.md", "Personal/Annual Reviews/r.md"])
def test_the_exempt_profile_reads_personal_but_never_writes_it(ps, path):
    ai = ps.get("claude-ai")
    assert ai.can_read(path) and not ai.can_write(path)


def test_it_can_list_personal(ps):
    assert ps.get("claude-ai").can_list("Personal") and ps.get("claude-ai").can_list("Personal/Taxes")


@pytest.mark.parametrize("name", ["claude-code", "muse"])
def test_every_other_profile_is_still_blocked(ps, name):
    p = ps.get(name)
    assert not p.can_read("Personal/Taxes/2025.md") and not p.can_write("Personal/x.md") and not p.can_list("Personal")


def test_built_in_deny_entries_stay_closed_for_the_exempt_profile(ps):
    ai = ps.get("claude-ai")
    for path in (".git/config", ".obsidian/app.json", ".trash/x.md"):
        assert not ai.can_read(path) and not ai.can_write(path)


def test_its_other_rules_are_unchanged(ps):
    ai = ps.get("claude-ai")
    assert ai.can_write("Ideas/x.md") and not ai.can_write("about-me/x.md") and ai.can_read("about-me/x.md")


def test_global_deny_itself_and_the_file_permission_side_are_unchanged(ps, vault):
    assert "Personal/" in ps.global_deny
    assert "Personal" in read_only_paths(vault, ps)            # setup keeps Personal/ read-only to the service user


# ---- validation ----------------------------------------------------------------------------------

@pytest.mark.parametrize("entry,msg", [(".git/", "always off-limits"), (".obsidian/", "always off-limits"),
                                       ("Ideas/", "isn't in global_deny"), ("all", "isn't in global_deny"),
                                       ("Personal/Taxes/", "isn't in global_deny")])
def test_only_configured_global_deny_entries_can_be_exempted(entry, msg):
    with pytest.raises(ValueError, match=msg):
        Profiles.parse(PROFILES.replace('global_deny_read_exempt: ["Personal/"]', f'global_deny_read_exempt: ["{entry}"]'))


def test_case_of_the_exemption_does_not_matter():
    p = Profiles.parse(PROFILES.replace('global_deny_read_exempt: ["Personal/"]', 'global_deny_read_exempt: ["personal/"]'))
    assert p.get("claude-ai").can_read("Personal/Taxes/2025.md")


# ---- what agents and John see --------------------------------------------------------------------

def test_whoami_scopes(ps):
    s = ps.get("claude-ai").scopes()
    assert s["global_deny_read_exempt"] == ["Personal/"]
    assert s["read_exclusions"] == ps.get("claude-code").scopes()["read_exclusions"] - 1


def test_guide_says_it_may_read_personal_and_must_not_copy_it(ps):
    g = render_guide(ps.get("claude-ai"))
    assert "You may also read `Personal/`" in g and "never write there" in g and "don't copy" in g
    assert "Personal" not in render_guide(ps.get("claude-code"))


def test_access_md(ps):
    text = render_access(ps)
    assert "**No agent can read or write (global_deny):** `.git/`, `.obsidian/`, `.trash/`, `Personal/`" in text
    ai = text.split("## claude-ai\n")[1].split("## ")[0]
    assert "- **Reads:** the whole vault (except global_deny, but including `Personal/`, read-only)" in ai
    cc = text.split("## claude-code\n")[1].split("## ")[0]
    assert "- **Reads:** the whole vault (except global_deny)" in cc


def test_a_reload_applies_and_removes_the_exemption(tmp_path):
    cfg = tmp_path / "profiles.yaml"
    cfg.write_text(PROFILES.replace('    global_deny_read_exempt: ["Personal/"]\n', ""))
    auth = Auth(Profiles.load(cfg))
    r = ProfileReloader(cfg, auth, AuditLog(tmp_path / "a.jsonl"))
    assert not auth.profiles.get("claude-ai").can_read("Personal/x.md")
    time.sleep(0.01)
    cfg.write_text(PROFILES)
    assert r.reload("file") and auth.profiles.get("claude-ai").can_read("Personal/x.md")
    time.sleep(0.01)
    cfg.write_text(PROFILES.replace('global_deny_read_exempt: ["Personal/"]', 'global_deny_read_exempt: [".git/"]'))
    assert not r.reload("file") and auth.profiles.get("claude-ai").can_read("Personal/x.md")   # invalid: kept


# ---- the vault and the tools -----------------------------------------------------------------------

def test_vault_reads_list_and_search_personal_for_the_exempt_profile(ps, vault):
    v = Vault(vault, ps.get("claude-ai"))
    assert v.read_note("Personal/Taxes/2025.md")["content"] == "taxes needle\n"
    assert "Personal/" in v.list_folder("")["folders"]
    assert any(r["path"] == "Personal/Taxes/2025.md" for r in v.search_notes("needle")["results"])
    for op in (lambda: v.create_note("Personal/new.md", "x"), lambda: v.append_note("Personal/Taxes/2025.md", "x"),
               lambda: v.edit_note("Personal/Taxes/2025.md", "taxes", "t"), lambda: v.write_note("Personal/new.md", "x")):
        with pytest.raises(WriteDenied):
            op()
    assert (vault / "Personal/Taxes/2025.md").read_text() == "taxes needle\n" and not (vault / "Personal/new.md").exists()


def test_vault_still_hides_personal_from_others(ps, vault):
    v = Vault(vault, ps.get("claude-code"))
    with pytest.raises(NotFound):
        v.read_note("Personal/Taxes/2025.md")
    assert "Personal/" not in v.list_folder("")["folders"]
    assert v.search_notes("needle")["results"] == []


def test_over_http(vault, tmp_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    audit = tmp_path / "audit.jsonl"
    srv = uvicorn.Server(uvicorn.Config(build_app(vault, Profiles.parse(PROFILES), AuditLog(audit), ["127.0.0.1:*"], git=None),
                                        host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    while not srv.started:
        time.sleep(0.05)
    try:
        async def as_(token, *steps):
            http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"})
            async with Client(streamable_http_client(f"http://127.0.0.1:{port}/mcp", http_client=http)) as c:
                return [await c.call_tool(tool, args) for tool, args in steps]
        ai = asyncio.run(as_("t-ai", ("read_note", {"path": "Personal/Taxes/2025.md"}),
                             ("append_note", {"path": "Personal/Taxes/2025.md", "content": "x"})))
        cc = asyncio.run(as_("t-cc", ("read_note", {"path": "Personal/Taxes/2025.md"})))
        assert not ai[0].is_error and json.loads(ai[0].content[0].text)["content"] == "taxes needle\n"
        assert ai[1].is_error and cc[0].is_error and "No note at" in cc[0].content[0].text
        lines = [json.loads(l) for l in audit.read_text().splitlines()]
        assert [(l["agent"], l["tool"], l["outcome"]) for l in lines] == [
            ("claude-ai", "read_note", "ok"), ("claude-ai", "append_note", "denied"), ("claude-code", "read_note", "denied")]
    finally:
        srv.should_exit = True
        t.join(timeout=10)


def test_built_in_entries_stay_closed_even_if_an_exemption_slips_past_validation():
    """Defence in depth: loading refuses exempting .git/ etc., and the check itself ignores such an exemption."""
    from vault_mcp.profiles import Profile
    p = Profile("x", read_allow=["/"], global_deny_read_exempt=[".git/", ".obsidian/", ".trash/"])
    for path in (".git/config", ".obsidian/app.json", ".trash/x.md"):
        assert not p.can_read(path)
