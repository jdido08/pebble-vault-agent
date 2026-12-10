"""write_deny: folders or notes a profile may read but never write, even inside write_allow (e.g. "all")."""

import asyncio
import json
import socket
import threading
import time
from pathlib import Path

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from vault_mcp.access_md import render as render_access
from vault_mcp.auth import Auth
from vault_mcp.guide import render as render_guide
from vault_mcp.profiles import Profile, Profiles, hash_token
from vault_mcp.reload import ProfileReloader
from vault_mcp.server import AuditLog, build_app
from vault_mcp.vault import Vault, VaultError, WriteDenied

DENY = ["about-me/", "agents/claude-code/", "agents/claude-code-tsos/", "agents/claude-code-sports-trading/",
        "agents/harold/", "agents/muse/", "agents/digests/"]
TOKEN = "t-claude-ai"
PROFILES = f"""
global_deny: ["Personal/"]
agents:
  claude-ai:
    token_sha256: {hash_token(TOKEN)}
    read_allow: all
    write_allow: all
    write_deny: {json.dumps(DENY)}
    write: []
"""


@pytest.fixture
def profile():
    return Profiles.parse(PROFILES).get("claude-ai")


@pytest.fixture
def vault(tmp_path):
    root = tmp_path / "v"
    for rel, text in {"about-me/profile.md": "John\n", "agents/harold/Memory.md": "h\n", "agents/inbox/n.md": "i\n",
                      "TODOs/w.md": "- [ ] a\n", "Archive/Misc/m.md": "m\n", "Personal/p.md": "private\n",
                      "index.md": "# index\n"}.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return root


# ---- the scope rules --------------------------------------------------------------------------------

@pytest.mark.parametrize("path", ["about-me/new.md", "about-me/profile.md", "About-Me/x.md", "about-me/sub/x.md",
                                  "agents/harold/x.md", "AGENTS/Harold/x.md", "agents/muse/x.md", "agents/claude-code/x.md",
                                  "agents/claude-code-tsos/x.md", "agents/claude-code-sports-trading/x.md", "agents/digests/x.md"])
def test_denied_paths_are_not_writable_but_stay_readable(profile, path):
    assert not profile.can_write(path)
    assert profile.can_read(path)


@pytest.mark.parametrize("path", ["TODOs/w.md", "Archive/Misc/m.md", "Archive/Economics and Markets/x.md", "Ideas/x.md",
                                  "Career/x.md", "agents/inbox/x.md", "agents/claude-ai/x.md", "index.md", "new-root-note.md"])
def test_everything_else_is_writable(profile, path):
    assert profile.can_write(path)


def test_an_entry_covers_only_that_folder_not_a_prefix(profile):
    """agents/claude-code/ doesn't swallow a sibling like agents/claude-code-other/."""
    assert profile.can_write("agents/claude-code-other/x.md")
    assert not profile.can_write("agents/claude-code/x.md")


def test_global_deny_and_reserved_notes_still_win(profile):
    assert not profile.can_write("Personal/p.md") and not profile.can_read("Personal/p.md")
    assert not profile.can_write("agents/ACCESS.md")


def test_a_single_note_can_be_write_denied():
    p = Profile("x", read_allow=["/"], write_allow=["/"], write_deny=["Archive/Misc/401K Roll Over.md"])
    assert not p.can_write("Archive/Misc/401K Roll Over.md") and p.can_read("Archive/Misc/401K Roll Over.md")
    assert p.can_write("Archive/Misc/other.md")


def test_write_deny_does_not_hide_anything_from_reads_or_listing(profile):
    assert profile.can_list("about-me") and profile.can_list("agents/harold")


def test_without_write_deny_nothing_changes():
    p = Profile("x", read_allow=["/"], write_allow=["agents/x/"])
    assert p.can_write("agents/x/n.md") and not p.can_write("about-me/x.md")


# ---- the write tools ---------------------------------------------------------------------------------

def test_every_write_tool_refuses_a_denied_path(vault, profile):
    v = Vault(vault, profile)
    for op in (lambda: v.create_note("about-me/new.md", "x"), lambda: v.append_note("about-me/profile.md", "x"),
               lambda: v.edit_note("about-me/profile.md", "John", "Jon"), lambda: v.write_note("about-me/new.md", "x"),
               lambda: v.append_note("agents/harold/Memory.md", "x")):
        with pytest.raises(WriteDenied):
            op()
    assert (vault / "about-me/profile.md").read_text() == "John\n" and not (vault / "about-me/new.md").exists()
    assert v.read_note("about-me/profile.md")["content"] == "John\n"         # still readable


def test_allowed_writes_still_work(vault, profile):
    v = Vault(vault, profile)
    v.append_note("TODOs/w.md", "- [ ] b")
    v.create_note("agents/inbox/2026-11-17-note.md", "hello\n")
    v.create_note("new-root-note.md", "root\n")
    assert "- [ ] b" in (vault / "TODOs/w.md").read_text()


# ---- what agents and John see --------------------------------------------------------------------

def test_whoami_scopes_list_write_deny(profile):
    s = profile.scopes()
    assert s["write_allow"] == ["/"] and s["write_deny"] == sorted(DENY)


def test_guide_tells_the_agent_where_it_must_never_write(profile):
    g = render_guide(profile)
    line = next(l for l in g.splitlines() if l.startswith("- Write (create_note"))
    assert "Never write in:" in line and all(f"`{e}`" in line for e in DENY)
    assert "`agents/inbox/` is for anything meant for John" in g                # inbox still writable


def test_access_md_shows_the_exceptions():
    section = render_access(Profiles.parse(PROFILES)).split("## claude-ai\n")[1]
    assert "- **Reads:** the whole vault (except global_deny)" in section
    writes = next(l for l in section.splitlines() if l.startswith("- **Writes:**"))
    assert writes.startswith("- **Writes:** the whole vault except `about-me/`")
    assert writes.endswith("and global_deny") and all(f"`{e}`" in writes for e in DENY)


@pytest.mark.parametrize("bad", ["write_deny: 5", "write_deny: {a: 1}"])
def test_bad_values_are_refused(bad):
    with pytest.raises(ValueError, match="write_deny"):
        Profiles.parse(f"agents:\n  a:\n    {bad}\n")


def test_a_reload_applies_write_deny(tmp_path):
    cfg = tmp_path / "profiles.yaml"
    cfg.write_text(PROFILES.replace(f"    write_deny: {json.dumps(DENY)}\n", ""))
    auth = Auth(Profiles.load(cfg))
    assert auth.profiles.get("claude-ai").can_write("about-me/x.md")
    r = ProfileReloader(cfg, auth, AuditLog(tmp_path / "a.jsonl"))
    time.sleep(0.01)
    cfg.write_text(PROFILES)
    assert r.reload("file")
    assert not auth.profiles.get("claude-ai").can_write("about-me/x.md")


# ---- end to end over HTTP ------------------------------------------------------------------------

def test_over_http_denied_writes_are_refused_and_audited(vault, tmp_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    audit = tmp_path / "audit.jsonl"
    app = build_app(vault, Profiles.parse(PROFILES), AuditLog(audit), ["127.0.0.1:*"], git=None)
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    while not srv.started:
        time.sleep(0.05)
    try:
        async def go():
            http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {TOKEN}"})
            async with Client(streamable_http_client(f"http://127.0.0.1:{port}/mcp", http_client=http)) as c:
                denied = await c.call_tool("append_note", {"path": "about-me/profile.md", "content": "x"})
                read = await c.call_tool("read_note", {"path": "about-me/profile.md"})
                ok = await c.call_tool("append_note", {"path": "TODOs/w.md", "content": "- [ ] c"})
                me = json.loads((await c.call_tool("whoami", {})).content[0].text)
                return denied.is_error, read.is_error, ok.is_error, me
        denied, read_err, ok_err, me = asyncio.run(go())
        assert denied and not read_err and not ok_err
        assert me["write_deny"] == sorted(DENY)
        lines = [json.loads(l) for l in audit.read_text().splitlines()]
        assert [l["outcome"] for l in lines if l["tool"] == "append_note"] == ["denied", "ok"]
    finally:
        srv.should_exit = True
        t.join(timeout=10)
