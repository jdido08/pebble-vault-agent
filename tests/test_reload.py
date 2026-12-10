"""Reloading profiles.yaml without a restart, and the generated agents/ACCESS.md."""

import asyncio
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from test_oauth import CLAUDE_CB, PROFILES as OAUTH_PROFILES, Server as OAuthServer, mcp_status, register, signed_in

# test_oauth's profiles give harold a loopback address; the reloader rightly refuses that with OAuth on.
OAUTH_OK = OAUTH_PROFILES.replace("127.0.0.2", "100.64.0.2")
from vault_mcp import server as srvmod
from vault_mcp.access_md import ACCESS_PATH, AccessDoc, render
from vault_mcp.auth import Auth, Identity, Refusal
from vault_mcp.gitcommit import VaultGit
from vault_mcp.profiles import Profile, Profiles, hash_token
from vault_mcp.reload import ProfileReloader
from vault_mcp.server import AuditLog, build_app
from vault_mcp.tokens import TokenStore
from vault_mcp.vault import Vault, VaultError, WriteDenied

A, B = "t-alpha", "t-beta"

V1 = f"""
global_deny: ["Personal/"]
agents:
  alpha:
    token_sha256: {hash_token(A)}
    read_allow: ["index.md"]
    write_allow: ["agents/alpha/"]
  beta:
    token_sha256: {hash_token(B)}
    read_allow: all
    log_admin: true
"""
V2 = V1.replace('write_allow: ["agents/alpha/"]', 'write_allow: ["agents/alpha/", "TODOs/"]')


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=True).stdout


def make_vault(root: Path, repo=True) -> Path:
    for rel, text in {"index.md": "# index\n", "TODOs/w.md": "- [ ] a\n", "Personal/p.md": "private\n",
                      "agents/alpha/.keep": "", "john.md": "j\n"}.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    if repo:
        git(root, "init", "-q", "-b", "main")
        git(root, "add", ".")
        git(root, "-c", "user.name=John", "-c", "user.email=j@x", "commit", "-q", "-m", "base")
    return root


def write(path: Path, text: str):
    """Change the file the way an editor might: new content, new mtime."""
    time.sleep(0.01)
    path.write_text(text)


@pytest.fixture
def setup(tmp_path):
    cfg = tmp_path / "profiles.yaml"
    cfg.write_text(V1)
    auth = Auth(Profiles.load(cfg))
    audit = AuditLog(tmp_path / "audit.jsonl")
    return cfg, auth, audit, ProfileReloader(cfg, auth, audit, interval=0.05)


def reloads(audit):
    return [json.loads(l) for l in audit.path.read_text().splitlines() if '"reload_profiles"' in l] \
        if audit.path.exists() else []


# ---- the reloader ----------------------------------------------------------------------------------

def test_a_valid_change_takes_effect_and_is_audited(setup):
    cfg, auth, audit, r = setup
    assert not auth.profiles.get("alpha").can_write("TODOs/w.md")
    write(cfg, V2)
    r.check()
    assert auth.profiles.get("alpha").can_write("TODOs/w.md")
    [line] = reloads(audit)
    assert line["agent"] == "vault-mcp" and line["outcome"] == "ok" and line["trigger"] == "file"
    assert line["agents"] == ["alpha", "beta"]


def test_touching_the_file_without_changing_it_does_not_reload(setup):
    cfg, auth, audit, r = setup
    before = auth.profiles
    write(cfg, V1)
    r.check()
    assert auth.profiles is before and reloads(audit) == []


@pytest.mark.parametrize("bad", [
    "agents: [this is: not valid: yaml",
    "agents:\n  alpha:\n    calls_per_minute: 0\n",
    "agents:\n  alpha:\n    write_allow: 5\n",
    "agents:\n  alpha: [a, list]\n",
    "- just\n- a list\n",
    "agents: [alpha, beta]\n",
    "agents:\n  alpha:\n    log_admin: maybe\n",
])
def test_an_invalid_file_keeps_the_running_profiles_and_logs_the_error(setup, bad, capsys):
    cfg, auth, audit, r = setup
    before = auth.profiles
    write(cfg, bad)
    r.check()
    assert auth.profiles is before
    [line] = reloads(audit)
    assert line["outcome"] == "invalid" and line["detail"]
    assert "keeping the running profiles" in capsys.readouterr().err
    write(cfg, V2)                                            # fixed: the next change applies
    r.check()
    assert auth.profiles.get("alpha").can_write("TODOs/w.md") and reloads(audit)[-1]["outcome"] == "ok"


def test_a_missing_file_keeps_the_running_profiles(setup):
    cfg, auth, audit, r = setup
    before = auth.profiles
    cfg.unlink()
    r.check()
    assert auth.profiles is before and reloads(audit)[-1]["outcome"] == "invalid"


def test_sighup_reloads_even_without_a_change(setup):
    cfg, auth, audit, r = setup
    previous = r.install_sighup()
    try:
        before = auth.profiles
        os.kill(os.getpid(), signal.SIGHUP)
        for _ in range(50):
            if r._hup.is_set():
                break
            time.sleep(0.01)
        r.check()
        assert auth.profiles is not before
        assert reloads(audit)[-1]["trigger"] == "signal" and reloads(audit)[-1]["outcome"] == "ok"
    finally:
        signal.signal(signal.SIGHUP, previous)


def test_the_watcher_thread_picks_up_changes_by_itself(setup):
    cfg, auth, audit, r = setup
    r.start()
    try:
        write(cfg, V2)
        for _ in range(100):
            if auth.profiles.get("alpha").can_write("TODOs/w.md"):
                break
            time.sleep(0.02)
        assert auth.profiles.get("alpha").can_write("TODOs/w.md")
    finally:
        r.stop()


def test_removing_an_agent_cuts_off_its_token(setup):
    cfg, auth, audit, r = setup
    auth.tokens = TokenStore(None)
    assert isinstance(auth.identify(A, None), Identity)
    write(cfg, V1.split("  beta:")[0].replace(f"    token_sha256: {hash_token(A)}\n", ""))
    r.check()
    assert isinstance(auth.identify(A, None), Refusal)


def test_a_reload_hook_failure_does_not_undo_the_reload(setup):
    cfg, auth, audit, r = setup
    r.on_reload = lambda profiles: 1 / 0
    write(cfg, V2)
    assert r.reload("file")
    assert auth.profiles.get("alpha").can_write("TODOs/w.md")
    assert "ZeroDivisionError" in reloads(audit)[-1]["access_md_error"]


# ---- over HTTP: a running server picks up the change ------------------------------------------------

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_a_running_server_applies_a_profile_change_without_restarting(tmp_path):
    vault = make_vault(tmp_path / "vault")
    cfg = tmp_path / "profiles.yaml"
    cfg.write_text(V1)
    auth, audit = Auth(Profiles.load(cfg)), AuditLog(tmp_path / "audit.jsonl")
    port = free_port()
    srv = uvicorn.Server(uvicorn.Config(build_app(vault, auth, audit, ["127.0.0.1:*"]), host="127.0.0.1",
                                        port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    r = ProfileReloader(cfg, auth, audit, interval=0.05)
    r.start()
    url = f"http://127.0.0.1:{port}/mcp"

    def append():
        async def go():
            http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {A}"})
            async with Client(streamable_http_client(url, http_client=http)) as c:
                return await c.call_tool("append_note", {"path": "TODOs/w.md", "content": "- [ ] new"})
        return asyncio.run(go())

    try:
        for _ in range(100):
            if srv.started:
                break
            time.sleep(0.05)
        assert append().is_error                              # not allowed yet
        write(cfg, V2)
        for _ in range(100):
            if reloads(audit):
                break
            time.sleep(0.02)
        assert not append().is_error                          # allowed now, same process
        assert "- [ ] new" in (vault / "TODOs/w.md").read_text()
    finally:
        r.stop()
        srv.should_exit = True
        t.join(timeout=10)


# ---- OAuth callbacks follow a reload ---------------------------------------------------------------

def test_oauth_callbacks_follow_a_reload(tmp_path):
    """Removing Duet's callback cuts its token and new registrations at once; putting it back restores them."""
    with OAuthServer(tmp_path, profiles_text=OAUTH_OK) as s:
        _, tok = signed_in(s)
        assert mcp_status(s, tok["access_token"]) != 401
        cfg = s.tmp / "profiles.yaml"
        r = ProfileReloader(cfg, s.auth, AuditLog(s.audit))
        original = cfg.read_text()
        write(cfg, original.replace(f'oauth_redirect_uris: ["{CLAUDE_CB}"]', "oauth_redirect_uris: []"))
        r.check()
        assert mcp_status(s, tok["access_token"]) == 401
        assert register(s, [CLAUDE_CB]).status_code == 400
        new_cb = "https://claude.ai/api/mcp/auth_callback2"
        write(cfg, original.replace(f'oauth_redirect_uris: ["{CLAUDE_CB}"]', f'oauth_redirect_uris: ["{new_cb}"]'))
        r.check()
        assert register(s, [new_cb]).status_code == 201         # a callback added by reload works, no restart
        write(cfg, original)
        r.check()
        assert mcp_status(s, tok["access_token"]) != 401


@pytest.mark.parametrize("extra,reason", [
    (f'  copycat:\n    oauth_redirect_uris: ["{CLAUDE_CB}"]\n', "listed for both duet and copycat"),
    ("  loop:\n    tailnet_ips: ['127.0.0.1']\n", "loopback"),
])
def test_an_oauth_config_error_in_the_new_file_keeps_the_old_one(tmp_path, extra, reason):
    with OAuthServer(tmp_path, profiles_text=OAUTH_OK) as s:
        cfg = s.tmp / "profiles.yaml"
        audit = AuditLog(s.audit)
        r = ProfileReloader(cfg, s.auth, audit)
        before = s.auth.profiles
        write(cfg, cfg.read_text() + extra)
        assert not r.reload("file") and s.auth.profiles is before
        assert reason in reloads(audit)[-1]["detail"]


# ---- agents/ACCESS.md --------------------------------------------------------------------------------

def test_access_md_content():
    p = Profiles.parse(f"""
global_deny: ["Personal/"]
agents:
  claude-code:
    token_sha256: {hash_token(A)}
    read_allow: all
    write_allow: ["agents/claude-code/", "agents/inbox/"]
    log_admin: true
  harold:
    tailnet_ips: ["100.64.0.20"]
    read_allow: ["/"]
    read_deny: ["Ideas/secret-plan.md"]
    write: ["agents/harold/**"]
  muse:
    oauth_redirect_uris: ["https://agent.meta.ai/api/hatch/oauth/callback"]
    read_allow: ["index.md", "about-me/"]
    write_allow: ["agents/muse/"]
  idle: {{}}
""")
    text = render(p, set())
    assert text.startswith("---\nagent: vault-mcp\n") and "Do not edit" in text and "Don't edit this note by hand" in text
    assert "**No agent can read or write (global_deny):** `.git/`, `.obsidian/`, `.trash/`, `Personal/`" in text
    cc = text.split("## claude-code\n")[1].split("## ")[0]
    assert "- **Connects:** vault-mcp token" in cc and "- **Reads:** the whole vault (except global_deny)" in cc
    assert "- **Writes:** `agents/claude-code/`, `agents/inbox/` (except global_deny)" in cc and "- **log_admin:** yes" in cc
    h = text.split("## harold\n")[1].split("## ")[0]
    assert "tailnet address `100.64.0.20`" in h and "`agents/harold/**`" in h and "1 more path(s) hidden" in h
    m = text.split("## muse\n")[1].split("## ")[0]
    assert "GitHub sign-in (OAuth) through `https://agent.meta.ai/api/hatch/oauth/callback`" in m
    assert "- **Reads:** `index.md`, `about-me/`, `agents/muse/`" in m and "- **log_admin:** no" in m
    idle = text.split("## idle\n")[1]
    assert "nothing (no token" in idle and "- **Reads:** nothing\n" in idle and "- **Writes:** nothing\n" in idle
    assert hash_token(A) not in text and "secret-plan" not in text      # no hashes, no hidden path names
    assert render(p, set()) == text                                      # deterministic: no timestamps


def test_access_md_written_and_committed_as_vault_mcp_only_when_it_changes(tmp_path):
    root = make_vault(tmp_path / "v")
    (root / "john.md").write_text("John's unsaved edit\n")
    before_status = git(root, "status", "--porcelain")
    doc = AccessDoc(root, VaultGit(root), threading.Lock())
    r1 = doc.update(Profiles.parse(V1))
    assert r1["access_md"] == "create" and len(r1["access_md_commit"]) == 40
    assert git(root, "log", "-1", "--format=%an|%s").strip() == "vault-mcp|vault-mcp: create agents/ACCESS.md"
    assert git(root, "show", "--name-only", "--format=", "HEAD").split() == [ACCESS_PATH]
    assert doc.update(Profiles.parse(V1)) == {"access_md": "unchanged"}       # same profiles: no rewrite, no commit
    r3 = doc.update(Profiles.parse(V2))
    assert r3["access_md"] == "update" and r3["access_md_commit"] != r1["access_md_commit"]
    assert "`TODOs/`" in (root / ACCESS_PATH).read_text()
    assert git(root, "status", "--porcelain") == before_status                # John's edit untouched, not committed


def test_access_md_without_git_is_written_and_says_so(tmp_path):
    root = make_vault(tmp_path / "v", repo=False)
    r = AccessDoc(root, VaultGit(root), threading.Lock()).update(Profiles.parse(V1))
    assert r["access_md"] == "create" and r["access_md_commit"] is None and "not a git repository" in r["access_md_commit_error"]


def test_reload_rewrites_access_md(tmp_path):
    root = make_vault(tmp_path / "v")
    cfg = tmp_path / "profiles.yaml"
    cfg.write_text(V1)
    auth, audit = Auth(Profiles.load(cfg)), AuditLog(tmp_path / "audit.jsonl")
    doc = AccessDoc(root, VaultGit(root), threading.Lock())
    doc.update(auth.profiles)
    r = ProfileReloader(cfg, auth, audit, on_reload=doc.update)
    write(cfg, V2)
    r.check()
    line = reloads(audit)[-1]
    assert line["access_md"] == "update" and len(line["access_md_commit"]) == 40
    assert "`TODOs/`" in (root / ACCESS_PATH).read_text()


@pytest.mark.parametrize("path", ["agents/ACCESS.md", "agents/access.md", "AGENTS/Access.md", "agents/./ACCESS.md"])
def test_no_agent_can_write_access_md(tmp_path, path):
    root = make_vault(tmp_path / "v", repo=False)
    (root / ACCESS_PATH).write_text("generated\n")
    for p in (Profile("all", write_allow=["/"]), Profile("agents", write_allow=["agents/"]),
              Profile("legacy", write=["agents/**"])):
        v = Vault(root, p)
        assert not p.can_write(ACCESS_PATH)
        for op in (lambda: v.create_note(path, "x"), lambda: v.append_note(path, "x"),
                   lambda: v.edit_note(path, "generated", "mine"), lambda: v.write_note(path, "x", None)):
            with pytest.raises(VaultError):
                op()
    assert (root / ACCESS_PATH).read_text() == "generated\n"
    assert Profile("reader", read_allow=["agents/"]).can_read(ACCESS_PATH)        # but it can be read


def test_serve_writes_access_md_and_installs_the_reloader(tmp_path, monkeypatch):
    vault = make_vault(tmp_path / "vault")
    cfg = tmp_path / "profiles.yaml"
    cfg.write_text(V1)
    for var in ("VAULT_MCP_PUBLIC_URL", "VAULT_MCP_GITHUB_CLIENT_ID", "VAULT_MCP_PUBLIC_LISTEN"):
        monkeypatch.delenv(var, raising=False)

    class NoServer:
        def __init__(self, *a, **kw):
            pass

        def run(self):
            pass

    started = []
    real = srvmod.start_background

    def capture(*args, **kw):
        r = real(*args, **kw)
        started.append(r)
        return r

    monkeypatch.setattr(srvmod.uvicorn, "Server", NoServer)
    monkeypatch.setattr(srvmod, "start_background", capture)
    previous = signal.getsignal(signal.SIGHUP)
    monkeypatch.setattr(sys, "argv", ["vault-mcp", "serve", "--config", str(cfg), "--vault", str(vault),
                                      "--audit", str(tmp_path / "a.jsonl"), "--reload-interval", "0.05"])
    try:
        srvmod.main()
        assert (vault / ACCESS_PATH).exists() and "## alpha" in (vault / ACCESS_PATH).read_text()
        assert git(vault, "log", "-1", "--format=%an").strip() == "vault-mcp"
        assert signal.getsignal(signal.SIGHUP) is not previous                 # SIGHUP now reloads
        lines = [json.loads(l) for l in (tmp_path / "a.jsonl").read_text().splitlines()]
        assert lines[0]["tool"] == "write_access_md" and lines[0]["outcome"] == "ok"
    finally:
        for r in started:
            r.stop()
        signal.signal(signal.SIGHUP, previous)


def test_unit_has_exec_reload():
    unit = Path("deploy/vault-mcp.service").read_text()
    assert "ExecReload=/bin/kill -HUP $MAINPID" in unit
