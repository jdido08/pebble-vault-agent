"""Phase 6: agent writes (create_note, append_note, edit_note), one git commit per write, and log access."""

import asyncio
import json
import os
import socket
import subprocess
import threading
import time
from pathlib import Path

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from test_public import funnel  # noqa: F401 (fixture)
from vault_mcp.gitcommit import CommitError, VaultGit
from vault_mcp.profiles import Profile, Profiles, hash_token
from vault_mcp.server import ADMIN_LOG_MAX, MY_CALLS_MAX, AuditLog, build_app, build_server, read_only_paths
from vault_mcp.vault import MAX_NOTE_BYTES, MAX_WRITE_BYTES, NotFound, Vault, VaultError, WriteDenied

MUSE, CC, ALLW = "t-muse", "t-claude-code", "t-all-writer"
TODO = "TODOs/Nov 9 to Nov 15.md"

PROFILES = f"""
global_deny: ["Personal/"]
agents:
  muse:
    token_sha256: {hash_token(MUSE)}
    read_allow: ["index.md"]
    write_allow: ["TODOs/", "agents/muse/"]
  claude-code:
    token_sha256: {hash_token(CC)}
    read_allow: all
    write_allow: ["agents/claude-code/"]
    log_admin: true
  all-writer:
    token_sha256: {hash_token(ALLW)}
    write_allow: all
"""


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=True).stdout


def make_vault(root: Path, repo=True) -> Path:
    files = {"index.md": "# Vault index\n", TODO: "- [ ] existing to-do\n", "about-me/profile.md": "John\n",
             "Personal/Health.md": "private\n", "agents/muse/.keep": "", ".gitignore": "ignored/\n",
             "john.md": "John's note\n"}
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    if repo:
        git(root, "init", "-q", "-b", "main")
        git(root, "add", ".")
        git(root, "-c", "user.name=John", "-c", "user.email=j@x", "commit", "-q", "-m", "vault backup")
    return root


def profiles(tmp_path, text=PROFILES):
    p = tmp_path / "profiles.yaml"
    p.write_text(text)
    return Profiles.load(p)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, tmp_path, profiles_text=PROFILES, repo=True):
        self.vault = make_vault(tmp_path / "vault", repo=repo)
        self.profiles = profiles(tmp_path, profiles_text)
        self.audit = tmp_path / "audit.jsonl"
        port = free_port()
        self.url = f"http://127.0.0.1:{port}/mcp"
        app = build_app(self.vault, self.profiles, AuditLog(self.audit), ["127.0.0.1:*"])
        self.srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
        self.t = threading.Thread(target=self.srv.run, daemon=True)

    def __enter__(self):
        self.t.start()
        for _ in range(100):
            if self.srv.started:
                break
            time.sleep(0.05)
        return self

    def __exit__(self, *a):
        self.srv.should_exit = True
        self.t.join(timeout=10)

    def calls(self, token, *steps):
        async def go():
            http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"} if token else {})
            async with Client(streamable_http_client(self.url, http_client=http)) as c:
                out = []
                for tool, args in steps:
                    r = await c.call_tool(tool, args)
                    out.append((False, r.content[0].text) if r.is_error else (True, json.loads(r.content[0].text)))
                return out
        return asyncio.run(go())

    def tools(self, token):
        async def go():
            http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"})
            async with Client(streamable_http_client(self.url, http_client=http)) as c:
                return {t.name for t in (await c.list_tools()).tools}
        return asyncio.run(go())

    def audit_lines(self):
        return [json.loads(l) for l in self.audit.read_text().splitlines()] if self.audit.exists() else []


@pytest.fixture
def server(tmp_path):
    with Server(tmp_path) as s:
        yield s


def commits(root, n=10):
    """(sha, author name, subject, [files]) newest first, excluding the initial commit."""
    out = []
    for line in git(root, "log", f"-{n}", "--format=%H|%an|%s").splitlines():
        sha, author, subject = line.split("|", 2)
        if subject == "vault backup":
            continue
        files = git(root, "show", "--name-only", "--format=", sha).split("\n")
        out.append((sha, author, subject, [f for f in files if f]))
    return out


# ---- profiles: write_allow, "all", write implies read, deny wins ----------------------------------

def test_write_allow_and_all(tmp_path):
    ps = profiles(tmp_path)
    muse, cc, allw = ps.get("muse"), ps.get("claude-code"), ps.get("all-writer")
    assert muse.can_write(TODO) and muse.can_write("agents/muse/x.md")
    assert not muse.can_write("index.md") and not muse.can_write("agents/claude-code/x.md")
    assert muse.can_read(TODO)                                  # write implies read
    assert muse.can_list("TODOs") and muse.can_list("agents/muse")
    assert cc.can_read("about-me/profile.md") and not cc.can_write("about-me/profile.md")   # read_allow: all
    assert allw.can_write("about-me/new.md") and allw.can_read("about-me/profile.md")      # write_allow: all
    assert muse.scopes()["write_allow"] == ["TODOs/", "agents/muse/"] and allw.scopes()["write_allow"] == ["/"]


@pytest.mark.parametrize("path", ["Personal/Health.md", "personal/new.md", "PERSONAL/x/y.md", ".git/config",
                                  ".obsidian/app.json", ".trash/x.md"])
def test_global_deny_wins_over_all(tmp_path, path):
    allw = profiles(tmp_path).get("all-writer")
    assert not allw.can_write(path) and not allw.can_read(path)


def test_read_deny_wins_over_write_allow():
    p = Profile("x", write_allow=["TODOs/"], read_deny=["TODOs/secret.md"])
    assert p.can_write("TODOs/a.md") and not p.can_write("TODOs/secret.md") and not p.can_read("TODOs/secret.md")


def test_all_alone_or_as_an_entry(tmp_path):
    ps = profiles(tmp_path, "agents:\n  a: {read_allow: all}\n  b: {write_allow: [ALL]}\n")
    assert ps.get("a").read_allow == ["/"] and ps.get("b").write_allow == ["/"]


@pytest.mark.parametrize("bad", ["write_allow: 5", "log_admin: 'yes'", "log_admin: 1", "read_allow: {a: 1}"])
def test_bad_values_refused_at_load(tmp_path, bad):
    with pytest.raises(ValueError):
        profiles(tmp_path, f"agents:\n  a:\n    {bad}\n")


# ---- the write operations ----------------------------------------------------------------------------

@pytest.fixture
def vault(tmp_path):
    return Vault(make_vault(tmp_path / "v", repo=False), profiles(tmp_path).get("muse"))


def test_create_note(vault):
    r = vault.create_note("agents/muse/ideas.md", "# Ideas\n")
    assert r["action"] == "create" and (vault.root / "agents/muse/ideas.md").read_text() == "# Ideas\n"
    vault.create_note("agents/muse/deep/er/n.md", "x")              # folders are created
    with pytest.raises(VaultError, match="already exists"):
        vault.create_note("agents/muse/ideas.md", "again")
    assert (vault.root / "agents/muse/ideas.md").read_text() == "# Ideas\n"


@pytest.mark.parametrize("path,err", [
    ("agents/muse/x.txt", "Markdown"), ("agents/muse/.hidden.md", "Hidden"), ("agents/.muse/x.md", "Hidden"),
    ("../outside.md", r"\.\."), ("agents/muse/../../outside.md", r"\.\."), ("%2e%2e/outside.md", r"\.\."),
    ("%252e%252e/outside.md", r"\.\."), ("/etc/passwd.md", "relative"), ("agents/muse/a\tb.md", "control"),
    ("", "Give a note path")])
def test_bad_paths_refused(vault, path, err):
    with pytest.raises(VaultError, match=err):
        vault.create_note(path, "x")


def test_symlink_escapes_refused(vault, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (vault.root / "agents/muse/link").symlink_to(outside)
    with pytest.raises(VaultError, match="symlink|outside the vault"):
        vault.create_note("agents/muse/link/x.md", "x")
    (outside / "t.md").write_text("target")
    (vault.root / "agents/muse/file-link.md").symlink_to(outside / "t.md")
    with pytest.raises(VaultError, match="symlink|outside the vault"):
        vault.append_note("agents/muse/file-link.md", "x")
    # A symlink to a note *inside* the vault is refused too: writes never follow links.
    (vault.root / "agents/muse/inside-link.md").symlink_to(vault.root / "index.md")
    with pytest.raises(VaultError, match="symlink"):
        vault.append_note("agents/muse/inside-link.md", "x")
    assert (vault.root / "index.md").read_text() == "# Vault index\n"
    assert not (outside / "x.md").exists() and (outside / "t.md").read_text() == "target"


def test_outside_scope_and_personal_are_write_denied(vault, tmp_path):
    with pytest.raises(WriteDenied):
        vault.create_note("about-me/x.md", "x")
    allw = Vault(vault.root, profiles(tmp_path).get("all-writer"))
    for path in ("Personal/new.md", "personal/new.md"):
        with pytest.raises(WriteDenied):
            allw.create_note(path, "x")
    with pytest.raises(WriteDenied):
        allw.append_note("Personal/Health.md", "x")
    assert (vault.root / "Personal/Health.md").read_text() == "private\n"
    assert not (vault.root / "Personal/new.md").exists()


def test_size_caps(vault):
    with pytest.raises(VaultError, match="at once"):
        vault.create_note("agents/muse/big.md", "x" * (MAX_WRITE_BYTES + 1))
    (vault.root / "agents/muse/near.md").write_text("y" * (MAX_NOTE_BYTES - 20) + "UNIQUE")
    with pytest.raises(VaultError, match="too large"):
        vault.append_note("agents/muse/near.md", "z" * 30)
    with pytest.raises(VaultError, match="at once"):
        vault.edit_note("agents/muse/near.md", "UNIQUE", "x" * (MAX_WRITE_BYTES + 1))
    with pytest.raises(VaultError, match="too large"):
        vault.edit_note("agents/muse/near.md", "UNIQUE", "x" * 100)


def test_append_note(vault):
    vault.append_note(TODO, "- [ ] new to-do")
    (vault.root / "agents/muse/no-newline.md").write_text("last line")
    vault.append_note("agents/muse/no-newline.md", "added\n")
    assert (vault.root / TODO).read_text() == "- [ ] existing to-do\n- [ ] new to-do\n"
    assert (vault.root / "agents/muse/no-newline.md").read_text() == "last line\nadded\n"
    with pytest.raises(NotFound):
        vault.append_note("agents/muse/missing.md", "x")
    with pytest.raises(VaultError, match="Nothing"):
        vault.append_note(TODO, "  \n")


def test_edit_note(vault):
    (vault.root / "agents/muse/e.md").write_text("alpha beta gamma beta\n")
    vault.edit_note("agents/muse/e.md", "alpha", "ALPHA")
    assert (vault.root / "agents/muse/e.md").read_text() == "ALPHA beta gamma beta\n"
    with pytest.raises(VaultError, match="appears 2 times"):
        vault.edit_note("agents/muse/e.md", "beta", "B")
    with pytest.raises(VaultError, match="wasn't found"):
        vault.edit_note("agents/muse/e.md", "delta", "D")
    with pytest.raises(VaultError, match="empty"):
        vault.edit_note("agents/muse/e.md", "", "D")
    with pytest.raises(VaultError, match="same"):
        vault.edit_note("agents/muse/e.md", "gamma", "gamma")
    (vault.root / "agents/muse/bin.md").write_bytes(b"\xff\xfe bad")
    with pytest.raises(VaultError, match="UTF-8"):
        vault.edit_note("agents/muse/bin.md", "bad", "good")


def test_a_note_changed_mid_write_is_not_overwritten(vault, monkeypatch):
    """John edits the note on his phone between the agent's read and its write: his edit survives."""
    real = Vault._current

    def current_then_john_edits(self, rel, full):
        data, stamp = real(self, rel, full)
        time.sleep(0.01)
        full.write_text("John's phone edit\n")
        return data, stamp

    monkeypatch.setattr(Vault, "_current", current_then_john_edits)
    with pytest.raises(VaultError, match="changed while"):
        vault.append_note(TODO, "- [ ] agent")
    assert (vault.root / TODO).read_text() == "John's phone edit\n"
    assert not [p for p in (vault.root / "TODOs").iterdir() if p.name.startswith(".vault-mcp-")]


# ---- git: one file per commit, John's edits left alone ------------------------------------------------

def test_each_write_is_its_own_commit_naming_the_agent_and_johns_edits_stay_out(server):
    root = server.vault
    (root / "john.md").write_text("John's unsaved edit\n")          # modified, not committed
    (root / "about-me/profile.md").write_text("John, staged\n")
    git(root, "add", "about-me/profile.md")                          # staged by John (or the backup)
    (root / "john-new.md").write_text("untracked\n")                 # a new file John hasn't committed
    before = git(root, "status", "--porcelain")
    out = server.calls(MUSE, ("append_note", {"path": TODO, "content": "- [ ] buy milk"}),
                       ("create_note", {"path": "agents/muse/shopping.md", "content": "# Shopping\n"}))
    assert all(ok for ok, _ in out)
    assert [r["committed"] for _, r in out] == [True, True]
    (s2, a2, m2, f2), (s1, a1, m1, f1) = commits(root)[:2]
    assert (a1, m1, f1) == ("muse", f"muse: append {TODO}", [TODO])
    assert (a2, m2, f2) == ("muse", "muse: create agents/muse/shopping.md", ["agents/muse/shopping.md"])
    assert [r["commit"] for _, r in out] == [s1, s2]
    assert git(root, "status", "--porcelain") == before               # John's three changes, exactly as they were
    assert git(root, "log", "-1", "--format=%cn") .strip() == "vault-mcp"


def test_one_agent_edit_reverts_alone(server):
    root = server.vault
    server.calls(MUSE, ("append_note", {"path": TODO, "content": "- [ ] first"}),
                 ("create_note", {"path": "agents/muse/keep.md", "content": "keep me\n"}),
                 ("edit_note", {"path": TODO, "find": "existing to-do", "replace": "existing to-do (done)"}))
    edit_sha = commits(root)[0][0]
    git(root, "-c", "user.name=John", "-c", "user.email=j@x", "revert", "--no-edit", edit_sha)
    assert (root / TODO).read_text() == "- [ ] existing to-do\n- [ ] first\n"   # only the edit undone
    assert (root / "agents/muse/keep.md").read_text() == "keep me\n"


def test_writes_are_serialized_and_none_is_lost(tmp_path):
    root = make_vault(tmp_path / "v")
    g = VaultGit(root)
    lock = threading.Lock()
    muse = profiles(tmp_path).get("muse")

    def one(i):
        with lock:
            r = Vault(root, muse).append_note(TODO, f"- [ ] item {i}")
            g.commit(r["path"], "muse", "append")

    threads = [threading.Thread(target=one, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    text = (root / TODO).read_text()
    assert all(f"- [ ] item {i}\n" in text for i in range(12))
    assert len(commits(root, 20)) == 12


def test_concurrent_writes_through_the_server_are_serialized(server):
    async def go():
        async def one(i):
            http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {MUSE}"})
            async with Client(streamable_http_client(server.url, http_client=http)) as c:
                return await c.call_tool("append_note", {"path": TODO, "content": f"- [ ] parallel {i}"})
        return await asyncio.gather(*(one(i) for i in range(8)))
    results = asyncio.run(go())
    assert not any(r.is_error for r in results)
    text = (server.vault / TODO).read_text()
    assert all(f"parallel {i}" in text for i in range(8))
    assert len(commits(server.vault, 20)) == 8


def test_not_a_git_repo_writes_still_work_and_say_so(tmp_path):
    with Server(tmp_path, repo=False) as s:
        [(ok, r)] = s.calls(MUSE, ("append_note", {"path": TODO, "content": "- [ ] x"}))
        assert ok and r["committed"] is False and r["commit"] is None
        assert "not a git repository" in r["commit_error"]
        assert "- [ ] x" in (s.vault / TODO).read_text()
        line = [l for l in s.audit_lines() if l["tool"] == "append_note"][-1]
        assert line["outcome"] == "ok" and line["commit"] is None and "not a git repository" in line["detail"]


def test_index_lock_is_retried_then_reported_and_the_write_stands(tmp_path):
    root = make_vault(tmp_path / "v")
    (root / ".git/index.lock").write_text("")
    slept = []
    g = VaultGit(root, sleep=slept.append)
    (root / TODO).write_text("changed\n")
    with pytest.raises(CommitError, match=r"fatal: Unable to create .*index\.lock"):
        g.commit(TODO, "muse", "append")
    assert len(slept) == 4 and (root / TODO).read_text() == "changed\n"
    # And if the backup lets go while we wait, the commit goes through.
    g2 = VaultGit(root, sleep=lambda s: (root / ".git/index.lock").unlink(missing_ok=True))
    assert len(g2.commit(TODO, "muse", "append")) == 40


def test_ignored_path_write_stands_but_is_not_committed(tmp_path):
    p = PROFILES.replace('write_allow: ["TODOs/", "agents/muse/"]', 'write_allow: ["TODOs/", "agents/muse/", "ignored/"]')
    with Server(tmp_path, profiles_text=p) as s:
        [(ok, r)] = s.calls(MUSE, ("create_note", {"path": "ignored/x.md", "content": "x"}))
        assert ok and r["committed"] is False and "not committed" in r["commit_error"]
        assert (s.vault / "ignored/x.md").exists()


def test_commit_message_and_author_are_safe_for_odd_names(tmp_path):
    root = make_vault(tmp_path / "v")
    (root / "agents/muse/a b & c.md").write_text("x")
    sha = VaultGit(root).commit("agents/muse/a b & c.md", "we<ird>name", "create")
    assert git(root, "log", "-1", "--format=%an <%ae>|%s", sha).strip() == \
        "we-ird-name <we-ird-name@vault-mcp>|we<ird>name: create agents/muse/a b & c.md"


# ---- done-when checks over HTTP --------------------------------------------------------------------

def test_moves_and_deletes_are_own_folder_only_without_allow(server):
    names = server.tools(MUSE)
    assert not any(w in n for n in names for w in ("remove", "rename"))
    assert sorted(n for n in names if "move" in n) == ["move_note", "recent_moves"]
    [(ok, err)] = server.calls(MUSE, ("move_note", {"source": TODO, "destination": "TODOs/moved.md",
                                                    "reason": "tidy"}))   # muse may write TODOs/, not move there
    assert not ok and "only within your own folder" in err and (server.vault / TODO).exists()
    assert sorted(n for n in names if "delete" in n) == ["delete_note", "recent_deletes"]
    [(ok, err)] = server.calls(MUSE, ("delete_note", {"path": TODO, "reason": "done"}))   # muse may write TODOs/, not delete there
    assert not ok and "only in your own folder" in err and (server.vault / TODO).exists()


def test_personal_write_fails_even_for_write_allow_all(server):
    out = server.calls(ALLW, ("create_note", {"path": "Personal/new.md", "content": "x"}),
                       ("append_note", {"path": "Personal/Health.md", "content": "x"}),
                       ("edit_note", {"path": "Personal/Health.md", "find": "private", "replace": "public"}),
                       ("write_note", {"path": "Personal/new.md", "content": "x"}))
    assert [ok for ok, _ in out] == [False] * 4
    assert (server.vault / "Personal/Health.md").read_text() == "private\n"
    assert not (server.vault / "Personal/new.md").exists()
    assert {l["outcome"] for l in server.audit_lines() if l["agent"] == "all-writer"} == {"denied"}
    assert commits(server.vault) == []


def test_every_write_is_audited_with_path_outcome_and_commit(server):
    out = server.calls(MUSE, ("append_note", {"path": TODO, "content": "- [ ] audited"}),
                       ("create_note", {"path": "index2.md", "content": "x"}))
    writes = [l for l in server.audit_lines() if l["tool"] in ("append_note", "create_note")]
    assert writes[0]["outcome"] == "ok" and writes[0]["path"] == TODO and writes[0]["note"] == TODO
    assert writes[0]["commit"] == out[0][1]["commit"] and len(writes[0]["commit"]) == 40
    assert writes[1]["outcome"] == "denied" and writes[1]["path"] == "index2.md" and "commit" not in writes[1]


def test_an_agent_sees_only_its_own_calls(server):
    server.calls(CC, ("read_note", {"path": "about-me/profile.md"}), ("whoami", {}))
    server.calls(MUSE, ("read_note", {"path": "index.md"}), ("append_note", {"path": TODO, "content": "- [ ] m"}))
    import httpx
    assert httpx.post(server.url, json={}).status_code == 401           # an unauthenticated attempt
    [(ok, mine)] = server.calls(MUSE, ("my_recent_calls", {"limit": 1000}))
    assert ok and mine["agent"] == "muse" and mine["count"] >= 2
    assert {c["agent"] for c in mine["calls"]} == {"muse"}
    assert [c["tool"] for c in mine["calls"]][:2] == ["append_note", "read_note"]   # newest first
    assert mine["calls"][0]["commit"]


def test_my_recent_calls_is_capped(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    for i in range(MY_CALLS_MAX + 50):
        log.record("muse", "read_note", {"path": f"n{i}.md"}, "ok")
    entries, complete = log.tail(lambda e: e["agent"] == "muse", MY_CALLS_MAX)
    assert len(entries) == MY_CALLS_MAX and complete and entries[0]["path"] == f"n{MY_CALLS_MAX + 49}.md"


def test_audit_tail_skips_damaged_lines_and_stops_at_its_byte_budget(tmp_path):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p)
    for i in range(1000):
        log.record("muse" if i % 2 else "duet", "whoami", {"i": i}, "ok")
    with p.open("a") as f:
        f.write('{"agent": "muse", "partial')                              # being written right now
    entries, complete = log.tail(lambda e: e["agent"] == "muse", 5)
    assert [e["i"] for e in entries] == [999, 997, 995, 993, 991] and complete
    few, complete = log.tail(lambda e: e["agent"] == "muse", 10_000, max_bytes=4096)
    assert few and not complete


def test_admin_read_log_for_the_log_admin_token_only(server):
    server.calls(MUSE, ("whoami", {}))
    server.calls(CC, ("whoami", {}))
    [(ok, log)] = server.calls(CC, ("admin_read_log", {"limit": 50}))
    assert ok and {"muse", "claude-code"} <= {c["agent"] for c in log["calls"]}
    [(ok, only)] = server.calls(CC, ("admin_read_log", {"agent": "muse"}))
    assert ok and {c["agent"] for c in only["calls"]} == {"muse"}
    [(ok, err)] = server.calls(MUSE, ("admin_read_log", {}))
    assert not ok and "only for the log admin" in err
    assert [l["outcome"] for l in server.audit_lines() if l["tool"] == "admin_read_log"][-1] == "denied"
    [(ok, big)] = server.calls(CC, ("admin_read_log", {"limit": 100_000}))
    assert big["count"] <= ADMIN_LOG_MAX


def test_admin_read_log_refused_when_identified_by_address_not_token(tmp_path):
    text = "agents:\n  local:\n    tailnet_ips: ['127.0.0.1']\n    read_allow: all\n    log_admin: true\n"
    with Server(tmp_path, profiles_text=text) as s:
        [(ok, err)] = s.calls(None, ("admin_read_log", {}))
        assert not ok and "only for the log admin" in err


def test_public_tool_set_has_no_admin_read_log(tmp_path):
    ps = profiles(tmp_path)
    tailnet = build_server(tmp_path, ps, AuditLog(tmp_path / "a.jsonl"))
    public = build_server(tmp_path, ps, AuditLog(tmp_path / "a.jsonl"), public=True)
    names = lambda m: {t.name for t in asyncio.run(m.list_tools())}   # noqa: E731
    assert "admin_read_log" in names(tailnet) and "admin_read_log" not in names(public)
    assert names(tailnet) - names(public) == {"admin_read_log"}


def test_no_tool_writes_or_deletes_log_entries(server):
    names = server.tools(CC)
    assert names == {"whoami", "read_note", "list_folder", "search_notes", "recent_changes", "write_note",
                     "create_note", "append_note", "edit_note", "delete_note", "recent_deletes", "move_note", "recent_moves",
                     "my_recent_calls", "admin_read_log"}
    size = server.audit.stat().st_size if server.audit.exists() else 0
    server.calls(CC, ("admin_read_log", {}), ("my_recent_calls", {}))
    after = server.audit.read_text()
    assert len(after.encode()) > size and after.count("\n") >= 2      # only grew (the two calls' own lines)
    # And the log is outside the vault, so no note tool can reach it.
    assert server.vault not in server.audit.parents


# ---- the file-permission side (setup-service-user.sh) ----------------------------------------------

def test_read_only_paths_cover_global_deny_obsidian_trash_but_not_git(tmp_path):
    root = make_vault(tmp_path / "v")
    (root / ".obsidian").mkdir()
    (root / "PERSONAL-not").mkdir()
    (root / "personal").mkdir(exist_ok=True) if not (root / "Personal").exists() else None
    assert read_only_paths(root, profiles(tmp_path)) == [".obsidian", "Personal"]


def test_admin_read_log_is_not_offered_through_the_public_listener(tmp_path, funnel):
    """End to end through the Funnel side: a signed-in OAuth agent's tool list has no admin_read_log,
    while the same server's tailnet listener does offer it."""
    from test_public import PublicServer, _FunnelTransport
    from test_oauth import signed_in

    with PublicServer(tmp_path) as s:
        funnel["port"] = s.public_port
        _, tok = signed_in(s)

        async def public_tools():
            http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {tok['access_token']}"},
                                      transport=_FunnelTransport(s.public_port))
            async with Client(streamable_http_client(s.mcp_url, http_client=http)) as c:
                return {t.name for t in (await c.list_tools()).tools}

        async def tailnet_tools():   # harold, by its (test) tailnet address 127.0.0.1
            async with Client(s.tailnet + "/mcp") as c:
                return {t.name for t in (await c.list_tools()).tools}

        pub, tail = asyncio.run(public_tools()), asyncio.run(tailnet_tools())
        assert "admin_read_log" not in pub and "my_recent_calls" in pub and "append_note" in pub
        assert "admin_read_log" in tail
