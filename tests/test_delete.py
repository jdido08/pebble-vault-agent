"""delete_note: an agent may delete notes only in its own folder (agents/<agent>/), and every delete is a
git commit under its name, so it can be undone."""

import os

import pytest
from test_phase6 import Server, commits, git

from vault_mcp.gitcommit import VaultGit
from vault_mcp.guide import render
from vault_mcp.profiles import Profiles, hash_token
from vault_mcp.vault import Vault, WriteDenied, own_folder

CAI, MUSE, ALLW, RO = "t-claude-ai", "t-muse", "t-all-writer", "t-reader"

PROFILES = f"""
global_deny: ["Private/"]
agents:
  claude-ai:
    token_sha256: {hash_token(CAI)}
    read_allow: all
    write_allow: all
    write_deny: ["agents/muse/"]
    global_deny_read_exempt: ["Private/"]
  muse:
    token_sha256: {hash_token(MUSE)}
    read_allow: ["index.md"]
    write_allow: ["TODOs/", "agents/muse/"]
  all-writer:
    token_sha256: {hash_token(ALLW)}
    write_allow: all
    write_deny: ["agents/all-writer/locked/"]
  reader:
    token_sha256: {hash_token(RO)}
    read_allow: all
"""

DRAFT = "agents/claude-ai/2026-11-28-sweep-books.md"


def setup(root):
    files = {DRAFT: "# sweep draft\n", "agents/claude-ai/sub/old.md": "old\n", "agents/claude-ai/notes.txt": "t\n",
             "agents/muse/m.md": "muse\n", "agents/inbox/q.md": "question\n", "agents/reader/r.md": "r\n",
             "agents/all-writer/locked/x.md": "x\n", "Private/secret.md": "p\n", "Notes/john.md": "John\n"}
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    git(root, "add", ".")
    git(root, "-c", "user.name=John", "-c", "user.email=j@x", "commit", "-q", "-m", "vault backup")


@pytest.fixture
def server(tmp_path):
    with Server(tmp_path, profiles_text=PROFILES) as s:
        setup(s.vault)
        yield s


def delete(server, token, path, reason="no longer needed"):
    """One delete; on success, that note's result."""
    [(ok, r)] = server.calls(token, ("delete_note", {"path": path, "reason": reason}))
    if ok:
        assert r["failed"] == [] and len(r["deleted"]) == 1, r
        return ok, r["deleted"][0]
    return ok, r


# ---- what can be deleted --------------------------------------------------------------------------

def test_own_folder_delete_is_committed_under_the_agent_and_revertable(server):
    root = server.vault
    ok, r = delete(server, CAI, DRAFT)
    assert ok, r
    assert r["action"] == "delete" and r["committed"] and r["saved_first"] is None   # already committed
    assert not (root / DRAFT).exists()
    sha, author, subject, files = commits(root)[0]
    assert (sha, author, subject, files) == (r["commit"], "claude-ai", f"claude-ai: delete {DRAFT}", [DRAFT])
    assert git(root, "log", "-1", "--format=%b", sha).strip() == "Reason: no longer needed"
    assert DRAFT not in git(root, "ls-files")
    git(root, "-c", "user.name=John", "-c", "user.email=j@x", "revert", "--no-edit", sha)
    assert (root / DRAFT).read_text() == "# sweep draft\n"
    line = [l for l in server.audit_lines() if l["tool"] == "delete_note"][-1]
    assert line["outcome"] == "ok" and line["commits"] == [sha] and line["notes"] == [DRAFT]
    assert line["reason"] == "no longer needed"


def test_subfolders_of_own_folder_are_fine(server):
    ok, r = delete(server, CAI, "agents/claude-ai/sub/old.md")
    assert ok and r["committed"]


def test_uncommitted_note_is_saved_to_git_first_so_nothing_is_lost(server):
    root = server.vault
    new = "agents/claude-ai/never-committed.md"
    (root / new).write_text("only on disk\n")                  # e.g. its create couldn't be committed
    (root / DRAFT).write_text("# sweep draft\nJohn marked: keep\n")   # John's edit, not yet backed up
    for path, text in ((new, "only on disk\n"), (DRAFT, "# sweep draft\nJohn marked: keep\n")):
        ok, r = delete(server, CAI, path)
        assert ok and r["saved_first"] and r["committed"]
        assert git(root, "show", f"{r['saved_first']}:{path}") == text
        assert git(root, "log", "-1", "--format=%s", r["saved_first"]).strip() == f"claude-ai: save before delete {path}"
        assert not (root / path).exists()


def test_johns_other_changes_stay_out_of_the_delete_commits(server):
    root = server.vault
    (root / "Notes/john.md").write_text("John's unsaved edit\n")
    (root / "Notes/new.md").write_text("untracked\n")
    before = git(root, "status", "--porcelain")
    ok, _ = delete(server, CAI, DRAFT)
    assert ok and git(root, "status", "--porcelain") == before


# ---- what is refused ----------------------------------------------------------------------------

@pytest.mark.parametrize("path", [
    "Notes/john.md",                          # John's note (claude-ai can write it, but not delete it)
    "agents/muse/m.md",                       # another agent's folder
    "agents/inbox/q.md",                      # the inbox
    "agents/reader/r.md",
    "Private/secret.md",                      # global_deny (readable for claude-ai, never writable)
    "agents/ACCESS.md",                       # reserved
    "agents/claude-ai",                       # the folder itself
    "agents/claude-ai/",
    "agents/claude-ai/notes.txt",             # not a note
    "agents/claude-ai/../muse/m.md",          # traversal
    "agents/claude-ai/%2e%2e/muse/m.md",      # encoded traversal
    "agents/claude-ai/%252e%252e/inbox/q.md",
    "/agents/claude-ai/x.md",                 # absolute
    "agents/Claude-AI/2026-11-28-sweep-books.md",  # own folder matched exactly, case included
    "agents/claude-ai-other/x.md",            # prefix of another name
    "agents/claude-ai/.hidden.md",
])
def test_refused_everywhere_else(server, path):
    root = server.vault
    before = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if ".git" not in p.parts)
    head = git(root, "rev-parse", "HEAD")
    ok, err = delete(server, CAI, path)
    assert not ok, path
    assert sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if ".git" not in p.parts) == before
    assert git(root, "rev-parse", "HEAD") == head


def test_refusals_outside_own_folder_are_audited_as_denied(server):
    ok, err = delete(server, CAI, "Notes/john.md")
    assert not ok and "only in your own folder, agents/claude-ai/" in err
    line = [l for l in server.audit_lines() if l["tool"] == "delete_note"][-1]
    assert line["outcome"] == "denied"


def test_missing_note_is_not_found(server):
    ok, err = delete(server, CAI, "agents/claude-ai/nope.md")
    assert not ok and "No note at" in err


def test_write_deny_inside_own_folder_still_wins(server):
    ok, err = delete(server, ALLW, "agents/all-writer/locked/x.md")
    assert not ok and (server.vault / "agents/all-writer/locked/x.md").exists()


def test_read_only_agent_cannot_delete_even_its_own_folder(server):
    ok, err = delete(server, RO, "agents/reader/r.md")
    assert not ok and (server.vault / "agents/reader/r.md").exists()


def test_muse_deletes_in_its_folder_but_not_todos(server):
    assert delete(server, MUSE, "agents/muse/m.md")[0]
    assert not delete(server, MUSE, "TODOs/x.md")[0]


# ---- symlinks -------------------------------------------------------------------------------------

def test_symlinked_note_is_refused_and_its_target_kept(server):
    root = server.vault
    os.symlink(root / "Notes/john.md", root / "agents/claude-ai/link.md")
    ok, err = delete(server, CAI, "agents/claude-ai/link.md")
    assert not ok and "symlink" in err
    assert (root / "Notes/john.md").exists() and (root / "agents/claude-ai/link.md").is_symlink()


def test_symlinked_folder_inside_own_folder_is_refused(server):
    root = server.vault
    os.symlink(root / "agents/muse", root / "agents/claude-ai/muse-link")
    ok, err = delete(server, CAI, "agents/claude-ai/muse-link/m.md")
    assert not ok and (root / "agents/muse/m.md").exists()


def test_own_folder_itself_a_symlink_is_refused(tmp_path):
    with Server(tmp_path, profiles_text=PROFILES) as s:
        root = s.vault
        (root / "elsewhere").mkdir()
        (root / "elsewhere/x.md").write_text("x\n")
        os.symlink(root / "elsewhere", root / "agents/claude-ai")
        ok, err = delete(s, CAI, "agents/claude-ai/x.md")
        assert not ok and (root / "elsewhere/x.md").exists()


# ---- git must be on ---------------------------------------------------------------------------------

def test_no_git_no_delete(tmp_path):
    with Server(tmp_path, profiles_text=PROFILES, repo=False) as s:
        (s.vault / "agents/claude-ai").mkdir(parents=True)
        (s.vault / DRAFT).write_text("x\n")
        ok, err = delete(s, CAI, DRAFT)
        assert not ok and "couldn't be undone" in err and (s.vault / DRAFT).exists()


def test_gitignored_note_is_not_deleted(tmp_path):
    with Server(tmp_path, profiles_text=PROFILES) as s:
        (s.vault / ".gitignore").write_text("ignored/\nagents/claude-ai/scratch/\n")
        (s.vault / "agents/claude-ai/scratch").mkdir(parents=True)
        (s.vault / "agents/claude-ai/scratch/x.md").write_text("x\n")
        ok, err = delete(s, CAI, "agents/claude-ai/scratch/x.md")
        assert not ok and "Not deleted" in err and (s.vault / "agents/claude-ai/scratch/x.md").exists()


def test_note_changed_during_delete_is_kept(tmp_path, monkeypatch):
    with Server(tmp_path, profiles_text=PROFILES) as s:
        setup(s.vault)
        real = VaultGit.commit

        def commit_then_john_edits(self, rel, agent, action, body=""):
            out = real(self, rel, agent, action, body)
            if action == "save before delete":
                (s.vault / rel).write_text("John typed this just now\n")
            return out
        monkeypatch.setattr(VaultGit, "commit", commit_then_john_edits)
        ok, err = delete(s, CAI, DRAFT)
        assert not ok and "changed" in err
        assert (s.vault / DRAFT).read_text() == "John typed this just now\n"


# ---- unit: own_folder and the guide ---------------------------------------------------------------

@pytest.mark.parametrize("name,folder", [("claude-ai", "agents/claude-ai"), ("muse", "agents/muse"),
                                         ("inbox", None), ("Inbox", None), ("../x", None), ("a/b", None),
                                         (".hidden", None), ("", None)])
def test_own_folder(name, folder):
    assert own_folder(name) == folder


def test_agent_named_inbox_cannot_delete_the_inbox(tmp_path):
    root = tmp_path / "v"
    (root / "agents/inbox").mkdir(parents=True)
    (root / "agents/inbox/q.md").write_text("q\n")
    p = Profiles.parse("agents:\n  inbox:\n    write_allow: all\n").get("inbox")
    with pytest.raises(WriteDenied):
        Vault(root, p).deletable("agents/inbox/q.md")


def test_guide_mentions_delete_only_for_own_folder():
    ps = Profiles.parse(PROFILES)
    g = render(ps.get("claude-ai"))
    assert "delete_note (only in `agents/claude-ai/`)" in g and "move_note (only within `agents/claude-ai/`" in g
    assert "You may delete notes there" in g
    assert "delete_note" not in render(ps.get("reader"))
