"""delete_note beyond an agent's own folder: delete_allow, protected paths, notes John wrote, per-call and
per-day limits, a required reason in the commit, and recent_deletes for the Monday review."""

import pytest
from test_phase6 import Server, git

from vault_mcp.guide import render
from vault_mcp.profiles import DEFAULT_DELETE_PROTECTED, Profiles, hash_token

CAI, MUSE, NARROW = "t-claude-ai", "t-muse", "t-narrow"


def profiles(delete_section: str = "") -> str:
    return f"""
global_deny: ["Private/"]
{delete_section}
agents:
  claude-ai:
    token_sha256: {hash_token(CAI)}
    read_allow: all
    write_allow: all
    write_deny: ["agents/muse/"]
    delete_allow: all
  muse:
    token_sha256: {hash_token(MUSE)}
    read_allow: ["index.md"]
    write_allow: ["TODOs/", "agents/muse/", "Projects/"]
  narrow:
    token_sha256: {hash_token(NARROW)}
    read_allow: all
    write_allow: all
    delete_allow: ["Projects/"]
"""


JOHNS = {"Notes/john.md": "John\n", "Projects/Plan.md": "John's plan\n", "About Me/profile.md": "me\n",
         "AGENTS.md": "agents\n", "index.md": "index\n", "agents/muse/m.md": "muse\n", "Private/s.md": "p\n"}


def setup(root):
    for rel, text in JOHNS.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    git(root, "add", ".")
    git(root, "-c", "user.name=John", "-c", "user.email=j@x", "commit", "-q", "-m", "vault backup")


@pytest.fixture
def server(tmp_path):
    with Server(tmp_path, profiles_text=profiles()) as s:
        setup(s.vault)
        yield s


def create(server, token, path, content="draft\n"):
    [(ok, r)] = server.calls(token, ("create_note", {"path": path, "content": content}))
    assert ok, r


def delete(server, token, reason="duplicate of the wiki page", **kw):
    [(ok, r)] = server.calls(token, ("delete_note", {"reason": reason, **kw}))
    return ok, r


def snapshot(root):
    return (sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if ".git" not in p.parts),
            git(root, "rev-parse", "HEAD"))


# ---- what can be deleted beyond the own folder ---------------------------------------------------------

def test_agent_created_note_anywhere_is_deletable_with_reason_in_commit(server):
    root = server.vault
    create(server, CAI, "Projects/Vault/sweep-draft.md")
    ok, r = delete(server, CAI, path="Projects/Vault/sweep-draft.md", reason="facts moved\ninto wiki/books.md")
    assert ok, r
    [d] = r["deleted"]
    assert r["reason"] == "facts moved into wiki/books.md" and d["committed"] and d["saved_first"] is None
    assert not (root / "Projects/Vault/sweep-draft.md").exists()
    assert git(root, "log", "-1", "--format=%an|%s|%b", d["commit"]).strip() == \
        "claude-ai|claude-ai: delete Projects/Vault/sweep-draft.md|Reason: facts moved into wiki/books.md"
    git(root, "checkout", f"{d['commit']}^", "--", "Projects/Vault/sweep-draft.md")
    assert (root / "Projects/Vault/sweep-draft.md").read_text() == "draft\n"


def test_another_agents_note_is_deletable_where_writable(server):
    create(server, MUSE, "TODOs/muse-list.md")
    ok, r = delete(server, CAI, path="TODOs/muse-list.md")
    assert ok, r


def test_johns_note_is_refused(server):
    root = server.vault
    before = snapshot(root)
    for path in ("Notes/john.md", "Projects/Plan.md"):
        ok, err = delete(server, CAI, path=path)
        assert not ok and "John wrote it" in err, path
    assert snapshot(root) == before
    line = [l for l in server.audit_lines() if l["tool"] == "delete_note"][-1]
    assert line["outcome"] == "denied"


def test_note_an_agent_edited_but_john_created_is_still_johns(server):
    server.calls(CAI, ("append_note", {"path": "Notes/john.md", "content": "agent line"}))
    ok, err = delete(server, CAI, path="Notes/john.md")
    assert not ok and "John wrote it" in err


def test_uncommitted_note_outside_own_folder_counts_as_johns(server):
    (server.vault / "Notes/fresh.md").write_text("John, not backed up yet\n")
    ok, err = delete(server, CAI, path="Notes/fresh.md")
    assert not ok and "John wrote it" in err and (server.vault / "Notes/fresh.md").exists()


def test_johns_notes_setting_opens_a_folder(tmp_path):
    with Server(tmp_path, profiles_text=profiles('delete:\n  johns_notes: ["Projects/"]')) as s:
        setup(s.vault)
        assert delete(s, CAI, path="Projects/Plan.md")[0]
        assert not delete(s, CAI, path="Notes/john.md")[0]


@pytest.mark.parametrize("path", ["About Me/x.md", "wiki/books.md", "wiki/sub/x.md", "AGENTS.md", "index.md",
                                  "WIKI/books.md"])
def test_protected_paths_are_refused_even_if_an_agent_wrote_them(server, path):
    root = server.vault
    if not (root / path).exists():
        create(server, CAI, path)
    before = snapshot(root)
    ok, err = delete(server, CAI, path=path)
    assert not ok and "protected" in err, (path, err)
    assert snapshot(root) == before


def test_protected_list_is_configurable(tmp_path):
    with Server(tmp_path, profiles_text=profiles('delete:\n  protected: ["Projects/Keep/"]')) as s:
        setup(s.vault)
        create(s, CAI, "wiki/old-page.md")
        create(s, CAI, "Projects/Keep/x.md")
        assert delete(s, CAI, path="wiki/old-page.md")[0]
        assert "protected" in delete(s, CAI, path="Projects/Keep/x.md")[1]


def test_write_rules_still_win(server):
    root = server.vault
    for path in ("agents/muse/m.md", "Private/s.md", "agents/ACCESS.md"):
        ok, _ = delete(server, CAI, path=path)
        assert not ok and (path == "agents/ACCESS.md" or (root / path).exists()), path


def test_delete_allow_limits_where(server):
    create(server, NARROW, "Projects/n.md")
    create(server, NARROW, "Notes/n.md")
    assert delete(server, NARROW, path="Projects/n.md")[0]
    ok, err = delete(server, NARROW, path="Notes/n.md")
    assert not ok and "only in your own folder" in err


def test_without_delete_allow_only_own_folder(server):
    create(server, MUSE, "Projects/m.md")
    ok, err = delete(server, MUSE, path="Projects/m.md")
    assert not ok and "only in your own folder, agents/muse/" in err


# ---- reason and batches --------------------------------------------------------------------------------

@pytest.mark.parametrize("reason", ["", "   ", "x" * 301])
def test_reason_is_required_and_short(server, reason):
    create(server, CAI, "agents/claude-ai/a.md")
    ok, err = delete(server, CAI, reason=reason, path="agents/claude-ai/a.md")
    assert not ok and "reason" in err.lower() and (server.vault / "agents/claude-ai/a.md").exists()


def test_batch_each_note_its_own_commit(server):
    root = server.vault
    paths = [f"Projects/d{i}.md" for i in range(3)]
    for p in paths:
        create(server, CAI, p)
    ok, r = delete(server, CAI, paths=paths)
    assert ok and [d["path"] for d in r["deleted"]] == paths and r["failed"] == []
    for d in r["deleted"]:
        assert git(root, "show", "--name-only", "--format=", d["commit"]).split() == [d["path"]]
    line = [l for l in server.audit_lines() if l["tool"] == "delete_note"][-1]
    assert line["notes"] == paths and line["commits"] == [d["commit"] for d in r["deleted"]]


def test_path_and_paths_combine_and_duplicates_count_once(server):
    create(server, CAI, "Projects/a.md")
    create(server, CAI, "Projects/b.md")
    ok, r = delete(server, CAI, path="Projects/a.md", paths=["Projects/b.md", "Projects/a.md"])
    assert ok and [d["path"] for d in r["deleted"]] == ["Projects/a.md", "Projects/b.md"]


def test_too_many_per_call_deletes_nothing(server):
    root = server.vault
    paths = [f"agents/claude-ai/x{i}.md" for i in range(6)]
    for p in paths:
        create(server, CAI, p)
    before = snapshot(root)
    ok, err = delete(server, CAI, paths=paths)
    assert not ok and "limit 5" in err and snapshot(root) == before


def test_one_refusal_in_a_batch_deletes_nothing(server):
    root = server.vault
    create(server, CAI, "Projects/ok.md")
    before = snapshot(root)
    ok, err = delete(server, CAI, paths=["Projects/ok.md", "Notes/john.md"])
    assert not ok and "John wrote it" in err and snapshot(root) == before


def test_daily_limit_outside_own_folder_only(tmp_path):
    with Server(tmp_path, profiles_text=profiles("delete:\n  per_day: 2")) as s:
        setup(s.vault)
        for i in range(3):
            create(s, CAI, f"Projects/p{i}.md")
            create(s, CAI, f"agents/claude-ai/o{i}.md")
        assert delete(s, CAI, paths=["Projects/p0.md", "agents/claude-ai/o0.md"])[0]
        ok, err = delete(s, CAI, paths=["Projects/p1.md", "Projects/p2.md"])     # 1 used + 2 > 2
        assert not ok and "Daily limit" in err and "has deleted 1" in err
        assert (s.vault / "Projects/p1.md").exists()
        assert delete(s, CAI, path="Projects/p1.md")[0]
        assert not delete(s, CAI, path="Projects/p2.md")[0]
        assert delete(s, CAI, paths=["agents/claude-ai/o1.md", "agents/claude-ai/o2.md"])[0]   # own folder: no cap


def test_per_agent_daily_limit_overrides(tmp_path):
    text = profiles().replace("    delete_allow: all\n", "    delete_allow: all\n    delete_per_day: 0\n")
    with Server(tmp_path, profiles_text=text) as s:
        setup(s.vault)
        create(s, CAI, "Projects/p.md")
        create(s, CAI, "agents/claude-ai/o.md")
        assert "Daily limit" in delete(s, CAI, path="Projects/p.md")[1]
        assert delete(s, CAI, path="agents/claude-ai/o.md")[0]


# ---- recent_deletes ------------------------------------------------------------------------------------

def test_recent_deletes_lists_agent_deletes_with_reason_and_restore(server):
    root = server.vault
    create(server, CAI, "Projects/gone.md")
    _, r = delete(server, CAI, path="Projects/gone.md", reason="merged into Plan")
    git(root, "rm", "-q", "Notes/john.md")
    git(root, "-c", "user.name=thinkpad vault backup", "-c", "user.email=j@x", "commit", "-q", "-m", "vault backup")
    [(ok, out)] = server.calls(CAI, ("recent_deletes", {}))
    assert ok and out["count"] == 1
    [e] = out["deletes"]
    sha = r["deleted"][0]["commit"]
    assert (e["path"], e["deleted_by"], e["reason"], e["commit"]) == ("Projects/gone.md", "claude-ai",
                                                                     "merged into Plan", sha)
    assert e["restore"] == f"git checkout {sha}^ -- 'Projects/gone.md'"
    [(ok, out)] = server.calls(CAI, ("recent_deletes", {"agents_only": False}))
    assert [e["path"] for e in out["deletes"]] == ["Notes/john.md", "Projects/gone.md"]
    assert out["deletes"][0]["deleted_by"] == "John (thinkpad vault backup)"


def test_recent_deletes_only_shows_what_the_caller_can_read(server):
    create(server, CAI, "Projects/gone.md")
    assert delete(server, CAI, path="Projects/gone.md")[0]
    [(ok, out)] = server.calls(MUSE, ("recent_deletes", {}))   # muse reads index.md, TODOs/, Projects/, agents/muse/
    assert ok and [e["path"] for e in out["deletes"]] == ["Projects/gone.md"]
    create(server, CAI, "Notes/n.md")
    assert delete(server, CAI, path="Notes/n.md")[0]
    [(ok, out)] = server.calls(MUSE, ("recent_deletes", {}))
    assert [e["path"] for e in out["deletes"]] == ["Projects/gone.md"]


# ---- config, whoami and guide ----------------------------------------------------------------------------

def test_defaults():
    p = Profiles.parse(profiles()).get("claude-ai")
    assert p.delete_policy.protected == DEFAULT_DELETE_PROTECTED
    assert (p.delete_policy.per_call, p.deletes_per_day, p.delete_policy.johns_notes) == (5, 20, ())
    assert Profiles.parse(profiles()).get("muse").delete_allow == []


@pytest.mark.parametrize("section", ["delete: [x]", "delete:\n  per_day: -1", "delete:\n  per_call: yes",
                                     "delete:\n  protect: [x]"])
def test_bad_config_is_refused(section):
    with pytest.raises(ValueError):
        Profiles.parse(profiles(section))


def test_whoami_shows_delete_scope_only_when_it_has_one(server):
    [(ok, me)] = server.calls(CAI, ("whoami", {}))
    assert me["delete_allow"] == ["/"] and me["delete_limits"] == {"per_call": 5, "per_day": 20}
    assert set(me["delete_protected"]) == set(DEFAULT_DELETE_PROTECTED)
    [(ok, me)] = server.calls(MUSE, ("whoami", {}))
    assert "delete_allow" not in me and "delete_limits" not in me


def test_guide():
    ps = Profiles.parse(profiles())
    g = render(ps.get("claude-ai"))
    assert "Deleting beyond your own folder" in g and "not notes John wrote" in g and "`wiki/`" in g
    assert "At most 5 per call and 20 a day" in g and "recent_deletes" in g
    assert "Deleting beyond" not in render(ps.get("muse"))
