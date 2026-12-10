"""move_note: moving and renaming notes, with the same guardrails as deletes (move_allow, protected paths at
both ends, notes John wrote, per-call and per-day limits, a required reason), one commit per move, and every
link to the moved note kept working."""

import pytest
from test_phase6 import Server, git

from vault_mcp import links
from vault_mcp.guide import render
from vault_mcp.profiles import DEFAULT_MOVE_PROTECTED, Profiles, hash_token

CAI, MUSE, NARROW = "t-claude-ai", "t-muse", "t-narrow"


def profiles(move_section: str = "") -> str:
    return f"""
global_deny: ["Private/"]
{move_section}
agents:
  claude-ai:
    token_sha256: {hash_token(CAI)}
    read_allow: all
    write_allow: all
    write_deny: ["agents/muse/"]
    delete_allow: all
    move_allow: all
  muse:
    token_sha256: {hash_token(MUSE)}
    read_allow: ["index.md"]
    write_allow: ["TODOs/", "agents/muse/", "Projects/"]
  narrow:
    token_sha256: {hash_token(NARROW)}
    read_allow: all
    write_allow: all
    move_allow: ["Projects/"]
"""


JOHNS = {"Notes/john.md": "John, see [[Draft]]\n", "Projects/Plan.md": "John's plan\n", "About Me/profile.md": "me\n",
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


def move(server, token, reason="filed under its project", **kw):
    [(ok, r)] = server.calls(token, ("move_note", {"reason": reason, **kw}))
    return ok, r


def snapshot(root):
    files = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if ".git" not in p.parts)
    return files, {f: (root / f).read_bytes() for f in files if (root / f).is_file()}, git(root, "rev-parse", "HEAD")


# ---- link rewriting (links.py) --------------------------------------------------------------------------

def rw(text, src, old, new, paths, source_after=None):
    before = links.Index(paths)
    return links.rewrite(text, src, source_after or src, old, new, before, before.moved(old, new))


PATHS = ["Notes/Draft.md", "Notes/Other.md", "Projects/Plan.md", "index.md"]


def test_bare_link_survives_a_folder_move_untouched():
    r = rw("see [[Draft]] and [[Draft|the draft]]", "index.md", "Notes/Draft.md", "Archive/Draft.md", PATHS)
    assert r.text == "see [[Draft]] and [[Draft|the draft]]" and r.changed == 0


def test_rename_rewrites_every_form_and_keeps_headings_aliases_and_embeds():
    text = ("[[Draft]] [[draft#Plan|alias]] ![[Draft]] [[Notes/Draft]] [[Notes/Draft.md]] [[Other]] "
            "[x](Notes/Draft.md) [y](<Notes/Draft.md#Top>) [z](Notes/Draft.md \"t\")")
    r = rw(text, "index.md", "Notes/Draft.md", "Projects/Final Plan v2.md", PATHS)
    assert r.text == ("[[Final Plan v2]] [[Final Plan v2#Plan|alias]] ![[Final Plan v2]] [[Projects/Final Plan v2]] "
                      "[[Projects/Final Plan v2.md]] [[Other]] [x](Projects/Final%20Plan%20v2.md) "
                      "[y](<Projects/Final Plan v2.md#Top>) [z](Projects/Final%20Plan%20v2.md \"t\")")
    assert r.changed == 8


def test_relative_markdown_links_from_and_to_the_moved_note():
    r = rw("[o](Other.md) [p](../Projects/Plan.md)", "Notes/Draft.md", "Notes/Draft.md", "Archive/Old/Draft.md",
           PATHS, source_after="Archive/Old/Draft.md")
    assert r.text == "[o](../../Notes/Other.md) [p](../../Projects/Plan.md)"
    r = rw("[d](Draft.md)", "Notes/Other.md", "Notes/Draft.md", "Archive/Draft.md", PATHS)
    assert r.text == "[d](../Archive/Draft.md)"


def test_new_name_shared_with_another_note_uses_a_full_path():
    paths = PATHS + ["Archive/Plan.md"]
    r = rw("[[Draft]]", "index.md", "Notes/Draft.md", "Notes/Plan.md", paths)
    assert r.text == "[[Notes/Plan]]"


def test_links_to_another_note_keep_pointing_at_it():
    # [[Plan]] meant Projects/Plan.md; a note called Plan moving into the linking note's folder would steal it.
    r = rw("[[Plan]]", "Notes/Other.md", "Notes/Draft.md", "Notes/Plan.md", PATHS)
    assert r.text == "[[Projects/Plan]]"


def test_code_web_links_and_dangling_links_are_left_alone():
    text = "`[[Draft]]`\n```\n[[Draft]]\n```\n[w](https://x.com/Draft.md) [[Missing]] [[#Heading]] ![i](Draft.png)\n[[Draft]]"
    r = rw(text, "index.md", "Notes/Draft.md", "Notes/Renamed.md", PATHS)
    assert r.text == text.rsplit("[[Draft]]", 1)[0] + "[[Renamed]]" and r.changed == 1


# ---- the tool ----------------------------------------------------------------------------------------

def test_move_is_one_commit_with_reason_and_links_updated(server):
    root = server.vault
    body = "".join(f"line {i} of a longer note\n" for i in range(20))
    create(server, CAI, "Notes/Draft.md", body + "draft, see [o](../index.md)\n")
    create(server, CAI, "Projects/ref.md", "uses [[Draft]] and [d](../Notes/Draft.md)\n")
    ok, r = move(server, CAI, source="Notes/Draft.md", destination="Projects/Vault/Sweep plan.md",
                 reason="belongs with\nthe project")
    assert ok, r
    [m] = r["moved"]
    assert r["reason"] == "belongs with the project" and m["committed"] and m["from"] == "Notes/Draft.md"
    assert sorted(m["links_updated"]) == ["Notes/john.md", "Projects/ref.md"]
    assert not (root / "Notes/Draft.md").exists()
    assert (root / "Projects/Vault/Sweep plan.md").read_text() == body + "draft, see [o](../../index.md)\n"
    assert (root / "Projects/ref.md").read_text() == "uses [[Sweep plan]] and [d](Vault/Sweep%20plan.md)\n"
    assert (root / "Notes/john.md").read_text() == "John, see [[Sweep plan]]\n"
    assert git(root, "log", "-1", "--format=%an|%s", m["commit"]).strip() == \
        "claude-ai|claude-ai: move Notes/Draft.md -> Projects/Vault/Sweep plan.md"
    body = git(root, "log", "-1", "--format=%b", m["commit"])
    assert "Reason: belongs with the project" in body and "Moved-from: Notes/Draft.md" in body
    files = set(git(root, "show", "--no-renames", "--name-only", "--format=", m["commit"]).splitlines())
    assert files == {"Notes/john.md", "Projects/ref.md", "Notes/Draft.md", "Projects/Vault/Sweep plan.md"}
    # history follows the note, and one revert undoes the whole move
    assert "create Notes/Draft.md" in git(root, "log", "--follow", "--format=%s", "--", "Projects/Vault/Sweep plan.md")
    git(root, "-c", "user.name=John", "-c", "user.email=j@x", "revert", "--no-edit", m["commit"])
    assert (root / "Notes/Draft.md").exists() and (root / "Notes/john.md").read_text() == "John, see [[Draft]]\n"


def test_destination_folder_keeps_the_name(server):
    create(server, CAI, "Notes/Draft.md")
    ok, r = move(server, CAI, source="Notes/Draft.md", destination="Archive/2026/")
    assert ok and r["moved"][0]["to"] == "Archive/2026/Draft.md", r
    assert (server.vault / "Archive/2026/Draft.md").exists()


def test_uncommitted_edits_are_saved_first_not_in_the_move(server):
    root = server.vault
    create(server, CAI, "Notes/Draft.md")
    (root / "Notes/john.md").write_text("John, see [[Draft]]\nedited on phone\n")
    ok, r = move(server, CAI, source="Notes/Draft.md", destination="Notes/Renamed.md")
    assert ok, r
    m = r["moved"][0]
    assert m["saved_first"] and git(root, "log", "-1", "--format=%an|%s", m["saved_first"]).strip() == \
        "vault-mcp|vault-mcp: save before move by claude-ai"
    diff = git(root, "show", "--format=", m["commit"], "--", "Notes/john.md")
    assert "+John, see [[Renamed]]" in diff and "+edited on phone" not in diff


def test_never_overwrites(server):
    create(server, CAI, "Notes/Draft.md")
    create(server, CAI, "Notes/Other.md")
    before = snapshot(server.vault)
    ok, err = move(server, CAI, source="Notes/Draft.md", destination="Notes/Other.md")
    assert not ok and "already exists" in err and snapshot(server.vault) == before


def test_case_only_clash_with_an_existing_folder_is_refused(server):
    create(server, CAI, "Notes/Draft.md")
    ok, err = move(server, CAI, source="Notes/Draft.md", destination="projects/Draft.md")
    assert not ok and "'Projects'" in err
    ok, r = move(server, CAI, source="Notes/Draft.md", destination="Notes/draft.md")   # renaming its own case is fine
    assert ok, r


def test_johns_note_is_refused_unless_johns_notes_covers_it(server, tmp_path):
    before = snapshot(server.vault)
    ok, err = move(server, CAI, source="Notes/john.md", destination="Notes/j.md")
    assert not ok and "John wrote it" in err and snapshot(server.vault) == before
    with Server(tmp_path / "b", profiles_text=profiles('move:\n  johns_notes: ["Notes/"]')) as s:
        setup(s.vault)
        assert move(s, CAI, source="Notes/john.md", destination="Notes/j.md")[0]


def test_moving_does_not_make_johns_note_agent_created(tmp_path):
    with Server(tmp_path, profiles_text=profiles('move:\n  johns_notes: ["Notes/"]')) as s:
        setup(s.vault)
        assert move(s, CAI, source="Notes/john.md", destination="Notes/j.md")[0]
        assert move(s, CAI, source="Notes/j.md", destination="Notes/k.md")[0]
        [(ok, err)] = s.calls(CAI, ("delete_note", {"path": "Notes/k.md", "reason": "x"}))
        assert not ok and "John wrote it" in err
        [(ok, r)] = s.calls(CAI, ("recent_deletes", {}))
        assert ok and r["deletes"] == []            # moves aren't deletes
        [(ok, r)] = s.calls(CAI, ("recent_moves", {}))
        assert [(m["from"], m["to"]) for m in r["moves"]] == [("Notes/j.md", "Notes/k.md"), ("Notes/john.md", "Notes/j.md")]
        assert r["moves"][0]["undo"].startswith("git revert ")


@pytest.mark.parametrize("src,dst", [("wiki/a.md", "Notes/a.md"), ("Notes/a.md", "wiki/a.md"),
                                     ("Notes/a.md", "About Me/a.md"), ("Notes/a.md", "WIKI/sub/a.md")])
def test_protected_at_either_end_is_refused(server, src, dst):
    create(server, CAI, src)
    before = snapshot(server.vault)
    ok, err = move(server, CAI, source=src, destination=dst)
    assert not ok and "protected" in err and snapshot(server.vault) == before


def test_without_move_allow_only_own_folder(server):
    create(server, MUSE, "agents/muse/a.md", "see [[b]]\n")
    create(server, MUSE, "agents/muse/b.md")
    ok, r = move(server, MUSE, source="agents/muse/b.md", destination="agents/muse/old/c.md")
    assert ok, r
    assert (server.vault / "agents/muse/a.md").read_text() == "see [[c]]\n"
    ok, err = move(server, MUSE, source="agents/muse/a.md", destination="Projects/a.md")
    assert not ok and "only within your own folder" in err


def test_move_allow_covers_both_ends(server):
    create(server, CAI, "Projects/a.md")
    ok, err = move(server, NARROW, source="Projects/a.md", destination="Notes/a.md")
    assert not ok and "only within your own folder" in err
    assert move(server, NARROW, source="Projects/a.md", destination="Projects/Done/a.md")[0]


def test_note_it_cannot_edit_that_links_blocks_the_move(server):
    root = server.vault
    create(server, CAI, "Notes/Draft.md")
    (root / "agents/muse/m.md").write_text("muse links [[Draft]]\n")
    (root / "Private/s.md").write_text("private [[Draft]]\n")
    before = snapshot(root)
    ok, err = move(server, CAI, source="Notes/Draft.md", destination="Notes/Renamed.md")
    assert not ok and "2 note(s) you can't edit" in err and "agents/muse/m.md" in err and "Private" not in err
    assert snapshot(root) == before
    assert move(server, CAI, source="Notes/Draft.md", destination="Archive/")[0]   # bare links survive: fine


def test_reason_and_limits(server, tmp_path):
    create(server, CAI, "Notes/a.md")
    assert "reason" in move(server, CAI, reason="  ", source="Notes/a.md", destination="Notes/b.md")[1]
    many = [{"source": f"Notes/x{i}.md", "destination": f"Notes/y{i}.md"} for i in range(11)]
    assert "limit 10" in move(server, CAI, moves=many)[1]
    with Server(tmp_path / "b", profiles_text=profiles("move:\n  per_day: 2")) as s:
        setup(s.vault)
        for n in "abc":
            create(s, CAI, f"Notes/{n}.md")
        ok, r = move(s, CAI, moves=[{"source": "Notes/a.md", "destination": "Notes/a2.md"},
                                    {"source": "Notes/b.md", "destination": "Notes/b2.md"}])
        assert ok and len(r["moved"]) == 2
        ok, err = move(s, CAI, source="Notes/c.md", destination="Notes/c2.md")
        assert not ok and "Daily limit" in err
        create(s, CAI, "agents/claude-ai/x.md")
        assert move(s, CAI, source="agents/claude-ai/x.md", destination="agents/claude-ai/y.md")[0]  # own folder: free


def test_batch_is_checked_before_anything_moves(server):
    create(server, CAI, "Notes/a.md")
    before = snapshot(server.vault)
    ok, err = move(server, CAI, moves=[{"source": "Notes/a.md", "destination": "Notes/b.md"},
                                       {"source": "Notes/john.md", "destination": "Notes/j.md"}])
    assert not ok and "John wrote it" in err and snapshot(server.vault) == before


def test_profile_parsing_and_whoami(server):
    p = Profiles.parse(profiles()).get("claude-ai")
    assert p.move_policy.protected == DEFAULT_MOVE_PROTECTED
    assert (p.move_policy.per_call, p.moves_per_day) == (10, 50)
    assert Profiles.parse(profiles()).get("muse").move_allow == []
    with pytest.raises(ValueError):
        Profiles.parse(profiles("move:\n  bogus: 1"))
    [(ok, me)] = server.calls(CAI, ("whoami", {}))
    assert me["move_allow"] == ["/"] and me["move_limits"] == {"per_call": 10, "per_day": 50}
    [(_, me)] = server.calls(MUSE, ("whoami", {}))
    assert "move_allow" not in me
    g = render(p)
    assert "Moving and renaming beyond your own folder" in g and "There's no rename or move" not in g
