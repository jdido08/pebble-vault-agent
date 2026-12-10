import os

import pytest

from vault_mcp.profiles import Profile, Profiles, hash_token
from vault_mcp.vault import Denied, Vault, VaultError, version_of

HAROLD = Profile(
    name="harold",
    token_sha256=hash_token("t-harold"),
    read=["**"],
    write=["agents/harold/**", "agents/inbox/**"],
)
NARROW = Profile(
    name="narrow",
    token_sha256=hash_token("t-narrow"),
    read=["about-me/**", "Archive/The Shape of Stories/**"],
    write=["agents/narrow/**"],
    deny=["about-me/secret.md"],
)


@pytest.fixture
def root(tmp_path):
    files = {
        "AGENTS.md": "rules",
        "Qualia Interview.md": "Interview notes about Qualia",
        "about-me/profile.md": "John Mike, Pittsburgh",
        "about-me/secret.md": "hidden",
        "Personal/Taxes/2025.md": "taxes",
        "Archive/The Shape of Stories/plan.md": "TSOS plan",
        "agents/harold/memory.md": "harold memory",
        ".obsidian/app.json": "{}",
        ".git/config": "[core]",
        "image.png": "png",
    }
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    outside = tmp_path.parent / "outside.md"
    outside.write_text("outside the vault")
    os.symlink(outside, tmp_path / "escape.md")
    return tmp_path


def v(root, profile=HAROLD):
    return Vault(root, profile)


# ---- reading ---------------------------------------------------------------

def test_read_returns_content_and_version(root):
    r = v(root).read_note("about-me/profile.md")
    assert r["content"] == "John Mike, Pittsburgh"
    assert r["version"] == version_of(b"John Mike, Pittsburgh")


@pytest.mark.parametrize("bad", ["../outside.md", "about-me/../../outside.md", "/etc/passwd", "a\x00b.md"])
def test_read_refuses_escaping_paths(root, bad):
    with pytest.raises(VaultError):
        v(root).read_note(bad)


def test_read_refuses_symlink_out_of_vault(root):
    with pytest.raises(Denied, match="No note at 'escape.md'"):
        v(root).read_note("escape.md")


@pytest.mark.parametrize("hidden", [".obsidian/app.json", ".git/config"])
def test_read_refuses_system_folders_even_with_read_all(root, hidden):
    with pytest.raises(Denied, match="No note at"):
        v(root).read_note(hidden)


def test_narrow_profile_reads_only_its_folders(root):
    vn = v(root, NARROW)
    assert vn.read_note("about-me/profile.md")["content"]
    assert vn.read_note("Archive/The Shape of Stories/plan.md")["content"]
    for path in ["Personal/Taxes/2025.md", "AGENTS.md", "about-me/secret.md"]:
        with pytest.raises(Denied, match="No note at"):
            vn.read_note(path)


# ---- listing and search --------------------------------------------------------

def test_list_root_hides_system_folders(root):
    r = v(root).list_folder("")
    assert ".obsidian/" not in r["folders"] and ".git/" not in r["folders"]
    assert "about-me/" in r["folders"]
    assert "image.png" in r["other_files"]


def test_narrow_list_shows_only_reachable_folders(root):
    r = v(root, NARROW).list_folder("")
    assert sorted(r["folders"]) == ["Archive/", "about-me/"]
    assert r["notes"] == []
    assert v(root, NARROW).list_folder("Archive")["folders"] == ["Archive/The Shape of Stories/"]
    with pytest.raises(VaultError):
        v(root, NARROW).list_folder("Personal")


def test_search_finds_titles_and_lines(root):
    r = v(root).search_notes("qualia")
    assert [x["path"] for x in r["results"]] == ["Qualia Interview.md"]
    assert r["results"][0]["title_match"] is True


def test_search_never_returns_unreadable_notes(root):
    assert v(root, NARROW).search_notes("taxes")["results"] == []
    assert v(root, NARROW).search_notes("hidden")["results"] == []


def test_symlinks_skipped_in_search(root):
    assert v(root).search_notes("outside the vault")["results"] == []


def test_recent_changes(root):
    paths = [n["path"] for n in v(root).recent_changes(days=1)["notes"]]
    assert "about-me/profile.md" in paths and ".obsidian/app.json" not in paths


# ---- writing -----------------------------------------------------------------

def test_write_creates_in_allowed_folder(root):
    r = v(root).write_note("agents/inbox/2026-10-18-hello.md", "hi")
    assert r["created"] is True
    assert (root / "agents/inbox/2026-10-18-hello.md").read_text() == "hi"
    assert not [p for p in (root / "agents/inbox").iterdir() if p.name.endswith(".tmp")]


@pytest.mark.parametrize("path", ["Qualia Interview.md", "about-me/new.md", "agents/claude-code/x.md",
                                  ".obsidian/x.md", "agents/harold/../../AGENTS.md"])
def test_write_refused_outside_allowed_folders(root, path):
    with pytest.raises(VaultError):
        v(root).write_note(path, "nope")


def test_write_only_markdown(root):
    with pytest.raises(VaultError, match="Markdown"):
        v(root).write_note("agents/harold/script.py", "x")


def test_replace_requires_current_version(root):
    vh = v(root)
    with pytest.raises(VaultError, match="Read it first"):
        vh.write_note("agents/harold/memory.md", "new")
    with pytest.raises(VaultError, match="changed since"):
        vh.write_note("agents/harold/memory.md", "new", version="0000000000000000")
    ver = vh.read_note("agents/harold/memory.md")["version"]
    assert vh.write_note("agents/harold/memory.md", "new", version=ver)["created"] is False
    assert (root / "agents/harold/memory.md").read_text() == "new"


def test_write_refuses_symlink_target(root):
    (root / "agents/harold").mkdir(exist_ok=True)
    os.symlink(root / "AGENTS.md", root / "agents/harold/link.md")
    with pytest.raises(VaultError):
        v(root).write_note("agents/harold/link.md", "x", version=version_of(b"rules"))
    assert (root / "AGENTS.md").read_text() == "rules"


def test_write_size_limit(root):
    with pytest.raises(VaultError, match="too large"):
        v(root).write_note("agents/harold/big.md", "x" * 1_000_001)


# ---- profiles ----------------------------------------------------------------

def test_profiles_load_and_token_lookup(tmp_path):
    cfg = tmp_path / "profiles.yaml"
    cfg.write_text(f"""
agents:
  harold:
    token_sha256: {hash_token("secret")}
    read: ["**"]
    write: ["agents/harold/**"]
""")
    ps = Profiles.load(cfg)
    assert ps.for_token("secret").name == "harold"
    assert ps.for_token("wrong") is None
    assert ps.for_token(None) is None


def test_identify_by_tailnet_ip():
    ps = Profiles([
        Profile("harold", None, read=["**"], tailnet_ips=["100.64.0.20"]),
        Profile("claude-code", hash_token("cc"), read=["**"]),
    ])
    assert ps.identify(None, "100.64.0.20").name == "harold"
    assert ps.identify(None, "100.64.0.30") is None          # another tailnet device, no token
    assert ps.identify(None, None) is None
    assert ps.identify("cc", "100.64.0.20").name == "claude-code"  # a token always decides
    assert ps.identify("wrong", "100.64.0.20") is None         # a bad token isn't rescued by the address
    assert ps.for_token("anything") is None or ps.for_token("anything").name != "harold"


def test_missing_note_is_not_found(root):
    from vault_mcp.vault import NotFound
    with pytest.raises(NotFound):
        v(root).read_note("agents/harold/new.md")
