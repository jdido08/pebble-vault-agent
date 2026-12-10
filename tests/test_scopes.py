"""Phase 1 read scopes: global_deny, read_allow/read_deny, scope applied to every tool, path safety."""

import os

import pytest

from vault_mcp.profiles import Profile, Profiles, hash_token
from vault_mcp.vault import Denied, NotFound, Vault, VaultError

CONFIG = """
global_deny: ["Personal/"]
agents:
  # Shaped like the live profiles: legacy glob keys.
  harold:
    tailnet_ips: ["100.64.0.20"]
    read: ["**"]
    write: ["agents/harold/**", "agents/inbox/**"]
  claude-code:
    token_sha256: {cc}
    read: ["**"]
    write: ["agents/claude-code/**", "agents/inbox/**"]
  # New folder scopes.
  duet:
    token_sha256: {duet}
    read_allow: ["about-me/", "TODOs/", "Ideas/", "Personal/"]   # Personal/ is globally denied anyway
    read_deny: ["about-me/secret.md", "ideas/private/"]           # case differs from the folder on disk
    write: ["agents/duet/**", "about-me/**"]
"""


@pytest.fixture
def root(tmp_path):
    vault = tmp_path / "vault"
    files = {
        "AGENTS.md": "rules",
        "about-me/profile.md": "John Mike, Pittsburgh",
        "about-me/secret.md": "the hidden needle",
        "TODOs/2026-11-07 to 2026-11-14.md": "this week",
        "Ideas/GovGraph.md": "graph idea",
        "Ideas/Private/stealth.md": "stealth needle",
        "Personal/Taxes/2025.md": "taxes needle",
        "Archive/old.md": "archive needle",
        ".obsidian/app.json": "{}",
        ".trash/gone.md": "trash needle",
    }
    for rel, text in files.items():
        p = vault / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside/secret.md").write_text("outside needle")
    os.symlink(tmp_path / "outside/secret.md", vault / "about-me/escape.md")    # file link out of the vault
    os.symlink(tmp_path / "outside", vault / "about-me/outdir")                 # folder link out of the vault
    os.symlink(vault / "Personal/Taxes/2025.md", vault / "about-me/taxes.md")   # in-vault link to a denied note
    os.symlink(vault / "TODOs/2026-11-07 to 2026-11-14.md", vault / "about-me/week.md")  # in-vault, in scope
    return vault


@pytest.fixture
def profiles(tmp_path):
    cfg = tmp_path / "profiles.yaml"
    cfg.write_text(CONFIG.format(cc=hash_token("cc"), duet=hash_token("duet")))
    return Profiles.load(cfg)


def as_(root, profiles, token=None, ip=None):
    return Vault(root, profiles.identify(token, ip))


def missing_message(vault, path):
    with pytest.raises(NotFound) as e:
        vault.read_note(path)
    return str(e.value)


# ---- 1. config -----------------------------------------------------------------

def test_global_deny_merges_with_defaults(profiles):
    duet = profiles.for_token("duet")
    assert duet.global_deny[:3] == (".git/", ".obsidian/", ".trash/")
    assert "Personal/" in duet.global_deny


def test_global_deny_beats_read_allow(root, profiles):
    duet = as_(root, profiles, "duet")
    with pytest.raises(Denied):
        duet.read_note("Personal/Taxes/2025.md")
    with pytest.raises(Denied):
        duet.list_folder("Personal")


def test_deny_wins_inside_allowed_folder(root, profiles):
    duet = as_(root, profiles, "duet")
    assert duet.read_note("about-me/profile.md")["content"] == "John Mike, Pittsburgh"
    with pytest.raises(Denied):
        duet.read_note("about-me/secret.md")


def test_legacy_profiles_keep_their_behaviour(root, profiles):
    for vault in (as_(root, profiles, ip="100.64.0.20"), as_(root, profiles, "cc")):
        assert vault.read_note("AGENTS.md")["content"] == "rules"
        assert vault.read_note("Archive/old.md")["content"] == "archive needle"
        assert vault.read_note("Ideas/Private/stealth.md")
        assert "Archive/" in vault.list_folder("")["folders"]
        with pytest.raises(Denied):
            vault.read_note(".obsidian/app.json")
    harold = as_(root, profiles, ip="100.64.0.20")
    assert harold.write_note("agents/harold/x.md", "x")["created"] is True
    with pytest.raises(VaultError, match="Not allowed to write"):
        harold.write_note("agents/claude-code/x.md", "x")


def test_live_shaped_profiles_without_global_deny(tmp_path, root):
    """The live profiles.yaml has no global_deny key: only the defaults apply, and Personal/ stays readable."""
    cfg = tmp_path / "live.yaml"
    cfg.write_text(f"agents:\n  claude-code:\n    token_sha256: {hash_token('cc')}\n    read: ['**']\n")
    vault = as_(root, Profiles.load(cfg), "cc")
    assert vault.read_note("Personal/Taxes/2025.md")["content"] == "taxes needle"
    with pytest.raises(Denied):
        vault.read_note(".trash/gone.md")


# ---- 2 and 5. scope applied to every tool -------------------------------------------

DENIED_FOR_DUET = ["about-me/secret.md", "Ideas/Private/stealth.md", "Personal/Taxes/2025.md",
                   "Archive/old.md", "AGENTS.md", ".trash/gone.md"]


@pytest.mark.parametrize("path", DENIED_FOR_DUET)
def test_denied_read_looks_exactly_like_missing(root, profiles, path):
    duet = as_(root, profiles, "duet")
    assert missing_message(duet, path) == f"No note at '{path}'."
    with pytest.raises(Denied):
        duet.read_note(path)


def test_denied_and_missing_errors_are_identical(root, profiles):
    duet = as_(root, profiles, "duet")
    with pytest.raises(NotFound) as denied:
        duet.read_note("Archive/old.md")
    with pytest.raises(NotFound) as missing:
        duet.read_note("Archive/nope.md")
    assert str(denied.value).replace("old", "X") == str(missing.value).replace("nope", "X")
    with pytest.raises(NotFound) as denied_dir:
        duet.list_folder("Archive")
    with pytest.raises(NotFound) as missing_dir:
        duet.list_folder("Nowhere")
    assert str(denied_dir.value) == "No folder at 'Archive'." and str(missing_dir.value) == "No folder at 'Nowhere'."


def test_list_hides_denied_folders_and_notes(root, profiles):
    duet = as_(root, profiles, "duet")
    top = duet.list_folder("")
    assert sorted(top["folders"]) == ["Ideas/", "TODOs/", "about-me/"]
    assert top["notes"] == [] and top["other_files"] == []
    assert duet.list_folder("Ideas")["folders"] == []
    about = duet.list_folder("about-me")
    assert about["notes"] == ["about-me/profile.md"]   # no secret.md, no symlinks
    assert about["folders"] == []
    for folder in ["Ideas/Private", "Personal", "Personal/Taxes", "Archive", ".obsidian"]:
        with pytest.raises(Denied):
            duet.list_folder(folder)


def test_search_never_returns_or_counts_denied_notes(root, profiles):
    duet = as_(root, profiles, "duet")
    r = duet.search_notes("needle")
    assert r["results"] == []
    assert r["notes_scanned"] == 3   # profile, GovGraph, the week note, and nothing else
    assert duet.search_notes("secret")["results"] == []   # title matches too
    assert duet.search_notes("stealth")["results"] == []


@pytest.mark.parametrize("folder", ["Personal", "Archive", "Ideas/Private", "about-me/outdir"])
def test_search_and_recent_in_a_denied_folder_look_missing(root, profiles, folder):
    duet = as_(root, profiles, "duet")
    with pytest.raises(NotFound, match=f"No folder at '{folder}'"):
        duet.search_notes("needle", folder=folder)
    with pytest.raises(NotFound, match=f"No folder at '{folder}'"):
        duet.recent_changes(folder=folder)


def test_recent_changes_only_in_scope(root, profiles):
    paths = {n["path"] for n in as_(root, profiles, "duet").recent_changes(days=1)["notes"]}
    assert paths == {"about-me/profile.md", "TODOs/2026-11-07 to 2026-11-14.md", "Ideas/GovGraph.md"}


def test_writes_refused_in_denied_folders_even_if_write_glob_matches(root, profiles):
    duet = as_(root, profiles, "duet")
    assert duet.write_note("about-me/new.md", "ok")["created"] is True
    with pytest.raises(VaultError, match="Not allowed to write"):
        duet.write_note("about-me/secret.md", "x", version="0")
    assert (root / "about-me/secret.md").read_text() == "the hidden needle"


# ---- 3. whoami ------------------------------------------------------------------

def test_scopes_report_allow_and_write_but_not_deny_names(profiles):
    s = profiles.for_token("duet").scopes()
    assert s["read_allow"] == sorted(["about-me/", "TODOs/", "Ideas/", "Personal/"])
    assert s["write"] == ["agents/duet/**", "about-me/**"]
    assert s["read_exclusions"] == 6
    assert "secret" not in str(s) and "rivate" not in str(s)
    assert profiles.for_token("cc").scopes()["read_allow"] == ["/"]


# ---- 4. path safety ------------------------------------------------------------------

@pytest.mark.parametrize("bad", [
    "../outside/secret.md",
    "about-me/../../outside/secret.md",
    "%2e%2e/outside/secret.md",
    "about-me%2F..%2F..%2Foutside%2Fsecret.md",
    "%252e%252e/outside/secret.md",            # double-encoded
    "..\\outside\\secret.md",
    "/etc/passwd",
    "%2Fetc%2Fpasswd",
    "about-me/profile.md%00.txt",
])
def test_traversal_and_encoding_refused(root, profiles, bad):
    for vault in (as_(root, profiles, "duet"), as_(root, profiles, "cc")):
        with pytest.raises(VaultError):
            vault.read_note(bad)
        with pytest.raises(VaultError):
            vault.list_folder(bad)


def test_encoded_path_reaches_the_real_note_and_its_scope(root, profiles):
    duet = as_(root, profiles, "duet")
    assert duet.read_note("about-me%2Fprofile.md")["path"] == "about-me/profile.md"
    assert duet.read_note("TODOs/2026-11-07%20to%202026-11-14.md")["content"] == "this week"
    with pytest.raises(Denied):
        duet.read_note("about-me%2Fsecret.md")
    with pytest.raises(Denied):
        duet.read_note("Personal%252FTaxes%252F2025.md")


def test_symlink_out_of_vault_refused_everywhere(root, profiles):
    for vault in (as_(root, profiles, "duet"), as_(root, profiles, "cc")):
        assert missing_message(vault, "about-me/escape.md") == "No note at 'about-me/escape.md'."
        with pytest.raises(Denied):
            vault.read_note("about-me/outdir/secret.md")
        with pytest.raises(Denied):
            vault.list_folder("about-me/outdir")
        assert vault.search_notes("outside needle")["results"] == []


def test_symlink_into_denied_note_refused(root, profiles):
    with pytest.raises(Denied):
        as_(root, profiles, "duet").read_note("about-me/taxes.md")


def test_symlink_to_in_scope_note_follows_real_path(root, profiles):
    assert as_(root, profiles, "duet").read_note("about-me/week.md")["content"] == "this week"


def test_writes_never_follow_symlinks(root, profiles):
    duet = as_(root, profiles, "duet")
    with pytest.raises(VaultError, match="symlink"):
        duet.write_note("about-me/week.md", "x", version="0")
    assert (root / "TODOs/2026-11-07 to 2026-11-14.md").read_text() == "this week"


@pytest.mark.parametrize("path", ["IDEAS/PRIVATE/stealth.md", "ideas/private/stealth.md",
                                  "Ideas/Private/stealth.md", "PERSONAL/Taxes/2025.md", ".OBSIDIAN/app.json"])
def test_case_differences_dont_bypass_deny(root, profiles, path):
    with pytest.raises(NotFound, match=f"No note at '{path}'"):
        as_(root, profiles, "duet").read_note(path)


def test_deny_matches_case_insensitively_even_on_a_case_insensitive_filesystem(profiles):
    """On a Mac-style filesystem 'PERSONAL/x' would open Personal/x, so the check itself must ignore case."""
    duet = profiles.for_token("duet")
    for path in ["PERSONAL/Taxes/2025.md", "ideas/PRIVATE/x.md", "About-Me/SECRET.md", ".Git/config"]:
        assert not duet.can_read(path)
        assert not duet.can_write(path)
    assert duet.can_read("ABOUT-ME/profile.md")


def test_dot_segments_normalized(root, profiles):
    assert as_(root, profiles, "duet").read_note("./about-me/./profile.md")["path"] == "about-me/profile.md"


def test_unicode_normalization_in_scope_matching():
    p = Profile("u", None, read_allow=["/"], read_deny=["Café/"])   # composed é
    assert not p.can_read("Café/menu.md")                         # decomposed é
