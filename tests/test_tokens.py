"""Phase 2 tokens: hashed per-agent tokens in tokens.yaml with issue, list and revoke."""

import ast
import asyncio
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from vault_mcp import tokens as tokfile
from vault_mcp.auth import Auth, Identity, Refusal
from vault_mcp.profiles import Profile, Profiles, hash_token
from vault_mcp.tokens import TokenFileError, TokenStore
from vault_mcp.vault import Denied, Vault, VaultError

REPO = Path(__file__).resolve().parents[1]

PROFILES = """
global_deny: ["Personal/"]
agents:
  harold:
    tailnet_ips: ["100.64.0.20"]
    read_allow: ["/"]
    write: ["agents/harold/**", "agents/inbox/**"]
  claude-code:
    read_allow: ["/"]
    write: ["agents/claude-code/**", "agents/inbox/**"]
  duet:
    read_allow: ["about-me/"]
    write: []
"""


@pytest.fixture
def cfg(tmp_path):
    p = tmp_path / "profiles.yaml"
    p.write_text(PROFILES)
    return p


@pytest.fixture
def auth(cfg):
    return Auth(Profiles.load(cfg), TokenStore(cfg.with_name("tokens.yaml")))


@pytest.fixture
def root(tmp_path):
    vault = tmp_path / "vault"
    for rel, text in {"about-me/profile.md": "John", "Ideas/x.md": "idea", "Personal/p.md": "private"}.items():
        (vault / rel).parent.mkdir(parents=True, exist_ok=True)
        (vault / rel).write_text(text)
    return vault


def tokens_path(cfg):
    return cfg.with_name("tokens.yaml")


# ---- issue / identify --------------------------------------------------------------

def test_issued_token_identifies_its_agent_and_is_stored_only_as_a_hash(cfg, auth):
    token, entry = tokfile.issue(tokens_path(cfg), "claude-code", "ThinkPad")
    who = auth.identify(token, None)
    assert isinstance(who, Identity)
    assert (who.profile.name, who.how, who.token_id) == ("claude-code", "token", entry.id)
    text = tokens_path(cfg).read_text()
    assert token not in text and token[5:] not in text
    assert hash_token(token) in text
    assert stat.S_IMODE(tokens_path(cfg).stat().st_mode) == 0o600


def test_unknown_token_refused(cfg, auth):
    tokfile.issue(tokens_path(cfg), "claude-code")
    assert auth.identify("vmcp_not-a-real-token", None) == Refusal("unknown")
    assert auth.identify("", None) == Refusal("no_credentials")


def test_unknown_token_refused_even_from_a_listed_tailnet_address(auth):
    who = auth.identify("vmcp_wrong", "100.64.0.20")
    assert isinstance(who, Refusal)
    assert auth.identify(None, "100.64.0.20").profile.name == "harold"  # no token: the address decides


def test_revoked_token_refused(cfg, auth):
    token, entry = tokfile.issue(tokens_path(cfg), "claude-code")
    other, _ = tokfile.issue(tokens_path(cfg), "duet")
    assert isinstance(auth.identify(token, None), Identity)
    assert [e.id for e in tokfile.revoke(tokens_path(cfg), token_id=entry.id)] == [entry.id]
    assert auth.identify(token, None) == Refusal("revoked", entry.id)
    assert auth.identify(other, None).profile.name == "duet"  # other agents untouched


def test_revoke_by_agent_cuts_only_that_agent(cfg, auth):
    a1, _ = tokfile.issue(tokens_path(cfg), "claude-code")
    a2, _ = tokfile.issue(tokens_path(cfg), "claude-code")
    d, _ = tokfile.issue(tokens_path(cfg), "duet")
    assert len(tokfile.revoke(tokens_path(cfg), agent="claude-code")) == 2
    assert isinstance(auth.identify(a1, None), Refusal) and isinstance(auth.identify(a2, None), Refusal)
    assert auth.identify(d, None).profile.name == "duet"


def test_revocation_beats_a_legacy_hash_for_the_same_token(tmp_path):
    token = "vmcp_legacy"
    cfg = tmp_path / "profiles.yaml"
    cfg.write_text(f"agents:\n  claude-code:\n    token_sha256: {hash_token(token)}\n    read_allow: ['/']\n")
    path = tmp_path / "tokens.yaml"
    _, entry = tokfile.issue(path, "claude-code", token=token)
    auth = Auth(Profiles.load(cfg), TokenStore(path))
    assert auth.identify(token, None).token_id == entry.id
    tokfile.revoke(path, token_id=entry.id)
    assert auth.identify(token, None) == Refusal("revoked", entry.id)


def test_legacy_token_sha256_still_works(tmp_path):
    cfg = tmp_path / "profiles.yaml"
    cfg.write_text(f"agents:\n  claude-code:\n    token_sha256: {hash_token('cc')}\n    read_allow: ['/']\n")
    auth = Auth(Profiles.load(cfg), TokenStore(tmp_path / "tokens.yaml"))  # no tokens.yaml yet
    who = auth.identify("cc", None)
    assert (who.profile.name, who.token_id) == ("claude-code", "legacy")


# ---- one token, one agent ----------------------------------------------------------

def test_one_agents_token_cannot_use_another_profile(cfg, auth, root):
    duet_token, _ = tokfile.issue(tokens_path(cfg), "duet")
    # Even from Harold's tailnet address, Duet's token is Duet: the token decides.
    who = auth.identify(duet_token, "100.64.0.20")
    assert who.profile.name == "duet"
    v = Vault(root, who.profile)
    assert v.read_note("about-me/profile.md")["content"] == "John"
    with pytest.raises(Denied):
        v.read_note("Ideas/x.md")
    with pytest.raises(VaultError, match="Not allowed to write"):
        v.write_note("agents/harold/x.md", "x")
    with pytest.raises(VaultError, match="Not allowed to write"):
        v.write_note("agents/claude-code/x.md", "x")


def test_same_token_bound_to_two_agents_is_rejected(tmp_path):
    h = hash_token("shared")
    path = tmp_path / "tokens.yaml"
    path.write_text(f"tokens:\n  - {{id: a, agent: duet, sha256: {h}}}\n  - {{id: b, agent: harold, sha256: {h}}}\n")
    with pytest.raises(TokenFileError, match="two agents"):
        tokfile.load_entries(path)


def test_same_token_bound_across_files_to_two_agents_is_refused(tmp_path):
    cfg = tmp_path / "profiles.yaml"
    cfg.write_text(f"agents:\n  harold:\n    token_sha256: {hash_token('x')}\n  duet:\n    read_allow: ['/']\n")
    path = tmp_path / "tokens.yaml"
    tokfile.issue(path, "duet", token="x")
    assert isinstance(Auth(Profiles.load(cfg), TokenStore(path)).identify("x", None), Refusal)


def test_token_for_agent_without_profile_is_refused(cfg, auth):
    token, entry = tokfile.issue(tokens_path(cfg), "ghost")
    assert auth.identify(token, None) == Refusal("unknown_agent", entry.id)


def test_broken_tokens_file_refuses_every_token(cfg, auth):
    token, _ = tokfile.issue(tokens_path(cfg), "claude-code")
    assert isinstance(auth.identify(token, None), Identity)
    tokens_path(cfg).write_text("tokens: [this is: not valid")
    assert auth.identify(token, None) == Refusal("token_file_error")
    assert auth.identify(None, "100.64.0.20").profile.name == "harold"  # address path unaffected


def test_bad_hash_rejected(tmp_path):
    with pytest.raises(TokenFileError, match="64 hex"):
        tokfile.parse_entries({"tokens": [{"id": "a", "agent": "duet", "sha256": "nope"}]})


# ---- constant-time comparison ------------------------------------------------------

def test_every_hash_is_compared_in_constant_time_without_early_exit(cfg, auth, monkeypatch):
    issued = [tokfile.issue(tokens_path(cfg), a)[0] for a in ("claude-code", "duet", "harold")]
    calls = []
    real = tokfile.hmac.compare_digest

    def spy(a, b):
        calls.append((a, b))
        return real(a, b)

    monkeypatch.setattr(tokfile.hmac, "compare_digest", spy)
    assert auth.identify(issued[0], None).profile.name == "claude-code"  # matches the first entry
    assert len(calls) == 3  # ...yet all three were still compared
    calls.clear()
    assert isinstance(auth.identify("vmcp_unknown", None), Refusal)
    assert len(calls) == 3


def test_no_plain_equality_on_hashes_in_auth_code():
    """Hash comparisons go through hmac.compare_digest only: no ==, != or `in` against a digest."""
    for name in ("tokens.py", "profiles.py", "auth.py"):
        tree = ast.parse((REPO / "src/vault_mcp" / name).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Compare):
                text = ast.unparse(node)
                assert not re.search(r"digest|sha256", text), f"{name}: {text}"


# ---- file handling -----------------------------------------------------------------

def test_tokens_file_keeps_its_mode_on_rewrite(cfg):
    path = tokens_path(cfg)
    tokfile.issue(path, "duet")
    os.chmod(path, 0o640)
    tokfile.issue(path, "claude-code")
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert not [p for p in path.parent.iterdir() if p.name.startswith(".tokens-")]


def test_tokens_file_keeps_its_group_on_rewrite(cfg, monkeypatch):
    """A rewrite by the owner must keep group vault-mcp, or the service can't read the file."""
    path = tokens_path(cfg)
    tokfile.issue(path, "duet")
    real_stat, other_gid, calls = os.stat, os.getgid() + 4242, []
    old = path.stat()
    # Pretend the existing file belongs to another group (vault-mcp) we're a member of.
    monkeypatch.setattr(tokfile.Path, "stat", lambda self, **kw: os.stat_result(
        (*old[:5], other_gid, *old[6:])) if self == path else real_stat(self, **kw))
    monkeypatch.setattr(tokfile.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(tokfile.os, "chown", lambda f, uid, gid: calls.append((uid, gid)))
    tokfile.issue(path, "claude-code")
    assert calls == [(-1, other_gid)]


def test_tokens_file_rewrite_refused_if_its_group_cant_be_kept(cfg, monkeypatch):
    """Rather than replace tokens.yaml with a copy the service can't read, change nothing."""
    path = tokens_path(cfg)
    tokfile.issue(path, "duet")
    before = path.read_text()
    old = path.stat()
    real_stat = tokfile.Path.stat
    monkeypatch.setattr(tokfile.Path, "stat", lambda self, **kw: os.stat_result(
        (*old[:5], os.getgid() + 4242, *old[6:])) if self == path else real_stat(self, **kw))
    monkeypatch.setattr(tokfile.os, "geteuid", lambda: 1000)

    def deny(*a):
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(tokfile.os, "chown", deny)
    with pytest.raises(TokenFileError, match="nothing was changed"):
        tokfile.issue(path, "claude-code")
    assert path.read_text() == before
    assert not [p for p in path.parent.iterdir() if p.name.startswith(".tokens-")]


def test_unreadable_tokens_file_recovers_once_readable_without_restart(cfg, auth):
    """chmod/chgrp leave inode, mtime and size alone; the server must still pick the fix up."""
    path = tokens_path(cfg)
    token, _ = tokfile.issue(path, "duet")
    st = path.stat()
    os.chmod(path, 0)
    if os.access(path, os.R_OK):
        pytest.skip("running as root: can't make the file unreadable")
    assert isinstance(auth.identify(token, None), Refusal)
    os.chmod(path, 0o640)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))  # same stamp as while it was unreadable
    assert isinstance(auth.identify(token, None), Identity)


def test_revocation_is_seen_without_restart(cfg, auth):
    token, entry = tokfile.issue(tokens_path(cfg), "duet")
    assert isinstance(auth.identify(token, None), Identity)  # store loaded
    # A second process (the CLI) revokes; the same store notices on the next lookup.
    subprocess.run([sys.executable, "-m", "vault_mcp.server", "token", "revoke", entry.id, "--config", str(cfg)],
                   check=True, capture_output=True)
    assert auth.identify(token, None) == Refusal("revoked", entry.id)


# ---- CLI ---------------------------------------------------------------------------

def cli(*args, cfg):
    return subprocess.run([sys.executable, "-m", "vault_mcp.server", *args, "--config", str(cfg)],
                          capture_output=True, text=True)


def test_cli_issue_list_revoke(cfg, auth):
    r = cli("token", "issue", "claude-code", "--label", "ThinkPad", cfg=cfg)
    assert r.returncode == 0, r.stderr
    token = r.stdout.strip()
    assert re.fullmatch(r"vmcp_[A-Za-z0-9_-]{40,}", token)  # stdout is the token and nothing else
    assert token not in r.stderr
    assert auth.identify(token, None).profile.name == "claude-code"

    listing = cli("token", "list", cfg=cfg)
    assert "claude-code" in listing.stdout and "active" in listing.stdout and "ThinkPad" in listing.stdout
    assert token not in listing.stdout and hash_token(token) not in listing.stdout
    token_id = re.search(r"tok_[0-9a-f]{8}", listing.stdout).group(0)

    assert cli("token", "revoke", token_id, cfg=cfg).returncode == 0
    assert "revoked" in cli("token", "list", cfg=cfg).stdout
    assert isinstance(auth.identify(token, None), Refusal)
    assert cli("token", "revoke", token_id, cfg=cfg).returncode != 0  # already revoked


def test_cli_refuses_to_issue_for_unknown_agent(cfg):
    r = cli("token", "issue", "ghost", cfg=cfg)
    assert r.returncode != 0 and "No agent 'ghost'" in r.stderr
    assert not tokens_path(cfg).exists()


# ---- over HTTP -----------------------------------------------------------------------

def test_http_refuses_revoked_and_records_token_id(tmp_path, cfg, root):
    import threading
    import time

    import uvicorn

    from vault_mcp.server import AuditLog, build_app

    from test_http import client, data, free_port

    token, entry = tokfile.issue(tokens_path(cfg), "duet")
    audit_path = tmp_path / "audit.jsonl"
    auth = Auth(Profiles.load(cfg), TokenStore(tokens_path(cfg)))
    port = free_port()
    srv = uvicorn.Server(uvicorn.Config(build_app(root, auth, AuditLog(audit_path), ["127.0.0.1:*"]),
                                        host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    while not srv.started:
        time.sleep(0.05)
    url = f"http://127.0.0.1:{port}/mcp"
    try:
        async def go():
            async with client(url, token) as c:
                me = data(await c.call_tool("whoami", {}))
                assert (me["agent"], me["identified_by"], me["token_id"]) == ("duet", "token", entry.id)

        asyncio.run(go())
        tokfile.revoke(tokens_path(cfg), token_id=entry.id)
        r = httpx.post(url, json={}, headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 401
    finally:
        srv.should_exit = True
        t.join(timeout=5)

    lines = [json.loads(l) for l in audit_path.read_text().splitlines()]
    assert any(l["tool"] == "whoami" and l.get("token_id") == entry.id and l["outcome"] == "ok" for l in lines)
    assert any(l["outcome"] == "unauthenticated" and l.get("detail") == "revoked" for l in lines)
    assert token not in audit_path.read_text() and hash_token(token) not in audit_path.read_text()


# ---- secrets in the repo ---------------------------------------------------------------

TOKEN_LIKE = re.compile(r"vmcp_[A-Za-z0-9_-]{20,}")
HASH_IN_CONFIG = re.compile(r"(token_sha256|sha256)\s*:\s*[0-9a-fA-F]{64}")
BEARER_LITERAL = re.compile(r"Bearer\s+(?!\$|\{|<|\")[A-Za-z0-9_\-.]{20,}")


def test_no_token_value_in_any_committed_file():
    try:
        files = subprocess.run(["git", "ls-files"], cwd=REPO, capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("not a git checkout")
    problems = []
    for rel in files.splitlines():
        path = REPO / rel
        if rel == "uv.lock" or not path.is_file():
            continue
        try:
            text = path.read_text()
        except UnicodeDecodeError:
            continue
        for pattern in (TOKEN_LIKE, HASH_IN_CONFIG, BEARER_LITERAL):
            problems += [f"{rel}: {m.group(0)[:24]}…" for m in pattern.finditer(text)]
    assert not problems, problems
    assert "tokens.yaml" in (REPO / ".gitignore").read_text()
    assert "*.token" in (REPO / ".gitignore").read_text()


def test_written_notes_are_readable_by_the_vault_owner(root):
    v = Vault(root, Profile("x", write=["agents/x/**"]))
    v.write_note("agents/x/n.md", "hi")
    mode = stat.S_IMODE((root / "agents/x/n.md").stat().st_mode)
    assert mode & 0o060 == 0o060  # group rw: becomes the ACL mask under the service user


def test_example_profiles_load_and_keep_harold_on_its_address():
    profiles = Profiles.load(REPO / "deploy/profiles.example.yaml")
    assert profiles.for_ip("100.64.0.20").name == "harold"
    assert profiles.legacy_hashes() == []  # no token hashes in profiles.yaml any more
