"""Per-agent bearer tokens, stored only as SHA-256 hashes in tokens.yaml.

Each entry binds one token to exactly one agent profile:

    tokens:
      - id: tok_3f9a1c2e          # public handle for list/revoke and the audit log
        agent: claude-code
        sha256: <hex digest of the token>
        label: ThinkPad Claude Code
        created: 2026-11-11T02:10:00Z
        revoked: null             # a timestamp once revoked

The token itself is shown once when issued and never written anywhere by vault-mcp. Tokens are
256 bits of randomness, so a plain SHA-256 (no slow KDF) is enough to make a leaked file useless.

The server re-reads tokens.yaml whenever it changes on disk, so `vault-mcp token revoke` takes
effect on the next request without a restart. If the file can't be read or parsed, every token is
refused until it is fixed (fail closed): a broken file might be hiding a revocation.
"""

from __future__ import annotations

import fcntl
import hmac
import os
import secrets
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

from .profiles import hash_token

HEX = set("0123456789abcdef")


class TokenFileError(Exception):
    pass


def new_token_id() -> str:
    return "tok_" + secrets.token_hex(4)


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _valid_digest(value: str) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= HEX


@dataclass
class TokenEntry:
    id: str
    agent: str
    sha256: str
    label: str = ""
    created: str = ""
    revoked: str | None = None

    @property
    def active(self) -> bool:
        return not self.revoked


def parse_entries(data) -> list[TokenEntry]:
    if data is None:
        return []
    if not isinstance(data, dict) or not isinstance(data.get("tokens", []), list):
        raise TokenFileError("expected a mapping with a 'tokens' list")
    entries, ids, owners = [], set(), {}
    for i, raw in enumerate(data.get("tokens") or []):
        if not isinstance(raw, dict):
            raise TokenFileError(f"entry {i} is not a mapping")
        try:
            e = TokenEntry(
                id=str(raw["id"]),
                agent=str(raw["agent"]),
                sha256=str(raw["sha256"]).lower(),
                label=str(raw.get("label") or ""),
                created=str(raw.get("created") or ""),
                revoked=str(raw["revoked"]) if raw.get("revoked") else None,
            )
        except KeyError as k:
            raise TokenFileError(f"entry {i} has no {k}") from None
        if not _valid_digest(e.sha256):
            raise TokenFileError(f"entry {e.id}: sha256 must be 64 hex characters")
        if e.id in ids:
            raise TokenFileError(f"duplicate token id {e.id}")
        # One token, one agent: the same hash bound to two agents would let it act as either.
        owner = owners.setdefault(e.sha256, e.agent)
        if owner != e.agent:
            raise TokenFileError(f"entry {e.id}: the same token is bound to two agents")
        ids.add(e.id)
        entries.append(e)
    return entries


def load_entries(path: Path) -> list[TokenEntry]:
    if not path.exists():
        return []
    try:
        data = yaml.safe_load(path.read_text())
    except (OSError, yaml.YAMLError) as e:
        raise TokenFileError(f"can't read {path}: {e}") from e
    return parse_entries(data)


def match(digest: str, candidates: list[tuple[str, object]]) -> list[object]:
    """Every candidate whose hash equals `digest`, compared in constant time.

    All candidates are compared (no early exit), so timing reveals neither the hash bytes nor
    which entry matched."""
    hits = []
    for stored, value in candidates:
        if hmac.compare_digest(digest.encode(), stored.encode()):
            hits.append(value)
    return hits


@dataclass(frozen=True)
class TokenMatch:
    agent: str | None       # None when the token is revoked or unknown
    token_id: str | None
    reason: str             # "ok", "revoked", "unknown", "token_file_error"


class TokenStore:
    """tokens.yaml, re-read whenever the file changes."""

    def __init__(self, path: Path | None):
        self.path = path
        self._stamp: tuple | None = ("unloaded",)
        self._entries: list[TokenEntry] = []
        self._error: str | None = None

    def _file_stamp(self) -> tuple | None:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return None
        return (st.st_ino, st.st_mtime_ns, st.st_size)

    def refresh(self) -> None:
        if self.path is None:
            return
        stamp = self._file_stamp()
        # After an error, retry every time: fixing a file's permissions or group (chmod, chgrp)
        # changes none of inode, mtime or size, and must not need a restart to take effect.
        if stamp == self._stamp and self._error is None:
            return
        try:
            self._entries = load_entries(self.path)
            self._error = None
        except TokenFileError as e:
            self._entries = []
            self._error = str(e)
            print(f"vault-mcp: tokens file problem, refusing all tokens: {e}", file=sys.stderr)
        self._stamp = stamp

    @property
    def error(self) -> str | None:
        self.refresh()
        return self._error

    def entries(self) -> list[TokenEntry]:
        self.refresh()
        return list(self._entries)

    def lookup(self, token: str, legacy: list[tuple[str, str]] = ()) -> TokenMatch:
        """Resolve a presented token. `legacy` is (sha256, agent) pairs from profiles.yaml.

        A revoked entry wins over everything else with the same hash, so revoking a token that is
        also listed as a legacy token_sha256 still cuts it off."""
        self.refresh()
        if self._error:
            return TokenMatch(None, None, "token_file_error")
        digest = hash_token(token)
        hits = match(digest, [(e.sha256, e) for e in self._entries])
        legacy_hits = match(digest, [(h.lower(), agent) for h, agent in legacy])
        if any(not e.active for e in hits):
            return TokenMatch(None, next(e.id for e in hits if not e.active), "revoked")
        agents = {e.agent for e in hits} | set(legacy_hits)
        if len(agents) > 1:  # bound to two agents across the two files: trust neither
            return TokenMatch(None, None, "unknown")
        if hits:
            return TokenMatch(hits[0].agent, hits[0].id, "ok")
        if legacy_hits:
            return TokenMatch(legacy_hits[0], "legacy", "ok")
        return TokenMatch(None, None, "unknown")


# ---- editing tokens.yaml (CLI) ------------------------------------------------------

class TokenFile:
    """Locked, atomic read-modify-write of tokens.yaml. The token value never passes through here."""

    def __init__(self, path: Path):
        self.path = path

    def __enter__(self) -> list[TokenEntry]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = open(self.path.with_name("." + self.path.name + ".lock"), "a")
        fcntl.flock(self._lock, fcntl.LOCK_EX)
        self.entries = load_entries(self.path)
        return self.entries

    def __exit__(self, exc_type, *_):
        try:
            if exc_type is None:
                self._save()
        finally:
            fcntl.flock(self._lock, fcntl.LOCK_UN)
            self._lock.close()

    def _save(self) -> None:
        header = ("# vault-mcp tokens: SHA-256 hashes only, never the tokens themselves.\n"
                  "# Edit with `vault-mcp token issue|list|revoke`.\n")
        body = yaml.safe_dump({"tokens": [asdict(e) for e in self.entries]}, sort_keys=False)
        if self.path.exists():
            st = self.path.stat()
            mode, owner = st.st_mode & 0o777, (st.st_uid, st.st_gid)
        else:
            mode, owner = 0o600, None
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".tokens-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(header + body)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, mode)
            if owner:
                _keep_owner(tmp, *owner)
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise


def _keep_owner(tmp: str, uid: int, gid: int) -> None:
    """Give the rewritten file the old one's owner and group, so the service can still read it.

    tokens.yaml is typically owner user, group vault-mcp, mode 640: the service reads it
    through its group. A new temp file gets the writer's primary group instead, so without this a
    rewrite by the owner (not root) would lock the service out of every token. Root restores both;
    anyone else can restore the group if they belong to it. If the group can't be restored, refuse
    to replace the file rather than break the running server."""
    if os.geteuid() == 0:
        os.chown(tmp, uid, gid)
        return
    if os.stat(tmp).st_gid == gid:  # e.g. the directory is setgid
        return
    try:
        os.chown(tmp, -1, gid)
    except PermissionError:
        raise TokenFileError(
            f"can't give the new tokens file group id {gid} like the old one, so the service could "
            "no longer read it; nothing was changed. Run this from a login where you're in that group "
            "(log out and back in after being added), or with sudo.") from None


def issue(path: Path, agent: str, label: str = "", token: str | None = None) -> tuple[str, TokenEntry]:
    from .profiles import new_token

    token = token or new_token()
    with TokenFile(path) as entries:
        taken = {e.id for e in entries}
        token_id = new_token_id()
        while token_id in taken:
            token_id = new_token_id()
        entry = TokenEntry(id=token_id, agent=agent, sha256=hash_token(token), label=label, created=_now())
        entries.append(entry)
    return token, entry


def revoke(path: Path, token_id: str | None = None, agent: str | None = None) -> list[TokenEntry]:
    if not (token_id or agent):
        raise ValueError("give a token id or an agent")
    done = []
    with TokenFile(path) as entries:
        for e in entries:
            if e.active and (e.id == token_id or (agent and e.agent == agent)):
                e.revoked = _now()
                done.append(e)
    return done
