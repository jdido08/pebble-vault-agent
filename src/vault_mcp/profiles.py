"""Agent profiles: who an agent is (by token, tailnet address or OAuth redirect URI) and which vault paths it may read or write.

Read scope, in order of precedence:

1. ``global_deny`` (top level of profiles.yaml): folders no profile can read or write, whatever it says.
   The defaults ``.git/``, ``.obsidian/`` and ``.trash/`` are always included.
2. ``read_deny`` (per profile): folders or notes this profile can't read or write.
3. ``read_allow`` (per profile): folders or notes this profile can read. ``/`` is the whole vault.

Deny always wins. Each entry covers itself and everything below it, and matching ignores case
(so ``personal/`` also denies ``Personal/``).

The older glob keys ``read`` and ``deny`` still work alongside these, so existing profiles keep
their behaviour; ``write`` is still a list of globs.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import secrets
import unicodedata
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path

import yaml

# Never readable or writable, whatever profiles.yaml says. A configured global_deny adds to these.
DEFAULT_GLOBAL_DENY = (".git/", ".obsidian/", ".trash/")

WHOLE_VAULT = "/"

# Notes vault-mcp writes itself; no agent can write them, whatever write_allow says.
RESERVED_NOTES = ("agents/ACCESS.md",)

# Tool calls an agent may make per minute, on every listener (tailnet and public). profiles.yaml can
# change it for everyone (top-level `calls_per_minute`) or for one agent (`calls_per_minute` under it).
DEFAULT_CALLS_PER_MINUTE = 120

# Deleting outside an agent's own folder (profiles.yaml: a top-level `delete:` section, and `delete_allow`
# per agent). Without `delete_allow`, an agent may delete only in its own folder, as before.
# Never deletable by any agent, whatever delete_allow says (used when `delete: protected:` isn't set).
DEFAULT_DELETE_PROTECTED = ("About Me/", "AGENTS.md", "index.md", "wiki/")
DEFAULT_DELETE_PER_CALL = 5    # notes one delete_note call may delete
DEFAULT_DELETE_PER_DAY = 20    # notes an agent may delete outside its own folder in any 24 hours

# Moving and renaming outside an agent's own folder (profiles.yaml: a top-level `move:` section, and
# `move_allow` per agent). Without `move_allow`, an agent may move notes only within its own folder.
# Nothing may be moved out of, or into, these (used when `move: protected:` isn't set).
DEFAULT_MOVE_PROTECTED = DEFAULT_DELETE_PROTECTED
DEFAULT_MOVE_PER_CALL = 10     # notes one move_note call may move
DEFAULT_MOVE_PER_DAY = 50      # notes an agent may move outside its own folder in any 24 hours


def _count(value, where: str, default: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{where} must be a whole number of at least 0, not {value!r}")
    return value


@dataclass(frozen=True)
class DeletePolicy:
    """The top-level `delete:` section of profiles.yaml."""
    # Folders or notes no agent may delete (same form as read_allow).
    protected: tuple[str, ...] = DEFAULT_DELETE_PROTECTED
    # Folders where notes John wrote may be deleted too (same form as read_allow; "all" is everywhere).
    # Elsewhere, outside its own folder an agent may delete only notes an agent created.
    johns_notes: tuple[str, ...] = ()
    per_call: int = DEFAULT_DELETE_PER_CALL
    per_day: int = DEFAULT_DELETE_PER_DAY

    SECTION = "delete"

    @classmethod
    def parse(cls, data):
        section = cls.SECTION
        if data is None:
            return cls()
        if not isinstance(data, dict):
            raise ValueError(f"{section} must be a mapping (protected, johns_notes, per_call, per_day)")
        unknown = set(data) - {"protected", "johns_notes", "per_call", "per_day"}
        if unknown:
            raise ValueError(f"{section} has unknown keys: {', '.join(sorted(unknown))}")
        base = cls()
        protected = data.get("protected")
        return cls(
            protected=base.protected if protected is None
            else tuple(_scope_entries(protected, f"{section}: protected")),
            johns_notes=tuple(_scope_entries(data.get("johns_notes"), f"{section}: johns_notes")),
            per_call=max(1, _count(data.get("per_call"), f"{section}: per_call", base.per_call)),
            per_day=_count(data.get("per_day"), f"{section}: per_day", base.per_day),
        )


@dataclass(frozen=True)
class MovePolicy(DeletePolicy):
    """The top-level `move:` section of profiles.yaml: the same keys as `delete:`. protected covers both
    ends of a move (nothing moves out of or into it); johns_notes is where notes John wrote may be moved."""
    protected: tuple[str, ...] = DEFAULT_MOVE_PROTECTED
    johns_notes: tuple[str, ...] = ()
    per_call: int = DEFAULT_MOVE_PER_CALL
    per_day: int = DEFAULT_MOVE_PER_DAY

    SECTION = "move"


def _calls_per_minute(value, where: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"calls_per_minute {where} must be a whole number of at least 1, not {value!r}")
    return value


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_token() -> str:
    return "vmcp_" + secrets.token_urlsafe(32)


def scope_key(path: str) -> str:
    """Comparable form of a vault path or scope entry: NFC, case-folded, no surrounding slashes.
    The whole vault is ''."""
    return unicodedata.normalize("NFC", path.strip()).casefold().strip("/")


def _covers(entry: str, path: str) -> bool:
    """True if scope entry `entry` covers `path` (both scope keys)."""
    return entry == "" or path == entry or path.startswith(entry + "/")


def _globs_match(path: str, patterns: list[str] | tuple[str, ...]) -> bool:
    # fnmatch's `*` also matches `/`, so "agents/harold/**" covers every depth below it.
    return any(fnmatchcase(path, p) for p in patterns)


def _entries(values) -> list[str]:
    return [str(v) for v in (values or [])]


ALL = "all"


def _scope_entries(values, where: str) -> list[str]:
    """read_allow / write_allow entries. "all" (alone, or as an entry) means the whole vault, which
    global_deny and read_deny still carve out of."""
    if isinstance(values, str):
        values = [values]
    if values is not None and not isinstance(values, list):
        raise ValueError(f"{where} must be a list of folders and notes, or \"all\"")
    return [WHOLE_VAULT if str(v).strip().lower() == ALL else str(v) for v in (values or [])]


def _flag(value, where: str) -> bool:
    if value is None:
        return False
    if not isinstance(value, bool):
        raise ValueError(f"{where} must be true or false, not {value!r}")
    return value


@dataclass(frozen=True)
class Profile:
    name: str
    token_sha256: str | None = None
    # Legacy glob lists (still honoured).
    read: list[str] = field(default_factory=list)
    write: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)
    # Tailnet addresses whose requests count as this agent without a token. WireGuard
    # authenticates the source address, so it can't be spoofed from elsewhere on the tailnet.
    tailnet_ips: list[str] = field(default_factory=list)
    # Exact OAuth redirect URIs whose clients sign in as this agent (phase 3, e.g. claude.ai's callback).
    oauth_redirect_uris: list[str] = field(default_factory=list)
    # Exact client ID URLs of CIMD clients (Client ID Metadata Documents) that sign in as this agent, e.g.
    # claude.ai's connector "https://claude.ai/oauth/mcp-oauth-client-metadata". Mapped by client, not callback.
    oauth_client_ids: list[str] = field(default_factory=list)
    # Folder scopes.
    read_allow: list[str] = field(default_factory=list)
    read_deny: list[str] = field(default_factory=list)
    global_deny: tuple[str, ...] = DEFAULT_GLOBAL_DENY
    # Tool calls a minute for this agent; None means the file's default (DEFAULT_CALLS_PER_MINUTE).
    calls_per_minute: int | None = None
    # Phase 6: folders or notes this profile may create, append to and edit (same form as read_allow;
    # "all" is the whole vault). Writing implies reading. Deny rules win, as for reads.
    write_allow: list[str] = field(default_factory=list)
    # Folders or notes this profile may read but never write, even inside write_allow (same form as
    # read_allow). Unlike read_deny, reads are unaffected. global_deny and read_deny still win.
    write_deny: list[str] = field(default_factory=list)
    # global_deny folders this profile may READ (never write), e.g. ["Personal/"] for one trusted agent. Must
    # name entries of the configured global_deny exactly; the built-in .git/, .obsidian/, .trash/ can't be.
    global_deny_read_exempt: list[str] = field(default_factory=list)
    # May call admin_read_log (all agents' calls). Only honoured for a vault-mcp token on the tailnet
    # listener; the tool doesn't exist on the public listener at all.
    log_admin: bool = False
    # Folders or notes this profile may delete in, beyond its own folder (same form as read_allow; "all" is
    # the whole vault). It must also be able to write there, and delete.protected always wins.
    delete_allow: list[str] = field(default_factory=list)
    # Notes it may delete outside its own folder in any 24 hours; None means delete.per_day.
    delete_per_day: int | None = None
    delete_policy: DeletePolicy = DeletePolicy()
    # Folders or notes this profile may move or rename notes in, beyond its own folder (same form as
    # read_allow). Both ends of a move must be covered, writable and outside move.protected.
    move_allow: list[str] = field(default_factory=list)
    # Notes it may move outside its own folder in any 24 hours; None means move.per_day.
    move_per_day: int | None = None
    move_policy: MovePolicy = MovePolicy()

    # ---- scope checks (paths are clean vault-relative POSIX paths) -------------

    def _denied(self, path: str, write: bool = False) -> bool:
        """Deny rules for reading (write=False) or writing. A profile's global_deny_read_exempt lifts the
        named global_deny entries for reading only; writes are always denied there."""
        key = scope_key(path)
        exempt = set() if write else {scope_key(e) for e in self.global_deny_read_exempt}
        globals_ = [e for e in (*DEFAULT_GLOBAL_DENY, *self.global_deny)
                    if e in DEFAULT_GLOBAL_DENY or scope_key(e) not in exempt]
        if any(_covers(scope_key(e), key) for e in (*globals_, *self.read_deny)):
            return True
        return _globs_match(path, self.deny)

    def _allowed(self, path: str) -> bool:
        key = scope_key(path)
        return (any(_covers(scope_key(e), key) for e in (*self.read_allow, *self.write_allow))  # write implies read
                or _globs_match(path, self.read))

    def _write_denied(self, path: str) -> bool:
        key = scope_key(path)
        return any(_covers(scope_key(e), key) for e in self.write_deny)

    def _write_allowed(self, path: str) -> bool:
        key = scope_key(path)
        return any(_covers(scope_key(e), key) for e in self.write_allow) or _globs_match(path, self.write)

    def can_read(self, path: str) -> bool:
        return not self._denied(path) and self._allowed(path)

    def can_list(self, folder: str) -> bool:
        """True if the folder could hold something this profile may read."""
        if folder in ("", "/"):
            return True
        if self._denied(folder) or self._denied(folder + "/x"):
            return False
        if self._allowed(folder + "/x"):
            return True
        key = scope_key(folder) + "/"
        prefix = folder + "/"
        return any(scope_key(e).startswith(key) for e in (*self.read_allow, *self.write_allow)) or any(
            p.startswith(prefix) for p in self.read
        )

    def can_write(self, path: str) -> bool:
        if scope_key(path) in {scope_key(r) for r in RESERVED_NOTES}:
            return False
        return not self._denied(path, write=True) and not self._write_denied(path) and self._write_allowed(path)

    def delete_protected(self, path: str) -> bool:
        key = scope_key(path)
        return any(_covers(scope_key(e), key) for e in self.delete_policy.protected)

    def can_delete_beyond_own(self, path: str) -> bool:
        """delete_allow covers `path` and it isn't protected (write rules are checked separately)."""
        key = scope_key(path)
        return any(_covers(scope_key(e), key) for e in self.delete_allow) and not self.delete_protected(path)

    def may_delete_johns(self, path: str) -> bool:
        key = scope_key(path)
        return any(_covers(scope_key(e), key) for e in self.delete_policy.johns_notes)

    @property
    def deletes_per_day(self) -> int:
        return self.delete_policy.per_day if self.delete_per_day is None else self.delete_per_day

    def move_protected(self, path: str) -> bool:
        key = scope_key(path)
        return any(_covers(scope_key(e), key) for e in self.move_policy.protected)

    def can_move_beyond_own(self, path: str) -> bool:
        """move_allow covers `path` and it isn't protected (write rules are checked separately)."""
        key = scope_key(path)
        return any(_covers(scope_key(e), key) for e in self.move_allow) and not self.move_protected(path)

    def may_move_johns(self, path: str) -> bool:
        key = scope_key(path)
        return any(_covers(scope_key(e), key) for e in self.move_policy.johns_notes)

    @property
    def moves_per_day(self) -> int:
        return self.move_policy.per_day if self.move_per_day is None else self.move_per_day

    def _visible(self, entries) -> list[str]:
        """Protected entries this profile can see (others' names would reveal what the vault holds)."""
        return sorted({e for e in entries if self.can_read(e.rstrip("/") or "x") or self.can_list(e.rstrip("/"))})

    def scopes(self) -> dict:
        """What the profile may do, safe to show the agent itself.

        Deny entries are counted rather than listed: their names are paths outside the caller's
        scope, and listing them would reveal what the vault holds."""
        allow = list(self.read_allow) + list(self.write_allow) + [WHOLE_VAULT if p == "**" else p for p in self.read]
        exempt = {scope_key(e) for e in self.global_deny_read_exempt}
        globals_ = {e for e in (*DEFAULT_GLOBAL_DENY, *self.global_deny) if scope_key(e) not in exempt or e in DEFAULT_GLOBAL_DENY}
        deny_count = len(self.read_deny) + len(self.deny) + len(globals_)
        return {
            "read_allow": sorted(set(allow)),
            "read_exclusions": deny_count,
            "write": list(self.write),
            "write_allow": sorted(set(self.write_allow)),
            # Listed, not counted: the agent can read these anyway, so naming them reveals nothing.
            "write_deny": sorted(set(self.write_deny)),
            # Off-limits to other agents but readable (never writable) for this one; it can read them, so naming is fine.
            "global_deny_read_exempt": sorted(set(self.global_deny_read_exempt)),
            # Where it may delete beyond its own folder, and what no agent may delete. Shown only to an agent
            # that may delete beyond its own folder; protected entries it can't read are left out.
            **({"delete_allow": sorted(set(self.delete_allow)),
                "delete_protected": sorted({e for e in self.delete_policy.protected
                                            if self.can_read(e.rstrip("/") or "x") or self.can_list(e.rstrip("/"))})}
               if self.delete_allow else {}),
            **({"delete_limits": {"per_call": self.delete_policy.per_call, "per_day": self.deletes_per_day}}
               if self.delete_allow else {}),
            # The same for moves (move_note): where it may move beyond its own folder, and the limits.
            **({"move_allow": sorted(set(self.move_allow)),
                "move_protected": self._visible(self.move_policy.protected),
                "move_limits": {"per_call": self.move_policy.per_call, "per_day": self.moves_per_day}}
               if self.move_allow else {}),
            "note": "Paths outside read_allow, and some inside it, are excluded and look like missing notes. "
                    "write_allow is also readable.",
        }


class Profiles:
    def __init__(self, profiles: list[Profile], global_deny: list[str] | None = None,
                 calls_per_minute: int = DEFAULT_CALLS_PER_MINUTE, delete: DeletePolicy | None = None,
                 move: MovePolicy | None = None):
        self.default_calls_per_minute = _calls_per_minute(calls_per_minute, "at the top level")
        if delete is not None:
            profiles = [dataclasses.replace(p, delete_policy=delete) for p in profiles]
        if move is not None:
            profiles = [dataclasses.replace(p, move_policy=move) for p in profiles]
        self.global_deny = tuple(dict.fromkeys([*DEFAULT_GLOBAL_DENY, *(global_deny or [])]))
        if global_deny is not None:
            merged = self.global_deny
            profiles = [dataclasses.replace(p, global_deny=merged) for p in profiles]
        defaults = {scope_key(d) for d in DEFAULT_GLOBAL_DENY}
        for p in profiles:
            configured = {scope_key(g) for g in p.global_deny} - defaults
            for e in p.global_deny_read_exempt:
                if scope_key(e) in defaults:
                    raise ValueError(f"agent {p.name}: global_deny_read_exempt can't exempt {e!r} (always off-limits)")
                if scope_key(e) not in configured:
                    raise ValueError(f"agent {p.name}: global_deny_read_exempt has {e!r}, which isn't in global_deny")
        self._profiles = profiles

    @classmethod
    def load(cls, path: Path) -> Profiles:
        return cls.parse(path.read_text())

    @classmethod
    def parse(cls, text: str) -> Profiles:
        """Profiles from profiles.yaml's text. Raises (yaml.YAMLError, ValueError, TypeError, ...) if it's invalid."""
        data = yaml.safe_load(text) or {}
        if not isinstance(data, dict):
            raise ValueError("profiles.yaml must be a mapping with an 'agents' section")
        if not isinstance(data.get("agents") or {}, dict):
            raise ValueError("'agents' must be a mapping of agent name -> profile")
        profiles = []
        for name, cfg in (data.get("agents") or {}).items():
            cfg = cfg or {}
            if not isinstance(cfg, dict):
                raise ValueError(f"agent {name}: its profile must be a mapping")
            profiles.append(
                Profile(
                    name=name,
                    token_sha256=cfg.get("token_sha256"),
                    read=_entries(cfg.get("read")),
                    write=_entries(cfg.get("write")),
                    deny=_entries(cfg.get("deny")),
                    tailnet_ips=_entries(cfg.get("tailnet_ips")),
                    oauth_redirect_uris=_entries(cfg.get("oauth_redirect_uris")),
                    oauth_client_ids=_entries(cfg.get("oauth_client_ids")),
                    read_allow=_scope_entries(cfg.get("read_allow"), f"read_allow for agent {name}"),
                    read_deny=_entries(cfg.get("read_deny")),
                    calls_per_minute=_calls_per_minute(cfg.get("calls_per_minute"), f"for agent {name}"),
                    write_allow=_scope_entries(cfg.get("write_allow"), f"write_allow for agent {name}"),
                    write_deny=_scope_entries(cfg.get("write_deny"), f"write_deny for agent {name}"),
                    global_deny_read_exempt=_scope_entries(cfg.get("global_deny_read_exempt"),
                                                           f"global_deny_read_exempt for agent {name}"),
                    log_admin=_flag(cfg.get("log_admin"), f"log_admin for agent {name}"),
                    delete_allow=_scope_entries(cfg.get("delete_allow"), f"delete_allow for agent {name}"),
                    delete_per_day=None if cfg.get("delete_per_day") is None
                    else _count(cfg.get("delete_per_day"), f"delete_per_day for agent {name}", 0),
                    move_allow=_scope_entries(cfg.get("move_allow"), f"move_allow for agent {name}"),
                    move_per_day=None if cfg.get("move_per_day") is None
                    else _count(cfg.get("move_per_day"), f"move_per_day for agent {name}", 0),
                )
            )
        default = data.get("calls_per_minute")
        return cls(profiles, global_deny=_entries(data.get("global_deny")),
                   calls_per_minute=DEFAULT_CALLS_PER_MINUTE if default is None else default,
                   delete=DeletePolicy.parse(data.get("delete")), move=MovePolicy.parse(data.get("move")))

    def __iter__(self):
        return iter(self._profiles)

    def calls_per_minute(self, profile: Profile) -> int:
        return profile.calls_per_minute or self.default_calls_per_minute

    def get(self, name: str) -> Profile | None:
        return next((p for p in self._profiles if p.name == name), None)

    def legacy_hashes(self) -> list[tuple[str, str]]:
        """(sha256, agent) for profiles that still carry token_sha256 in profiles.yaml."""
        return [(p.token_sha256, p.name) for p in self._profiles if p.token_sha256]

    def for_token(self, token: str | None) -> Profile | None:
        """Profile for a token listed as token_sha256 in profiles.yaml (the pre-tokens.yaml form)."""
        if not token:
            return None
        digest = hash_token(token).encode()
        found = None
        for p in self._profiles:  # compare against every hash, in constant time, with no early exit
            if p.token_sha256 and hmac.compare_digest(digest, p.token_sha256.lower().encode()) and found is None:
                found = p
        return found

    def for_ip(self, ip: str | None) -> Profile | None:
        if not ip:
            return None
        return next((p for p in self._profiles if ip in p.tailnet_ips), None)

    def identify(self, token: str | None, ip: str | None) -> Profile | None:
        """A presented token decides; with no token, the caller's tailnet address may."""
        if token:
            return self.for_token(token)
        return self.for_ip(ip)
