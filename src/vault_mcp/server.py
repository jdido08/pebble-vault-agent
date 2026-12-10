"""MCP server exposing the Obsidian vault to agents, one profile per agent (by token, OAuth client or tailnet address)."""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import socket
import sys
import threading
import time
from contextlib import AsyncExitStack
from pathlib import Path
from dataclasses import dataclass, field
from typing import Any

import uvicorn
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.responses import JSONResponse

from . import tokens as tokfile
from .auth import Auth, Identity, Refusal
from .health import PROBE_HEADER, PROBE_VALUE
from .oauth import (OAuthConfigError, OAuthSettings, VaultOAuthProvider, check_no_loopback_addresses, client_id_map,
                    redirect_map)
from .profiles import Profile, Profiles
from .public import (CallLimiter, PublicConfigError, PublicSurface, RateLimiter, client_key, parse_listen,
                     public_listen_from_env)
from .tokens import TokenStore
from .access_md import AccessDoc
from .gitcommit import CommitError, VaultGit
from .guide import GENERIC, render as render_guide
from . import links
from .reload import ProfileReloader
from .vault import Denied, NotFound, Vault, VaultError, WriteDenied, own_folder

INSTRUCTIONS = GENERIC  # used until an agent is identified; then it gets its own guide (guide.py)

DEFAULT_CONFIG = Path(os.environ.get("VAULT_MCP_CONFIG", "~/.config/vault-mcp/profiles.yaml")).expanduser()
DEFAULT_TOKENS = Path(os.environ["VAULT_MCP_TOKENS"]).expanduser() if os.environ.get("VAULT_MCP_TOKENS") else None
DEFAULT_AUDIT = Path(os.environ.get("VAULT_MCP_AUDIT", "~/.local/state/vault-mcp/audit.jsonl")).expanduser()


def bearer(headers: Any) -> str | None:
    value = (headers or {}).get("authorization") or ""
    scheme, _, token = value.partition(" ")
    return token.strip() if scheme.lower() == "bearer" and token.strip() else None


def _tid(who: Identity | Refusal) -> dict:
    """The token id for the audit log (never the token or its hash)."""
    return {"token_id": who.token_id} if who.token_id else {}


class AuditLog:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, agent: str, tool: str, args: dict, outcome: str, detail: str = "") -> None:
        entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "agent": agent, "tool": tool, **args, "outcome": outcome}
        if detail:
            entry["detail"] = detail
        with self.path.open("a") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def tail(self, keep, limit: int, max_bytes: int = 8_000_000) -> tuple[list[dict], bool]:
        """Newest-first entries for which keep(entry) is true: at most `limit`, reading back from the end
        of the file no further than `max_bytes`. Returns (entries, complete): complete is false if the scan
        stopped at max_bytes before reaching the start of the log or the limit. Read only."""
        out: list[dict] = []
        try:
            f = self.path.open("rb")
        except FileNotFoundError:
            return out, True

        def take(line: bytes) -> None:
            try:
                entry = json.loads(line)
            except ValueError:
                return  # a line being written right now, or damaged: skip it
            if isinstance(entry, dict) and keep(entry):
                out.append(entry)

        with f:
            f.seek(0, os.SEEK_END)
            pos, scanned, rest = f.tell(), 0, b""
            while pos > 0 and scanned < max_bytes and len(out) < limit:
                step = min(65536, pos)
                pos -= step
                f.seek(pos)
                rest = f.read(step) + rest
                scanned += step
                lines = rest.split(b"\n")
                rest = lines[0]  # may be the end of an earlier line: keep it for the next round
                for line in reversed(lines[1:]):
                    if line.strip() and len(out) < limit:
                        take(line)
            if pos == 0 and rest.strip() and len(out) < limit:
                take(rest)
        return out[:limit], pos == 0 or len(out) >= limit


def _as_auth(auth: Auth | Profiles) -> Auth:
    return auth if isinstance(auth, Auth) else Auth(auth)


MY_CALLS_MAX = 200
ADMIN_LOG_MAX = 500
MAX_REASON_CHARS = 300
RECENT_DELETES_MAX_DAYS = 90
RECENT_DELETES_MAX = 500
SAVER = "vault-mcp"   # author of the "save before move" snapshot: John's pending edits, not the agent's work


class AdminOnly(VaultError):
    """A tool only the log admin may use. Audited as "denied"."""


def build_server(vault_root: Path, auth: Auth | Profiles, audit: AuditLog,
                 calls: CallLimiter | None = None, *, public: bool = False, git: VaultGit | None = None,
                 write_lock: threading.Lock | None = None) -> MCPServer:
    """public: the tool set for the public (Funnel) listener, which never has admin_read_log.
    git: commits each write (None: writes aren't committed). write_lock: shared by both listeners' tool
    sets, so writes and their commits never interleave."""
    auth = _as_auth(auth)
    calls = calls or CallLimiter()
    write_lock = write_lock or threading.Lock()

    async def tailored_instructions(ctx, call_next):
        """MCP middleware: an agent's connect-time instructions are its own guide (what it may read and
        write, its folder, the inbox, the house rules), not the generic text. The HTTP guard has already
        identified the caller; if anything about that is missing, the generic text stands."""
        result = await call_next(ctx)
        if ctx.method in ("initialize", "server/discover") and isinstance(result, dict):
            request = getattr(ctx, "request", None)
            who = (getattr(request, "scope", None) or {}).get("state", {}).get("vault_identity")
            if isinstance(who, Identity):
                # The guard identified the caller from the current profiles on this very request.
                result["instructions"] = render_guide(who.profile)
        return result

    mcp = MCPServer(name="vault", instructions=INSTRUCTIONS, middleware=[tailored_instructions])

    def caller(ctx: Context) -> Identity | Refusal:
        request = ctx.request_context.request
        # The HTTP guard identified this request already (including OAuth, which needs a call to GitHub).
        if request is not None:
            who = request.scope.get("state", {}).get("vault_identity")
            if who is not None:
                return who
        ip = request.client.host if request is not None and request.client else None
        return auth.identify(bearer(ctx.headers), ip)

    def run(ctx: Context, tool: str, args: dict, op):
        who = caller(ctx)
        if isinstance(who, Refusal):
            audit.record("?", tool, {**args, **_tid(who)}, "unauthenticated", who.reason)
            raise ToolError("Missing or unknown token.")
        profile = who.profile
        args = {**args, **_tid(who)}
        rate = auth.profiles.calls_per_minute(profile)
        if wait := calls.take(profile.name, rate):
            audit.record(profile.name, tool, args, "rate_limited", f"{rate} calls a minute")
            raise ToolError(f"Rate limit: {profile.name} may make {rate} calls a minute. "
                            f"Try again in {math.ceil(wait)} s.")
        try:
            result = op(Vault(vault_root, profile), who)
        except VaultError as e:
            if isinstance(e, (Denied, WriteDenied, AdminOnly)):
                outcome = "denied"
            elif isinstance(e, NotFound):
                outcome = "not_found"
            else:
                outcome = "refused"
            audit.record(profile.name, tool, args, outcome, str(e))
            raise ToolError(str(e)) from e
        detail = ""
        if isinstance(result, dict) and "commit" in result:  # a write: record its commit (or why there isn't one)
            args = {**args, "note": result.get("path"), "commit": result["commit"]}
            detail = result.get("commit_error", "")
        elif isinstance(result, dict) and "deleted" in result:  # delete_note: every note and commit
            args = {**args, "notes": [d["path"] for d in result["deleted"]],
                    "commits": [d["commit"] for d in result["deleted"]]}
            detail = "; ".join([d["commit_error"] for d in result["deleted"] if d.get("commit_error")]
                               + [f"{f['path']}: {f['error']}" for f in result["failed"]])
        elif isinstance(result, dict) and "moved" in result:  # move_note: every move and its commit
            args = {**args, "notes": [f"{m['from']} -> {m['to']}" for m in result["moved"]],
                    "commits": [m["commit"] for m in result["moved"]]}
            detail = "; ".join([m["commit_error"] for m in result["moved"] if m.get("commit_error")]
                               + [f"{f['from']}: {f['error']}" for f in result["failed"]])
        audit.record(profile.name, tool, args, "ok", detail)
        return result

    def committed(v: Vault, write) -> dict:
        """Do one write and commit it, holding the lock across both."""
        with write_lock:
            result = write()
            commit, error = None, ""
            if git is None:
                error = "git commits are off"
            else:
                try:
                    commit = git.commit(result["path"], v.profile.name, result["action"])
                except CommitError as e:
                    error = f"not committed: {e}"
        result = {**result, "committed": commit is not None, "commit": commit}
        if error:
            result["commit_error"] = error
        return result

    @mcp.tool()
    def whoami(ctx: Context) -> dict:
        """Who the server thinks you are, and which folders you may read and write."""
        def me(v, who):
            out = {"agent": v.profile.name, "identified_by": who.how}
            if who.token_id:
                out["token_id"] = who.token_id
            return {**out, **v.profile.scopes(), "guide": render_guide(v.profile)}

        return run(ctx, "whoami", {}, me)

    @mcp.tool()
    def read_note(path: str, ctx: Context) -> dict:
        """Read a note. Returns its content and a version; pass that version to write_note to replace it."""
        return run(ctx, "read_note", {"path": path}, lambda v, _: v.read_note(path))

    @mcp.tool()
    def list_folder(ctx: Context, path: str = "") -> dict:
        """List the subfolders and notes in a folder. Use '' for the vault root."""
        return run(ctx, "list_folder", {"path": path}, lambda v, _: v.list_folder(path))

    @mcp.tool()
    def search_notes(query: str, ctx: Context, folder: str = "", limit: int = 30) -> dict:
        """Case-insensitive text search across note titles and contents. Returns paths and matching lines."""
        return run(ctx, "search_notes", {"query": query, "folder": folder},
                   lambda v, _: v.search_notes(query, folder, limit))

    @mcp.tool()
    def recent_changes(ctx: Context, days: int = 7, folder: str = "", limit: int = 50) -> dict:
        """Notes modified in the last N days, newest first."""
        return run(ctx, "recent_changes", {"days": days, "folder": folder},
                   lambda v, _: v.recent_changes(days, folder, limit))

    @mcp.tool()
    def write_note(path: str, content: str, ctx: Context, version: str | None = None) -> dict:
        """Create a note, or replace one you have read (pass its version). Only allowed folders are writable."""
        return run(ctx, "write_note", {"path": path, "bytes": len(content.encode())},
                   lambda v, _: committed(v, lambda: v.write_note(path, content, version)))

    @mcp.tool()
    def create_note(path: str, content: str, ctx: Context) -> dict:
        """Create a new Markdown note. Fails if a note already exists at that path."""
        return run(ctx, "create_note", {"path": path, "bytes": len(content.encode())},
                   lambda v, _: committed(v, lambda: v.create_note(path, content)))

    @mcp.tool()
    def append_note(path: str, content: str, ctx: Context) -> dict:
        """Add text at the end of an existing note, on a new line (e.g. a new to-do)."""
        return run(ctx, "append_note", {"path": path, "bytes": len(content.encode())},
                   lambda v, _: committed(v, lambda: v.append_note(path, content)))

    @mcp.tool()
    def edit_note(path: str, find: str, replace: str, ctx: Context) -> dict:
        """Replace one exact piece of text in a note. `find` must appear exactly once; copy it from read_note."""
        return run(ctx, "edit_note", {"path": path, "find_bytes": len(find.encode()), "replace_bytes": len(replace.encode())},
                   lambda v, _: committed(v, lambda: v.edit_note(path, find, replace)))

    def delete_one(v: Vault, rel: str, full: Path, reason: str) -> dict:
        """Delete one checked note so that it can always be undone from git: first commit the note as it is
        now (if it's new or changed since its last commit), then remove it and commit the removal, with the
        reason in the commit message, both under the agent's name. Called holding the write lock."""
        stamp = Vault._stamp(full)   # if the note changes after this (John on his phone), it's kept
        try:
            saved = git.commit(rel, v.profile.name, "save before delete")
        except CommitError as e:
            raise VaultError(f"Not deleted: couldn't save '{rel}' to git first ({e}).") from None
        result = v.delete_note(rel, full, expect=stamp)
        commit, error = None, ""
        try:
            commit = git.commit(rel, v.profile.name, "delete", body=f"Reason: {reason}")
        except CommitError as e:
            error = f"deleted, but the removal wasn't committed: {e}. The note is still in git history."
        result = {**result, "committed": commit is not None, "commit": commit, "saved_first": saved}
        if error:
            result["commit_error"] = error
        return result

    def delete_committed(v: Vault, paths: list[str], reason: str) -> dict:
        """Delete up to delete.per_call notes, each its own pair of commits. Every note is checked before any
        is deleted: one refusal means nothing is deleted. Outside the agent's own folder the note must be in
        its delete_allow, not protected, created by an agent (unless delete.johns_notes covers it), and within
        its daily limit. With no git, nothing is deleted."""
        name = v.profile.name
        reason = " ".join((reason or "").split())
        if not reason:
            raise VaultError("Give a reason for the delete (it goes in the git commit, so John can see why).")
        if len(reason) > MAX_REASON_CHARS:
            raise VaultError(f"The reason is too long ({len(reason)} characters; limit {MAX_REASON_CHARS}).")
        paths = [p for p in paths if p and p.strip()]
        if not paths:
            raise VaultError("Give the note to delete, e.g. path='agents/muse/old.md'.")
        per_call = v.profile.delete_policy.per_call
        if len(paths) > per_call:
            raise VaultError(f"Too many notes in one call ({len(paths)}; limit {per_call}). Delete them in smaller "
                             "batches, and only notes that are clearly no longer needed.")
        with write_lock:
            if git is None or not git.available:
                raise VaultError("Can't delete: the vault's git history is off, so the delete couldn't be undone. "
                                 + (git.reason if git is not None else ""))
            checked: dict[str, tuple[Path, bool]] = {}
            for p in paths:
                rel, full, own = v.deletable(p)
                if not own and not v.profile.may_delete_johns(rel) and not git.created_by_agent(rel):
                    raise WriteDenied(f"Not allowed to delete '{rel}': John wrote it (no agent created it), so only "
                                      "John can delete it. Suggest it in agents/inbox/ instead.")
                checked.setdefault(rel, (full, own))
            beyond = sum(1 for _, own in checked.values() if not own)
            if beyond:
                limit = v.profile.deletes_per_day
                mine = own_folder(name)
                used = sum(1 for d in git.deletions("24 hours ago")
                           if d["agent"] == name and not (mine and d["path"].startswith(mine + "/")))
                if used + beyond > limit:
                    raise VaultError(f"Daily limit: {name} may delete {limit} notes outside its own folder in any "
                                     f"24 hours and has deleted {used}. Nothing was deleted. Leave the rest for later, "
                                     "or list them for John in agents/inbox/.")
            deleted, failed = [], []
            for rel, (full, _own) in checked.items():
                try:
                    deleted.append(delete_one(v, rel, full, reason))
                except VaultError as e:
                    if len(checked) == 1:
                        raise
                    failed.append({"path": rel, "error": str(e)})
        return {"deleted": deleted, "failed": failed, "reason": reason}

    @mcp.tool()
    def delete_note(reason: str, ctx: Context, path: str = "", paths: list[str] | None = None) -> dict:
        """Delete a note (path) or a few notes (paths), with a short reason that goes in the git commit. Each
        delete is its own commit under your name, so John can undo it. Allowed in your own folder (agents/<you>/)
        and, if your access says so (whoami: delete_allow), in notes other agents created elsewhere; protected
        notes and notes John wrote are refused. Limits per call and per day apply (whoami: delete_limits)."""
        targets = ([path] if path else []) + list(paths or [])
        return run(ctx, "delete_note", {"paths": targets, "reason": reason},
                   lambda v, _: delete_committed(v, targets, reason))

    @mcp.tool()
    def recent_deletes(ctx: Context, days: int = 7, agents_only: bool = True, limit: int = 100) -> dict:
        """Notes deleted in the last N days (newest first): who deleted each, when, why, and the git command
        that restores it. agents_only=False also includes John's own deletes (from the vault backup)."""
        def history(v, _):
            if git is None or not git.available:
                raise VaultError("The vault's git history is off, so deletes can't be listed.")
            d = max(1, min(days, RECENT_DELETES_MAX_DAYS))
            n = max(1, min(limit, RECENT_DELETES_MAX))
            hits = [e for e in git.deletions(f"{d} days ago")
                    if (e["agent"] or not agents_only) and v.profile.can_read(e["path"])]
            out = [{"path": e["path"], "deleted_by": e["agent"] or f"John ({e['author']})", "when": e["when"],
                    "reason": e["reason"], "commit": e["commit"],
                    "restore": f"git checkout {e['commit']}^ -- '{e['path']}'"} for e in hits[:n]]
            return {"days": d, "deletes": out, "count": len(out), "total": len(hits)}
        return run(ctx, "recent_deletes", {"days": days, "agents_only": agents_only}, history)

    def clean_reason(reason: str, what: str) -> str:
        reason = " ".join((reason or "").split())
        if not reason:
            raise VaultError(f"Give a reason for the {what} (it goes in the git commit, so John can see why).")
        if len(reason) > MAX_REASON_CHARS:
            raise VaultError(f"The reason is too long ({len(reason)} characters; limit {MAX_REASON_CHARS}).")
        return reason

    def move_one(v: Vault, src: str, src_full: Path, dst: str, dst_full: Path, reason: str) -> dict:
        """Move one checked note and fix every link the move would break, as one commit. Called holding the
        write lock, with git available.

        1. Work out which notes' links change (links.py): the moved note itself, and any note that links by
           the old or new name. A note the agent can't write that would need a change refuses the move, so a
           move never leaves a broken link behind.
        2. Commit those notes as they are now, if they're new or changed since their last commit ("vault-mcp:
           save before move"), so the move's own commit holds only the move and the link changes.
        3. Move the file (never over another note), rewrite the links, and commit it all as one commit under
           the agent's name, with Reason, Moved-from, Moved-to and Links-updated in the body. `git log
           --follow` follows the note through it, and `git revert <commit>` undoes the whole move."""
        name = v.profile.name
        before = links.Index(v.note_paths())
        after = before.moved(src, dst)
        plans: dict[str, tuple[bytes, links.Rewrite]] = {}
        for rel in before.paths:
            full = v.root / rel
            try:
                raw = full.read_bytes()
                text = raw.decode("utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            if rel != src and not links.may_change(text, src, dst):
                continue
            rw = links.rewrite(text, rel, dst if rel == src else rel, src, dst, before, after)
            if rw.text != text or rw.unresolved:
                plans[rel] = (raw, rw)
        blocked = [rel for rel, (raw, rw) in plans.items()
                   if rel != src and rw.text.encode() != raw and not v.profile.can_write(rel)]
        if blocked:
            shown = [r for r in blocked if v.profile.can_read(r)]
            raise VaultError(f"Not moved: {len(blocked)} note(s) you can't edit link to '{src}' and would break"
                             + (f" ({', '.join(shown[:10])})" if shown else "")
                             + ". Ask John in agents/inbox/ to move it instead.")
        unresolved = sum(rw.unresolved for _, rw in plans.values())
        if unresolved:
            raise VaultError(f"Not moved: {unresolved} link(s) to or near '{src}' couldn't be kept working after the "
                             "move (another note has the same name). Pick a different name or folder.")
        changes = {rel: rw for rel, (raw, rw) in plans.items() if rw.text.encode() != raw}
        stamps = {rel: Vault._stamp(v.root / rel) for rel in [src, *changes]}
        try:
            saved = git.commit_paths([src, *changes], SAVER, f"{SAVER}: save before move by {name}")
        except CommitError as e:
            raise VaultError(f"Not moved: couldn't save '{src}' to git first ({e}).") from None
        if any(Vault._stamp(v.root / rel) != st for rel, st in stamps.items()):
            raise VaultError(f"Not moved: '{src}' or a note linking to it changed just now. Try again.")
        v.move_file(src, src_full, dst, dst_full, expect=stamps[src])
        updated, not_updated = [], []
        for rel, rw in changes.items():
            where = dst if rel == src else rel
            try:
                v.replace_text(where, rw.text.encode("utf-8"), stamps[rel])
                if rel != src:
                    updated.append(rel)
            except VaultError as e:
                not_updated.append({"path": where, "error": str(e)})
        body = (f"Reason: {reason}\nMoved-from: {src}\nMoved-to: {dst}\nLinks-updated: {len(updated)}")
        commit, error = None, ""
        try:
            commit = git.commit_paths([src, dst, *updated], name, f"{name}: move {src} -> {dst}\n\n{body}")
        except CommitError as e:
            error = f"moved, but not committed: {e}. The backup will commit it within the hour."
        result = {"from": src, "to": dst, "links_updated": updated, "committed": commit is not None,
                  "commit": commit, "saved_first": saved}
        if not_updated:
            result["links_not_updated"] = not_updated
        if error:
            result["commit_error"] = error
        return result

    def move_committed(v: Vault, pairs: list[tuple[str, str]], reason: str) -> dict:
        """Move up to move.per_call notes, each its own commit. Every move is checked before any is made: one
        refusal means nothing moves. Outside the agent's own folder both ends must be in its move_allow and
        outside move.protected, the note must have been created by an agent (unless move.johns_notes covers
        it), and the daily limit applies. With no git, nothing is moved."""
        name = v.profile.name
        reason = clean_reason(reason, "move")
        pairs = [(s_.strip(), d.strip()) for s_, d in pairs if (s_ or "").strip() or (d or "").strip()]
        if not pairs:
            raise VaultError("Give the note to move and where, e.g. source='Notes/a.md', destination='Projects/a.md'.")
        per_call = v.profile.move_policy.per_call
        if len(pairs) > per_call:
            raise VaultError(f"Too many moves in one call ({len(pairs)}; limit {per_call}). Move them in smaller batches.")
        with write_lock:
            if git is None or not git.available:
                raise VaultError("Can't move: the vault's git history is off, so the move couldn't be undone. "
                                 + (git.reason if git is not None else ""))
            checked = []
            sources, dests = set(), set()
            for s_, d in pairs:
                src, src_full, dst, dst_full, own = v.movable(s_, d)
                if src in sources or dst in dests or dst in sources or src in dests:
                    raise VaultError(f"'{src}' or '{dst}' appears in more than one move in this call.")
                sources.add(src)
                dests.add(dst)
                if not v._in_own(src, src_full) and not v.profile.may_move_johns(src) and not git.created_by_agent(src):
                    raise WriteDenied(f"Not allowed to move '{src}': John wrote it (no agent created it), so only "
                                      "John can move it. Suggest it in agents/inbox/ instead.")
                checked.append((src, src_full, dst, dst_full, own))
            beyond = sum(1 for c in checked if not c[4])
            if beyond:
                limit = v.profile.moves_per_day
                mine = own_folder(name)
                inside = lambda p: bool(mine) and p.startswith(mine + "/")  # noqa: E731
                used = sum(1 for m in git.moves("24 hours ago")
                           if m["agent"] == name and not (inside(m["old"]) and inside(m["new"])))
                if used + beyond > limit:
                    raise VaultError(f"Daily limit: {name} may move {limit} notes outside its own folder in any "
                                     f"24 hours and has moved {used}. Nothing was moved. Leave the rest for later.")
            moved, failed = [], []
            for src, src_full, dst, dst_full, _own in checked:
                try:
                    moved.append(move_one(v, src, src_full, dst, dst_full, reason))
                except VaultError as e:
                    if len(checked) == 1:
                        raise
                    failed.append({"from": src, "to": dst, "error": str(e)})
        return {"moved": moved, "failed": failed, "reason": reason}

    @mcp.tool()
    def move_note(reason: str, ctx: Context, source: str = "", destination: str = "",
                  moves: list[dict] | None = None) -> dict:
        """Move or rename a note (source -> destination), or a few at once (moves: [{"source": ..., "destination":
        ...}]), with a short reason that goes in the git commit. A destination ending in "/" is a folder (the note
        keeps its name). Links to the note ([[wikilinks]] and Markdown links) are updated across the vault in the
        same commit, so nothing breaks; John can undo a move with git revert. Never replaces an existing note.
        Allowed within your own folder (agents/<you>/) and, if your access says so (whoami: move_allow), for notes
        agents created elsewhere; protected folders and notes John wrote are refused. Limits per call and per day
        apply (whoami: move_limits)."""
        pairs = ([(source, destination)] if source or destination else []) + [
            (str((m or {}).get("source", "")), str((m or {}).get("destination", ""))) for m in (moves or [])]
        return run(ctx, "move_note", {"moves": [f"{a} -> {b}" for a, b in pairs], "reason": reason},
                   lambda v, _: move_committed(v, pairs, reason))

    @mcp.tool()
    def recent_moves(ctx: Context, days: int = 7, limit: int = 100) -> dict:
        """Notes agents moved or renamed in the last N days (newest first): who, when, why, how many notes' links
        were updated, and the git command that undoes each move."""
        def history(v, _):
            if git is None or not git.available:
                raise VaultError("The vault's git history is off, so moves can't be listed.")
            d = max(1, min(days, RECENT_DELETES_MAX_DAYS))
            n = max(1, min(limit, RECENT_DELETES_MAX))
            hits = [m for m in git.moves(f"{d} days ago") if v.profile.can_read(m["old"]) and v.profile.can_read(m["new"])]
            out = [{"from": m["old"], "to": m["new"], "moved_by": m["agent"], "when": m["when"], "reason": m["reason"],
                    "links_updated": m["links_updated"], "commit": m["commit"],
                    "undo": f"git revert {m['commit']}"} for m in hits[:n]]
            return {"days": d, "moves": out, "count": len(out), "total": len(hits)}
        return run(ctx, "recent_moves", {"days": days}, history)

    @mcp.tool()
    def my_recent_calls(ctx: Context, limit: int = 50) -> dict:
        """Your own most recent calls to this server (newest first): tool, path, outcome, commit."""
        def mine(v, _):
            n = max(1, min(limit, MY_CALLS_MAX))
            name = v.profile.name
            calls_, complete = audit.tail(lambda e: e.get("agent") == name, n)
            return {"agent": name, "calls": calls_, "count": len(calls_), "complete": complete}
        return run(ctx, "my_recent_calls", {"limit": limit}, mine)

    if not public:
        @mcp.tool()
        def admin_read_log(ctx: Context, limit: int = 100, agent: str = "", tool: str = "", outcome: str = "") -> dict:
            """Admin only: recent calls by every agent (newest first), optionally filtered by agent, tool or outcome."""
            def read_all(v, who):
                if not (v.profile.log_admin and who.how == "token"):
                    raise AdminOnly("admin_read_log is only for the log admin, with its vault-mcp token.")
                n = max(1, min(limit, ADMIN_LOG_MAX))
                want = {"agent": agent, "tool": tool, "outcome": outcome}
                keep = lambda e: all(not v_ or e.get(k) == v_ for k, v_ in want.items())  # noqa: E731
                entries, complete = audit.tail(keep, n)
                return {"calls": entries, "count": len(entries), "complete": complete}
            return run(ctx, "admin_read_log", {"limit": limit, "filter_agent": agent, "filter_tool": tool,
                                               "filter_outcome": outcome}, read_all)

    return mcp


MCP_PATH = "/mcp"


def _is_mcp_path(path: str) -> bool:
    return path == MCP_PATH or path.startswith(MCP_PATH + "/")


@dataclass(frozen=True)
class PublicListener:
    """Phase 4: the localhost listener Tailscale Funnel forwards the internet to (see public.py)."""
    host: str
    port: int
    limiter: RateLimiter = field(default_factory=RateLimiter)


def _too_many(wait: float) -> JSONResponse:
    return JSONResponse({"error": "Too many requests."}, status_code=429,
                        headers={"Retry-After": str(max(1, math.ceil(wait)))})


def _is_health_probe(headers: dict, ip: str | None, who: Refusal, on_public: bool,
                     probe_sources: frozenset[str]) -> bool:
    """Whether a refused request is our own health check, for the audit label only. All of: the tailnet
    listener (never Funnel, whose requests also arrive from a local address), from one of
    probe_sources (WireGuard means no other device can send from the ThinkPad's address), no token
    at all (a wrong token stays a failed sign-in), and the probe header. The request is refused
    either way, exactly as without the header."""
    return (not on_public and ip is not None and ip in probe_sources and who.reason == "no_credentials"
            and headers.get(PROBE_HEADER.lower(), "").strip().lower() == PROBE_VALUE)


def build_app(vault_root: Path, auth: Auth | Profiles, audit: AuditLog, allowed_hosts: list[str],
              public: PublicListener | None = None, calls: CallLimiter | None = None,
              probe_sources: frozenset[str] | set[str] = frozenset(), git: VaultGit | None | str = "auto",
              write_lock: threading.Lock | None = None):
    """probe_sources: addresses whose token-less requests on the tailnet listener may label themselves
    as health checks (the ThinkPad's own tailnet address). The label is all it changes."""
    auth = _as_auth(auth)
    probe_sources = frozenset(probe_sources)
    calls = calls or CallLimiter()
    # If the vault can't be committed to, writes still work and each one reports git's reason.
    git = VaultGit(vault_root) if git == "auto" else git
    write_lock = write_lock or threading.Lock()
    mcp = build_server(vault_root, auth, audit, calls, git=git, write_lock=write_lock)
    # The public listener gets its own tool set, without admin_read_log.
    mcp_public = build_server(vault_root, auth, audit, calls, public=True, git=git, write_lock=write_lock) \
        if public is not None else None
    # Phase 3: the OAuth proxy's discovery, registration, consent, GitHub callback and token routes.
    oauth_routes = auth.oauth.get_routes(MCP_PATH) if auth.oauth is not None else []
    oauth_app = Starlette(routes=oauth_routes) if auth.oauth is not None else None
    if public is not None and auth.oauth is None:
        raise PublicConfigError("The public listener needs OAuth on (phase 3 settings)")
    surface = PublicSurface.build(str(auth.oauth.base_url), oauth_routes, MCP_PATH) if public is not None else None

    def challenge(token: str | None) -> dict:
        """RFC 9728: point OAuth clients (claude.ai) at the metadata that starts the sign-in."""
        if auth.oauth is None:
            return {}
        error = 'error="invalid_token", ' if token else ""
        return {"WWW-Authenticate": f'Bearer {error}resource_metadata="{auth.oauth.resource_metadata_url()}"'}
    security = TransportSecuritySettings(
        allowed_hosts=allowed_hosts,
        allowed_origins=[f"http://{h}" for h in allowed_hosts] + [f"https://{h}" for h in allowed_hosts],
    )
    app = mcp.streamable_http_app(streamable_http_path="/mcp", transport_security=security)
    public_app = mcp_public.streamable_http_app(streamable_http_path="/mcp", transport_security=security) \
        if mcp_public is not None else None
    servers = [m for m in (mcp, mcp_public) if m is not None]

    async def lifespan(scope, receive, send):
        """Start (and stop) both tool sets' session managers together."""
        await receive()  # lifespan.startup
        try:
            async with AsyncExitStack() as stack:
                for m in servers:
                    await stack.enter_async_context(m.session_manager.run())
                await send({"type": "lifespan.startup.complete"})
                await receive()  # lifespan.shutdown
        except Exception as e:  # noqa: BLE001
            await send({"type": "lifespan.startup.failed", "message": str(e)})
            raise
        await send({"type": "lifespan.shutdown.complete"})

    # Refuse unidentified requests before they reach MCP at all (no tool listing for strangers).
    async def guard(scope, receive, send, client: str | None = None):
        """client is set for requests on the public listener: OAuth only, rate limited."""
        if scope["type"] == "lifespan":
            await lifespan(scope, receive, send)
            return
        if scope["type"] == "http":
            path = scope.get("path", "")
            if oauth_app is not None and not _is_mcp_path(path):
                await oauth_app(scope, receive, send)  # OAuth endpoints are public by design
                return
            headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
            ip = (scope.get("client") or (None,))[0]
            token = bearer(headers)
            on_public = client is not None
            who = await auth.identify_request(token, ip, oauth_only=on_public)
            where = {"path": path, "ip": ip} if not on_public else {"path": path, "via": "funnel", "client": client}
            if isinstance(who, Refusal):
                if on_public and (wait := public.limiter.unauthenticated(client)):
                    await _too_many(wait)(scope, receive, send)  # past the limit: no audit line either
                    return
                outcome = "health_check" if _is_health_probe(headers, ip, who, on_public, probe_sources) \
                    else "unauthenticated"
                audit.record("?", "http", {**where, **_tid(who)}, outcome, who.reason)
                await JSONResponse({"error": "Missing or unknown token."}, status_code=401,
                                   headers=challenge(token))(scope, receive, send)
                return
            if on_public and (wait := public.limiter.agent(who.profile.name)):
                audit.record(who.profile.name, "http", {**where, **_tid(who)}, "rate_limited")
                await _too_many(wait)(scope, receive, send)
                return
            scope.setdefault("state", {})["vault_identity"] = who
        # Public requests get the public tool set (no admin_read_log); tailnet requests the full one.
        await (public_app if client is not None and public_app is not None else app)(scope, receive, send)

    if public is None:
        return guard

    async def public_entry(scope, receive, send):
        """Everything Funnel forwards: the public host, the sign-in and MCP paths, rate limited."""
        headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        path, method = scope.get("path", ""), scope.get("method", "GET")
        if not surface.host_ok(headers.get("host")):
            await JSONResponse({"error": "Not found."}, status_code=404)(scope, receive, send)
            return
        status = surface.check(method, path)
        if status:
            await JSONResponse({"error": "Not found." if status == 404 else "Method not allowed."},
                               status_code=status)(scope, receive, send)
            return
        client = client_key(headers, (scope.get("client") or (None,))[0])
        if path != MCP_PATH and (wait := public.limiter.signin(client, path)):
            await _too_many(wait)(scope, receive, send)
            return
        await guard(scope, receive, send, client=client)

    def on_public(scope) -> bool:
        server = scope.get("server") or (None, None)
        return server[1] == public.port and str(server[0]) == public.host

    # One process, two listeners: the tailnet one as before, and the public one for Funnel.
    async def entry(scope, receive, send):
        if scope["type"] in ("http", "websocket") and on_public(scope):
            if scope["type"] != "http":
                return  # no websockets on the public side
            await public_entry(scope, receive, send)
            return
        await guard(scope, receive, send)

    return entry


def _listen(host: str, port: int) -> socket.socket:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    return socket.create_server((host, port), family=family)


def start_background(a, vault: Path, auth: Auth, audit: AuditLog, git: VaultGit, write_lock: threading.Lock, store):
    """agents/ACCESS.md now, then watch profiles.yaml (and SIGHUP) for reloads, rewriting ACCESS.md each time."""
    access = None if a.no_access_md else AccessDoc(vault, git, write_lock, store, str(a.config))
    if access is not None:
        try:
            result = access.update(auth.profiles)
        except Exception as e:  # noqa: BLE001 - serving matters more than the note
            result = {"access_md_error": f"{type(e).__name__}: {e}"}
        audit.record("vault-mcp", "write_access_md", {"trigger": "startup", **result}, "error" if "access_md_error" in result else "ok")
        print(f"vault-mcp: agents/ACCESS.md: {result}", file=sys.stderr)
    reloader = ProfileReloader(a.config, auth, audit, on_reload=access.update if access else None,
                               interval=a.reload_interval)
    reloader.install_sighup()
    reloader.start()
    return reloader


def cmd_serve(a: argparse.Namespace) -> None:
    profiles = Profiles.load(a.config)
    store = TokenStore(tokens_path(a))
    if store.error:
        print(f"vault-mcp: {store.error}", file=sys.stderr)
    for e in store.entries():
        if e.active and profiles.get(e.agent) is None:
            print(f"vault-mcp: token {e.id} is for unknown agent '{e.agent}' and will be refused", file=sys.stderr)
    hosts = [h for h in a.allowed_host] or [f"{a.host}:*"]
    oauth = None
    try:
        settings = OAuthSettings.from_env(default_state_dir=a.audit.expanduser().parent / "oauth")
        if settings is not None:
            check_no_loopback_addresses(profiles)
            mapping = redirect_map(profiles)
            oauth = VaultOAuthProvider(settings, mapping, client_id_map=client_id_map(profiles))
        listen = public_listen_from_env() if a.public_listen is None else (
            None if a.public_listen == "" else parse_listen(a.public_listen))
        if listen is not None and oauth is None:
            raise PublicConfigError("The public listener (VAULT_MCP_PUBLIC_LISTEN) needs OAuth on: "
                                    "set the phase 3 settings too")
        if listen is not None and (listen[0], listen[1]) == (a.host, a.port):
            raise PublicConfigError("The public listener must use a different port from the tailnet one")
    except (OAuthConfigError, PublicConfigError) as e:
        sys.exit(f"vault-mcp: {e}")
    if oauth is not None:
        public_host = settings.public_url.split("://", 1)[1]
        hosts += [public_host, f"{public_host}:*"]
        print(f"vault-mcp: OAuth on at {settings.public_url} for "
              f"{', '.join(sorted(set(mapping.values()))) or 'no agents (no profile has oauth_redirect_uris)'}",
              file=sys.stderr)
    hosts = sorted(set(hosts + ["127.0.0.1:*", "localhost:*"]))
    public = PublicListener(*listen) if listen is not None else None
    # The health check connects from the ThinkPad itself, so its source is the tailnet listener's own address.
    vault = a.vault.expanduser()
    auth, audit = Auth(profiles, store, oauth), AuditLog(a.audit)
    git, write_lock = VaultGit(vault), threading.Lock()
    print(f"vault-mcp: git commits {'on' if git.available else 'off: ' + git.reason}", file=sys.stderr)
    app = build_app(vault, auth, audit, hosts, public, probe_sources={a.host}, git=git, write_lock=write_lock)
    start_background(a, vault, auth, audit, git, write_lock, store)
    if public is None:
        uvicorn.Server(uvicorn_config(app, host=a.host, port=a.port)).run()
        return
    sockets = [_listen(a.host, a.port), _listen(public.host, public.port)]
    print(f"vault-mcp: public listener on {public.host}:{public.port} (for Tailscale Funnel): "
          "sign-in and /mcp only, OAuth only, rate limited", file=sys.stderr)
    asyncio.run(uvicorn.Server(uvicorn_config(app)).serve(sockets=sockets))


# Seconds a stop waits for open requests before cancelling them. MCP clients hold a streaming request open
# for as long as they're connected; without a limit, uvicorn waits for it forever and a restart takes the
# service (and the public route) down until systemd kills it 90 s later. Clients reconnect by themselves.
GRACEFUL_SHUTDOWN_SECONDS = 5


def uvicorn_config(app, **kw) -> uvicorn.Config:
    # proxy_headers off: uvicorn would otherwise replace the client address with X-Forwarded-For for
    # connections from 127.0.0.1, which is where a tunnel's requests come from, and anyone could then
    # claim a tailnet address. The public listener reads X-Forwarded-For itself, for rate limits only.
    kw.setdefault("timeout_graceful_shutdown", GRACEFUL_SHUTDOWN_SECONDS)
    return uvicorn.Config(app, log_level="warning", proxy_headers=False, server_header=False, **kw)


def tokens_path(a: argparse.Namespace) -> Path:
    """tokens.yaml: --tokens, else $VAULT_MCP_TOKENS, else beside profiles.yaml."""
    if getattr(a, "tokens", None):
        return a.tokens.expanduser()
    return DEFAULT_TOKENS or a.config.expanduser().with_name("tokens.yaml")


def cmd_token_issue(a: argparse.Namespace) -> None:
    profiles = Profiles.load(a.config) if a.config.exists() else None
    if profiles is not None and profiles.get(a.agent) is None:
        sys.exit(f"No agent '{a.agent}' in {a.config}. Add its profile first.")
    path = tokens_path(a)
    token, entry = tokfile.issue(path, a.agent, a.label)
    # The token goes to stdout alone, so it can be captured straight into 1Password; everything
    # else goes to stderr. It is shown once and stored nowhere.
    print(f"Issued {entry.id} for {a.agent} (hash saved in {path}). The token is shown once:", file=sys.stderr)
    print(token)
    if profiles is not None and profiles.get(a.agent).token_sha256:
        print(f"Note: {a.agent} still has a legacy token_sha256 in {a.config}; remove it once the new token works.",
              file=sys.stderr)


def cmd_token_list(a: argparse.Namespace) -> None:
    path = tokens_path(a)
    rows = [(e.id, e.agent, "revoked " + e.revoked if e.revoked else "active", e.created, e.label)
            for e in tokfile.load_entries(path)]
    if a.config.exists():
        rows += [("legacy", agent, "active (token_sha256 in profiles.yaml)", "", "")
                 for _, agent in Profiles.load(a.config).legacy_hashes()]
    if not rows:
        print(f"No tokens in {path}.", file=sys.stderr)
        return
    widths = [max(len(r[i]) for r in rows) for i in range(5)]
    for r in [("ID", "AGENT", "STATUS", "CREATED", "LABEL"), *rows]:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip())


def cmd_token_revoke(a: argparse.Namespace) -> None:
    if bool(a.id) == bool(a.agent):
        sys.exit("Give a token id, or --agent NAME to revoke all of that agent's tokens.")
    done = tokfile.revoke(tokens_path(a), token_id=a.id, agent=a.agent)
    if not done:
        sys.exit("No matching active token.")
    for e in done:
        print(f"Revoked {e.id} ({e.agent}). The running server refuses it from the next request.", file=sys.stderr)


def cmd_lockdown(a: argparse.Namespace) -> None:
    from . import lockdown as ld

    if os.geteuid() != 0:
        sys.exit("vault-mcp: lockdown needs root (it turns Funnel off, replaces a root-only key and restarts "
                 "the service): sudo /opt/vault-mcp/venv/bin/vault-mcp lockdown")
    if not a.yes:
        if not sys.stdin.isatty():
            sys.exit("vault-mcp: lockdown asks for confirmation; pass --yes to run it unattended")
        print("This turns Tailscale Funnel off, invalidates every OAuth sign-in (Duet must reconnect) and "
              "restarts vault-mcp.\nClaude Code and Harold on the tailnet are not affected.", file=sys.stderr)
        if input("Type LOCKDOWN to go ahead: ").strip() != "LOCKDOWN":
            sys.exit("vault-mcp: nothing done")
    steps = ld.lockdown(a.signing_key, a.oauth_state, a.service, do_restart=not a.no_restart,
                        marker=a.lockdown_marker)
    for st in steps:
        print(f"{'OK  ' if st.ok else 'FAIL'}  {st.name}: {st.detail}")
    if not all(st.ok for st in steps):
        sys.exit("vault-mcp: lockdown did not fully complete; see FAIL lines above")
    print("Locked down. To reopen: RUNBOOK-phase4.md step 13 (Funnel on), then reconnect the connector in Claude.")


def cmd_health(a: argparse.Namespace) -> None:
    from . import health

    cfg = health.config_from(a)
    if a.dry_run:
        report = health.run_checks(cfg, health.Probe(cfg.timeout))
        print(health._lines(report))
        if report.cert_days is not None:
            print(f"certificate: {report.cert_days:.1f} days left")
        sys.exit(1 if report.failing else 0)
    try:
        cfg.topic = health.read_topic(a.topic_file)
    except (OSError, RuntimeError) as e:
        sys.exit(f"vault-mcp health: {e}")
    sys.exit(health.send_test_notification(cfg) if a.test_notification else health.run_once(cfg))


def read_only_paths(vault: Path, profiles: Profiles) -> list[str]:
    """Existing vault paths the service may only read, never write, at the file-permission level: the
    folders global_deny covers (matched exactly as vault-mcp matches them, ignoring case and Unicode form),
    plus .obsidian/ and .trash/. .git/ is left out: vault-mcp commits to it. Only the topmost path of
    each covered subtree is listed."""
    probe = Profile("_acl", global_deny=profiles.global_deny)
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(vault):
        d = Path(dirpath)
        keep = []
        for name in sorted(dirnames):
            rel = (d / name).relative_to(vault).as_posix()
            if rel == ".git":
                continue
            if probe._denied(rel) or probe._denied(rel + "/x"):
                out.append(rel)
            else:
                keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            rel = (d / name).relative_to(vault).as_posix()
            if probe._denied(rel):
                out.append(rel)
    return out


def cmd_read_only_paths(a: argparse.Namespace) -> None:
    for rel in read_only_paths(a.vault.expanduser(), Profiles.load(a.config)):
        print(rel)


def main() -> None:
    parser = argparse.ArgumentParser(prog="vault-mcp")
    sub = parser.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the MCP server")
    s.add_argument("--vault", type=Path, default=Path("~/vault"))
    s.add_argument("--audit", type=Path, default=DEFAULT_AUDIT)
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("--allowed-host", action="append", default=[],
                   help="Host header to accept, e.g. 'thinkpad:*' (repeatable)")
    s.add_argument("--public-listen", default=None, metavar="HOST:PORT",
                   help="localhost address Tailscale Funnel forwards to, e.g. 127.0.0.1:8780 "
                        "(default: $VAULT_MCP_PUBLIC_LISTEN; '' turns it off). Needs OAuth on.")
    s.add_argument("--reload-interval", type=float, default=2.0,
                   help="seconds between checks of profiles.yaml for changes (SIGHUP also reloads)")
    s.add_argument("--no-access-md", action="store_true", help="don't write agents/ACCESS.md")
    s.set_defaults(func=cmd_serve)

    def config_args(p):
        p.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="profiles.yaml")
        p.add_argument("--tokens", type=Path, default=None, help="tokens.yaml (default: beside profiles.yaml)")

    config_args(s)

    tok = sub.add_parser("token", help="issue, list or revoke agent tokens")
    tsub = tok.add_subparsers(dest="token_cmd", required=True)
    ti = tsub.add_parser("issue", help="issue a token for an agent (printed once, stored as a hash)")
    ti.add_argument("agent")
    ti.add_argument("--label", default="", help="what the token is for, e.g. 'ThinkPad Claude Code'")
    config_args(ti)
    ti.set_defaults(func=cmd_token_issue)
    tl = tsub.add_parser("list", help="list tokens (ids and status, never hashes or tokens)")
    config_args(tl)
    tl.set_defaults(func=cmd_token_list)
    tr = tsub.add_parser("revoke", help="revoke a token by id, or all of an agent's tokens")
    tr.add_argument("id", nargs="?")
    tr.add_argument("--agent")
    config_args(tr)
    tr.set_defaults(func=cmd_token_revoke)

    ro = sub.add_parser("read-only-paths", help="vault paths the service may only read (for setup-service-user.sh)")
    ro.add_argument("--vault", type=Path, default=Path("~/vault"))
    config_args(ro)
    ro.set_defaults(func=cmd_read_only_paths)

    lk = sub.add_parser("lockdown", help="emergency stop for public access: Funnel off, every OAuth sign-in "
                                          "revoked, service restarted (run with sudo)")
    lk.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    lk.add_argument("--no-restart", action="store_true", help="skip the restart (old OAuth tokens then keep "
                                                               "working until vault-mcp restarts)")
    lk.add_argument("--signing-key", type=Path, default=Path("/etc/vault-mcp/oauth-signing-key"))
    lk.add_argument("--oauth-state", type=Path, default=Path("/var/lib/vault-mcp/oauth"))
    lk.add_argument("--service", default="vault-mcp")
    lk.add_argument("--lockdown-marker", type=Path, default=Path("/var/lib/vault-mcp/lockdown-active"),
                    help="marker that tells the health check Funnel is off on purpose")
    lk.set_defaults(func=cmd_lockdown)

    hc = sub.add_parser("health", help="check vault-mcp and its public address; alert through ntfy on changes "
                                       "(run by vault-mcp-health.timer)")
    hc.add_argument("--service", default="vault-mcp")
    hc.add_argument("--tailnet-url", default="http://100.64.0.10:8765/mcp")
    hc.add_argument("--public-host", default="myhost.example-tailnet.ts.net")
    hc.add_argument("--state-file", type=Path, default=Path("/var/lib/vault-mcp-health/state.json"))
    hc.add_argument("--lockdown-marker", type=Path, default=Path("/var/lib/vault-mcp/lockdown-active"))
    hc.add_argument("--ntfy-server", default="https://ntfy.sh")
    hc.add_argument("--topic-file", type=Path, default=None,
                    help="file holding the ntfy topic (default: the systemd credential ntfy-topic)")
    hc.add_argument("--confirm-runs", type=int, default=2, help="failing runs in a row before alerting")
    hc.add_argument("--cert-warn-days", type=int, default=14)
    hc.add_argument("--test-notification", action="store_true", help="just send one test notification")
    hc.add_argument("--dry-run", action="store_true", help="run the checks and print them; send and save nothing")
    hc.set_defaults(func=cmd_health)

    # Older spelling of `token issue`.
    t = sub.add_parser("new-token", help="same as `token issue`")
    t.add_argument("agent")
    t.add_argument("--label", default="")
    config_args(t)
    t.set_defaults(func=cmd_token_issue)

    a = parser.parse_args()
    try:
        a.func(a)
    except tokfile.TokenFileError as e:
        sys.exit(f"vault-mcp: {e}")


if __name__ == "__main__":
    main()
