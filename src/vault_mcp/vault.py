"""Vault operations, scoped to one agent's profile.

Every path an agent passes is vault-relative ("about-me/profile.md"). It is decoded and
normalized, resolved to its real location, and checked against the profile (both as given and
as resolved) before any file is read. A path outside the caller's read scope is reported exactly
like a missing one, so scope can't be probed by comparing errors.
"""

from __future__ import annotations

import hashlib
import os
import re
import tempfile
import time
from pathlib import Path, PurePosixPath
from urllib.parse import unquote

from .profiles import Profile

MAX_NOTE_BYTES = 1_000_000     # a whole note, after any write
MAX_WRITE_BYTES = 256_000      # what one call may add (create_note content, append_note content, edit_note replace)
NOTE_SUFFIX = ".md"

AGENTS_DIR = "agents"
# Shared folders under agents/ that are never anyone's own folder, whatever an agent is called.
SHARED_AGENT_FOLDERS = ("inbox",)
_FOLDER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def own_folder(agent: str) -> str | None:
    """The agent's own folder, "agents/<agent>", or None if its name can't safely be a folder name."""
    if not _FOLDER_NAME.fullmatch(agent) or agent.casefold() in SHARED_AGENT_FOLDERS:
        return None
    return f"{AGENTS_DIR}/{agent}"


class VaultError(Exception):
    """A refused or failed operation. The message is shown to the agent."""


class NotFound(VaultError):
    """The note or folder doesn't exist (an ordinary outcome, not a refusal)."""


class Denied(NotFound):
    """Outside the caller's read scope. Carries the same message as NotFound so the agent can't
    tell the two apart; only the audit log records the difference."""


class WriteDenied(VaultError):
    """Outside the caller's write scope (or globally denied). Audited as "denied"."""


def _missing(kind: str, rel: str, denied: bool = False) -> NotFound:
    msg = f"No {kind} at '{rel}'."
    return Denied(msg) if denied else NotFound(msg)


NOTE_MODE = 0o664


def version_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


class Vault:
    def __init__(self, root: Path, profile: Profile):
        self.root = root.resolve()
        self.profile = profile

    # ---- paths -------------------------------------------------------------

    def _clean(self, path: str) -> str:
        """Normalize an agent-supplied path to a vault-relative POSIX path, or refuse it."""
        # Undo URL encoding (repeatedly, so "%252e%252e" can't smuggle in ".."), then check.
        for _ in range(5):
            decoded = unquote(path)
            if decoded == path:
                break
            path = decoded
        else:
            raise VaultError("Path is encoded too many times.")
        if "\x00" in path:
            raise VaultError("Path contains a null byte.")
        p = PurePosixPath(path.strip().replace("\\", "/"))
        if p.is_absolute():
            raise VaultError("Use a path relative to the vault root, e.g. 'about-me/profile.md'.")
        parts = [part for part in p.parts if part not in ("", ".")]
        if any(part == ".." for part in parts):
            raise VaultError("Paths may not contain '..'.")
        return "/".join(parts)

    def _inside(self, full: Path) -> bool:
        return full == self.root or self.root in full.parents

    def _resolve(self, rel: str) -> Path:
        """Absolute path for `rel`, for writing. Refuses symlinks anywhere along the path, so a
        link can't point a write at a file the profile doesn't allow (the vault has none)."""
        literal = self.root / rel
        full = literal.resolve()
        if not self._inside(full):
            raise VaultError(f"'{rel}' is outside the vault.")
        if full != literal:
            raise VaultError(f"'{rel}' goes through a symlink, which isn't allowed.")
        return full

    def _locate(self, rel: str, kind: str, allowed) -> Path:
        """Real path of `rel` for reading or listing. Both the path as given and its real location
        must be inside the vault and pass `allowed`; otherwise it is reported as missing. A symlink
        is followed only when its target is also in scope, and never out of the vault."""
        if not rel:
            return self.root
        full = (self.root / rel).resolve()
        if not self._inside(full) or not allowed(rel):
            raise _missing(kind, rel, denied=True)
        real_rel = self._rel(full)
        if real_rel and not allowed(real_rel):
            raise _missing(kind, rel, denied=True)
        return full

    def _readable(self, rel: str) -> Path:
        return self._locate(rel, "note", self.profile.can_read)

    def _listable(self, rel: str) -> Path:
        return self._locate(rel, "folder", self.profile.can_list)

    def _rel(self, full: Path) -> str:
        return full.relative_to(self.root).as_posix()

    def _walk_notes(self, folder: str = ""):
        """Yield (rel, full) for every readable note under `folder`."""
        base = self._listable(folder)
        if not base.is_dir():
            raise _missing("folder", folder)
        for dirpath, dirnames, filenames in os.walk(base):
            d = Path(dirpath)
            dirnames[:] = sorted(
                n for n in dirnames
                if not n.startswith(".") and self.profile.can_list(self._rel(d / n))
            )
            for name in sorted(filenames):
                if not name.endswith(NOTE_SUFFIX):
                    continue
                full = d / name
                rel = self._rel(full)
                if self.profile.can_read(rel) and not full.is_symlink():
                    yield rel, full

    # ---- operations ----------------------------------------------------------

    def read_note(self, path: str) -> dict:
        rel = self._clean(path)
        full = self._readable(rel)
        if not full.is_file():
            raise _missing("note", rel)
        data = full.read_bytes()
        return {
            "path": rel,
            "version": version_of(data),
            "modified": time.strftime("%Y-%m-%d %H:%M", time.localtime(full.stat().st_mtime)),
            "content": data.decode("utf-8", errors="replace"),
        }

    def list_folder(self, path: str = "") -> dict:
        rel = self._clean(path)
        full = self._listable(rel)
        if not full.is_dir():
            raise _missing("folder", rel)
        folders, notes, other = [], [], []
        for child in sorted(full.iterdir(), key=lambda c: c.name.lower()):
            if child.name.startswith("."):
                continue
            child_rel = self._rel(child)
            if child.is_symlink():
                # Symlinked entries are skipped, as in search; they can still be read directly.
                continue
            if child.is_dir():
                if self.profile.can_list(child_rel):
                    folders.append(child_rel + "/")
            elif self.profile.can_read(child_rel):
                (notes if child.name.endswith(NOTE_SUFFIX) else other).append(child_rel)
        return {"path": rel or "/", "folders": folders, "notes": notes, "other_files": other}

    def search_notes(self, query: str, folder: str = "", limit: int = 30) -> dict:
        q = query.strip().lower()
        if not q:
            raise VaultError("Search query is empty.")
        folder_rel = self._clean(folder) if folder else ""
        limit = max(1, min(limit, 100))
        results, scanned = [], 0
        for rel, full in self._walk_notes(folder_rel):
            scanned += 1
            name_hit = q in rel.lower()
            try:
                text = full.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lines = [
                {"line": i, "text": line.strip()[:200]}
                for i, line in enumerate(text.splitlines(), 1)
                if q in line.lower()
            ]
            if name_hit or lines:
                results.append({"path": rel, "title_match": name_hit, "matches": lines[:3], "match_count": len(lines)})
                if len(results) >= limit:
                    break
        return {"query": query, "results": results, "notes_scanned": scanned, "truncated": len(results) >= limit}

    def recent_changes(self, days: int = 7, folder: str = "", limit: int = 50) -> dict:
        folder_rel = self._clean(folder) if folder else ""
        cutoff = time.time() - max(0, days) * 86400
        hits = []
        for rel, full in self._walk_notes(folder_rel):
            mtime = full.stat().st_mtime
            if mtime >= cutoff:
                hits.append((mtime, rel))
        hits.sort(reverse=True)
        limit = max(1, min(limit, 200))
        return {
            "days": days,
            "notes": [
                {"path": rel, "modified": time.strftime("%Y-%m-%d %H:%M", time.localtime(m))}
                for m, rel in hits[:limit]
            ],
            "total": len(hits),
        }

    # ---- writing (phase 6) ------------------------------------------------------

    def _writable(self, path: str) -> tuple[str, Path]:
        """(rel, full) for a note this profile may write, or refuse. Same path rules as reads, plus:
        Markdown only, no hidden files or folders, no control characters, never through a symlink."""
        rel = self._clean(path)
        if not rel:
            raise VaultError("Give a note path, e.g. 'agents/muse/notes.md'.")
        if not rel.endswith(NOTE_SUFFIX):
            raise VaultError("Only Markdown notes (.md) can be written.")
        if any(part.startswith(".") for part in rel.split("/")):
            raise VaultError("Hidden files and folders can't be written.")
        if any(ord(c) < 32 or ord(c) == 127 for c in rel):
            raise VaultError("Path contains control characters.")
        if not self.profile.can_write(rel):
            raise WriteDenied(f"Not allowed to write '{rel}'.")
        full = self._resolve(rel)
        if full.is_symlink():
            raise VaultError(f"'{rel}' is a symlink and can't be written.")
        return rel, full

    @staticmethod
    def _stamp(full: Path) -> tuple:
        st = os.lstat(full)
        return (st.st_ino, st.st_mtime_ns, st.st_size)

    def _current(self, rel: str, full: Path) -> tuple[bytes, tuple]:
        """Existing note's bytes and stamp, for append and edit."""
        if not full.exists():
            raise _missing("note", rel)
        if not full.is_file():
            raise VaultError(f"'{rel}' is not a note.")
        stamp = self._stamp(full)
        return full.read_bytes(), stamp

    @staticmethod
    def _size_ok(added: bytes, total: bytes, rel: str) -> None:
        if len(added) > MAX_WRITE_BYTES:
            raise VaultError(f"Too much to write at once ({len(added)} bytes; limit {MAX_WRITE_BYTES}).")
        if len(total) > MAX_NOTE_BYTES:
            raise VaultError(f"'{rel}' would be too large ({len(total)} bytes; limit {MAX_NOTE_BYTES}).")

    def _put(self, rel: str, full: Path, data: bytes, *, exclusive: bool = False, expect: tuple | None = None) -> None:
        """Write `data` to a hidden temp file beside the note and swap it in, so sync never sees half a
        note. exclusive: fail if the note exists (atomic, no clobbering). expect: the note's stamp when it
        was read; if it changed since (e.g. John edited it on his phone), nothing is written."""
        full.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=full.parent, prefix=".vault-mcp-", suffix=".tmp")
        try:
            os.fchmod(fd, NOTE_MODE)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            if exclusive:
                try:
                    os.link(tmp, full)
                except FileExistsError:
                    raise VaultError(f"'{rel}' already exists. Use append_note or edit_note to change it.") from None
            else:
                if expect is not None and self._stamp(full) != expect:
                    raise VaultError(f"'{rel}' changed while it was being written. Read it again and retry.")
                os.replace(tmp, full)
        finally:
            Path(tmp).unlink(missing_ok=True)

    def create_note(self, path: str, content: str) -> dict:
        """A new note. Fails if anything already exists at that path."""
        rel, full = self._writable(path)
        data = content.encode("utf-8")
        self._size_ok(data, data, rel)
        if full.exists() or full.is_symlink():
            raise VaultError(f"'{rel}' already exists. Use append_note or edit_note to change it.")
        self._put(rel, full, data, exclusive=True)
        return {"path": rel, "version": version_of(data), "action": "create"}

    def append_note(self, path: str, content: str) -> dict:
        """Add `content` at the end of an existing note, on a new line."""
        rel, full = self._writable(path)
        added = content.encode("utf-8")
        if not added.strip():
            raise VaultError("Nothing to append.")
        old, stamp = self._current(rel, full)
        sep = b"" if not old or old.endswith(b"\n") else b"\n"
        new = old + sep + added + (b"" if added.endswith(b"\n") else b"\n")
        self._size_ok(added, new, rel)
        self._put(rel, full, new, expect=stamp)
        return {"path": rel, "version": version_of(new), "action": "append"}

    def edit_note(self, path: str, find: str, replace: str) -> dict:
        """Replace one exact piece of text. `find` must occur exactly once."""
        rel, full = self._writable(path)
        if not find:
            raise VaultError("'find' is empty: give the exact text to replace.")
        if find == replace:
            raise VaultError("'find' and 'replace' are the same; nothing would change.")
        old, stamp = self._current(rel, full)
        try:
            text = old.decode("utf-8")
        except UnicodeDecodeError:
            raise VaultError(f"'{rel}' isn't valid UTF-8 text, so it can't be edited.") from None
        count = text.count(find)
        if count == 0:
            raise VaultError(f"The text to replace wasn't found in '{rel}'. Read the note and copy it exactly.")
        if count > 1:
            raise VaultError(f"The text to replace appears {count} times in '{rel}'. "
                             "Include more of the surrounding text so it matches exactly once.")
        new = text.replace(find, replace, 1).encode("utf-8")
        self._size_ok(replace.encode("utf-8"), new, rel)
        self._put(rel, full, new, expect=stamp)
        return {"path": rel, "version": version_of(new), "action": "edit"}

    # ---- deleting ---------------------------------------------------------------------

    def deletable(self, path: str) -> tuple[str, Path, bool]:
        """(rel, full, own) for a note this agent may delete, or refuse. own: it's in the agent's own folder.

        Always: a Markdown note the profile may also write, so every write rule applies on top (global_deny,
        read_deny, write_deny, hidden files, symlinks, agents/ACCESS.md). Then either
        - inside the agent's own folder (agents/<agent>/, matched exactly, case included), or
        - inside the profile's delete_allow and not delete.protected. Whether John wrote it (refused unless
          delete.johns_notes covers it) needs git and is checked by the caller."""
        rel, full = self._writable(path)   # path rules + can_write
        own_name = own_folder(self.profile.name)
        own = own_name is not None and rel.startswith(own_name + "/")
        if not own:
            if self.profile.delete_protected(rel):
                raise WriteDenied(f"Not allowed to delete '{rel}': it's protected, so only John can delete it.")
            if not self.profile.can_delete_beyond_own(rel):
                raise WriteDenied(f"Not allowed to delete '{rel}': you can delete notes only in your own folder"
                                  + (f", {own_name}/." if own_name else "."))
        else:
            # _writable already refused a symlink at the note or anywhere along its path; check the real
            # location once more so nothing outside the agent's folder can be unlinked as an own-folder delete.
            own_real = (self.root / own_name).resolve()
            if own_real != self.root / own_name or own_real not in full.parents:
                raise VaultError(f"'{rel}' isn't inside {own_name}/.")
        if full.is_symlink():
            raise VaultError(f"'{rel}' is a symlink and can't be deleted.")
        if not full.exists():
            raise _missing("note", rel)
        if not full.is_file():
            raise VaultError(f"'{rel}' is not a note.")
        return rel, full, own

    def delete_note(self, rel: str, full: Path, expect: tuple | None = None) -> dict:
        """Remove a note `deletable` approved. expect: its stamp when it was last saved; if it changed
        since (e.g. John edited it on his phone), it is left alone."""
        if expect is not None and self._stamp(full) != expect:
            raise VaultError(f"'{rel}' changed while it was being deleted. Try again.")
        full.unlink()
        return {"path": rel, "action": "delete"}

    # ---- moving ------------------------------------------------------------------------

    def _in_own(self, rel: str, full: Path) -> bool:
        """`rel` is inside the agent's own folder, by name and by real location."""
        own_name = own_folder(self.profile.name)
        if own_name is None or not rel.startswith(own_name + "/"):
            return False
        own_real = (self.root / own_name).resolve()
        return own_real == self.root / own_name and own_real in full.parents

    def _case_clash(self, rel: str) -> str | None:
        """A file or folder that differs from part of `rel` only in case (two such names would collide on
        John's Mac and phone), as the existing path, or None."""
        parts = rel.split("/")
        here = self.root
        for i, part in enumerate(parts):
            try:
                names = os.listdir(here)
            except (FileNotFoundError, NotADirectoryError):
                return None
            if part in names:
                here = here / part
                continue
            other = next((n for n in names if n.casefold() == part.casefold()), None)
            if other is not None:
                return "/".join([*parts[:i], other])
            return None
        return None

    def movable(self, source: str, destination: str) -> tuple[str, Path, str, Path, bool]:
        """(src_rel, src_full, dst_rel, dst_full, own) for a move this agent may make, or refuse. own: both
        ends are inside the agent's own folder. A destination ending in "/" is a folder: the note keeps its name.

        Always: both ends are Markdown notes the profile may write (every write rule applies), the source
        exists and the destination doesn't (nothing is overwritten, also not by a name that differs only in
        case). Then each end is either in the agent's own folder or in its move_allow and outside
        move.protected. Whether John wrote the source (refused unless move.johns_notes covers it) needs git
        and is checked by the caller."""
        src_rel, src_full = self._writable(source)
        dest = (destination or "").strip()
        if not dest:
            raise VaultError("Give a destination, e.g. destination='Projects/Done/plan.md' or 'Projects/Done/'.")
        if dest.endswith("/") or dest.endswith("\\"):
            dest = dest.rstrip("/\\") + "/" + src_rel.rsplit("/", 1)[-1]
        dst_rel, dst_full = self._writable(dest)
        if dst_rel == src_rel:
            raise VaultError(f"'{src_rel}' is already there: nothing to move.")
        own_name = own_folder(self.profile.name)
        src_own, dst_own = self._in_own(src_rel, src_full), self._in_own(dst_rel, dst_full)
        for rel, own in ((src_rel, src_own), (dst_rel, dst_own)):
            if own:
                continue
            if self.profile.move_protected(rel):
                raise WriteDenied(f"Not allowed to move '{src_rel}' to '{dst_rel}': '{rel}' is protected, so "
                                  "only John can move notes out of or into it.")
            if not self.profile.can_move_beyond_own(rel):
                raise WriteDenied(f"Not allowed to move '{src_rel}' to '{dst_rel}': you can move notes only "
                                  "within your own folder" + (f", {own_name}/." if own_name else "."))
        if src_full.is_symlink():
            raise VaultError(f"'{src_rel}' is a symlink and can't be moved.")
        if not src_full.exists():
            raise _missing("note", src_rel)
        if not src_full.is_file():
            raise VaultError(f"'{src_rel}' is not a note.")
        if dst_full.exists() or dst_full.is_symlink():
            raise VaultError(f"'{dst_rel}' already exists. Pick another name; a move never replaces a note.")
        clash = self._case_clash(dst_rel)
        if clash is not None and clash != src_rel:
            raise VaultError(f"'{dst_rel}' differs only in upper/lower case from '{clash}', which already exists; "
                             f"on John's Mac and phone they'd be the same. Use '{clash}' instead.")
        return src_rel, src_full, dst_rel, dst_full, src_own and dst_own

    def note_paths(self) -> list[str]:
        """Every note in the vault (not just what this profile may read), for resolving links: skips hidden
        folders and the always-off-limits ones (.git/, .obsidian/, .trash/) and symlinks."""
        out = []
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(n for n in dirnames if not n.startswith("."))
            d = Path(dirpath)
            for name in sorted(filenames):
                full = d / name
                if name.endswith(NOTE_SUFFIX) and not name.startswith(".") and not full.is_symlink():
                    out.append(self._rel(full))
        return out

    def move_file(self, src_rel: str, src_full: Path, dst_rel: str, dst_full: Path,
                  expect: tuple | None = None) -> None:
        """Move a note `movable` approved, never over an existing one. expect: its stamp when it was last
        saved; if it changed since (e.g. John edited it on his phone), it is left alone."""
        if expect is not None and self._stamp(src_full) != expect:
            raise VaultError(f"'{src_rel}' changed while it was being moved. Try again.")
        dst_full.parent.mkdir(parents=True, exist_ok=True)
        if src_rel.casefold() == dst_rel.casefold():
            os.rename(src_full, dst_full)   # only the case changes (a hard link would be the same name on a Mac)
            return
        try:
            os.link(src_full, dst_full)     # fails if anything is there: never overwrites
        except FileExistsError:
            raise VaultError(f"'{dst_rel}' already exists. Pick another name; a move never replaces a note.") from None
        src_full.unlink()

    def replace_text(self, rel: str, data: bytes, expect: tuple) -> None:
        """Rewrite a note's links (move_note), unless it changed since it was read."""
        full = self._resolve(rel)
        self._size_ok(b"", data, rel)
        self._put(rel, full, data, expect=expect)

    def write_note(self, path: str, content: str, version: str | None = None) -> dict:
        rel = self._clean(path)
        if not rel.endswith(NOTE_SUFFIX):
            raise VaultError("Only Markdown notes (.md) can be written.")
        if not self.profile.can_write(rel):
            raise WriteDenied(f"Not allowed to write '{rel}'.")
        data = content.encode("utf-8")
        if len(data) > MAX_NOTE_BYTES:
            raise VaultError(f"Note is too large ({len(data)} bytes; limit {MAX_NOTE_BYTES}).")
        full = self._resolve(rel)
        if full.is_symlink():
            raise VaultError(f"'{rel}' is a symlink and can't be written.")
        if full.exists():
            if not full.is_file():
                raise VaultError(f"'{rel}' is not a note.")
            current = version_of(full.read_bytes())
            if version is None:
                raise VaultError(f"'{rel}' already exists. Read it first and pass its version to replace it.")
            if version != current:
                raise VaultError(f"'{rel}' changed since you read it. Read it again, then retry.")
            created = False
        else:
            created = True
        full.parent.mkdir(parents=True, exist_ok=True)
        # Write to a hidden temp file beside the target, then swap it in, so sync never sees half a note.
        fd, tmp = tempfile.mkstemp(dir=full.parent, prefix=".vault-mcp-", suffix=".tmp")
        try:
            # mkstemp makes the file 0600. Open it up to an ordinary note's mode so John (sync, the
            # hourly git backup) can still read and edit notes the service user wrote: under the
            # phase 2 ACLs the group bits become the ACL mask, so 0600 would mask out his access.
            os.fchmod(fd, NOTE_MODE)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.replace(tmp, full)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        return {"path": rel, "version": version_of(data), "created": created,
                "action": "create" if created else "replace"}
