"""Phase 6: commit each agent write to the vault's git repository, one file per commit.

After a write, only the touched note is committed: ``git commit --only -- <path>`` (a brand-new note is
first added with ``git add -- <path>``, which stages that one path and nothing else). Whatever else is
modified or staged in the vault, such as John's own edits that the hourly backup hasn't committed yet,
stays out of the agent's commit and is left exactly as it was. The agent is the commit's author
("muse <muse@vault-mcp>"), vault-mcp the committer, and the message says what happened:
"muse: append TODOs/Nov 9 to Nov 15.md".

What happens when a commit can't be made (the vault isn't a git repository, git isn't available, or the
commit fails after retries): **the write stands and the agent is told it wasn't committed**. The note is
already on disk, and Obsidian Sync may already have copied it to John's phone and Mac, so undoing it
could fight with edits made since; the hourly backup commits it within the hour (under the backup's
name). The audit log records the write with ``commit: null`` and the reason.

git runs with the system and global config ignored, no hooks, no signing, and the vault marked safe
(it belongs to John, not to the vault-mcp user).
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from collections.abc import Callable, Sequence
from pathlib import Path

LOCK_RETRY_DELAYS = (0.25, 0.5, 1.0, 2.0)   # seconds; the hourly backup holds index.lock only briefly
_SHORT_SHA = re.compile(r"^\[[^\]]*?([0-9a-f]{7,40})\]", re.M)


class CommitError(Exception):
    """A commit couldn't be made. The message says why (shown to the agent and audited)."""


def author_for(agent: str) -> str:
    name = re.sub(r"[^A-Za-z0-9._-]", "-", agent) or "agent"
    return f"{name} <{name}@vault-mcp>"


class VaultGit:
    def __init__(self, root: Path, run: Callable[..., subprocess.CompletedProcess] = subprocess.run,
                 sleep: Callable[[float], None] = time.sleep, delays: Sequence[float] = LOCK_RETRY_DELAYS):
        self.root = Path(root).resolve()
        self._run = run
        self._sleep = sleep
        self._delays = tuple(delays)
        self.available, self.reason = self._check()

    def _git(self, *args: str) -> subprocess.CompletedProcess:
        cmd = ["git", "-C", str(self.root),
               "-c", f"safe.directory={self.root}", "-c", "core.hooksPath=/dev/null",
               "-c", "commit.gpgsign=false", "-c", "core.quotepath=false",
               "-c", "user.name=vault-mcp", "-c", "user.email=vault-mcp@localhost", *args]
        env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "LANG": "C.UTF-8",
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
               "GIT_COMMITTER_NAME": "vault-mcp", "GIT_COMMITTER_EMAIL": "vault-mcp@localhost"}
        try:
            return self._run(cmd, capture_output=True, text=True, timeout=30, env=env)
        except FileNotFoundError:
            return subprocess.CompletedProcess(cmd, 127, "", "git is not installed")
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(cmd, 124, "", "git timed out")

    def _check(self) -> tuple[bool, str]:
        if not (self.root / ".git").exists():
            return False, "the vault is not a git repository"
        r = self._git("rev-parse", "--show-toplevel")
        if r.returncode != 0:
            return False, f"git can't use the vault: {_summary(r.stderr)}"
        if Path(r.stdout.strip()).resolve() != self.root:
            return False, "the vault is inside another git repository, not its own"
        return True, ""

    def commit(self, rel: str, agent: str, action: str, body: str = "") -> str | None:
        """Commit just `rel`. Returns the commit's full SHA, or None if the file didn't change.
        `body` (e.g. "Reason: ...") goes below the subject line. Raises CommitError if it can't be committed."""
        if not self.available:
            raise CommitError(self.reason)
        message = f"{agent}: {action} {rel}" + (f"\n\n{body}" if body else "")
        attempts = len(self._delays) + 1
        for attempt in range(attempts):
            r = self._attempt(rel, message, agent)
            if isinstance(r, str) or r is None:
                return r
            if _locked(r.stderr) and attempt < attempts - 1:
                self._sleep(self._delays[attempt])
                continue
            raise CommitError(_summary(r.stderr or r.stdout) or f"git exited with {r.returncode}")
        raise CommitError("git index stayed locked")  # pragma: no cover (loop always returns or raises)

    def commit_paths(self, rels: Sequence[str], agent: str, message: str) -> str | None:
        """Commit exactly `rels` together (a move: the old path's removal, the new path, and the notes whose
        links changed), nothing else. A path that no longer exists is committed as removed. Returns the
        commit's full SHA, or None if none of them changed. Raises CommitError if it can't be committed."""
        if not self.available:
            raise CommitError(self.reason)
        rels = list(dict.fromkeys(rels))
        attempts = len(self._delays) + 1
        for attempt in range(attempts):
            r = self._attempt_many(rels, message, agent)
            if isinstance(r, str) or r is None:
                return r
            if _locked(r.stderr) and attempt < attempts - 1:
                self._sleep(self._delays[attempt])
                continue
            raise CommitError(_summary(r.stderr or r.stdout) or f"git exited with {r.returncode}")
        raise CommitError("git index stayed locked")  # pragma: no cover

    def _attempt(self, rel: str, message: str, agent: str) -> str | None | subprocess.CompletedProcess:
        return self._attempt_many([rel], message, agent)

    def _attempt_many(self, rels: list[str], message: str, agent: str) -> str | None | subprocess.CompletedProcess:
        keep = []
        for rel in rels:
            tracked = self._git("ls-files", "--error-unmatch", "--", rel).returncode == 0
            if tracked:
                keep.append(rel)
            elif (self.root / rel).exists():
                add = self._git("add", "--", rel)  # this one path only
                if add.returncode != 0:
                    return add
                keep.append(rel)
            # neither tracked nor on disk: nothing to commit for it
        if not keep:
            return None
        r = self._git("commit", "--no-verify", "--only", f"--author={author_for(agent)}", "-m", message, "--", *keep)
        if r.returncode != 0:
            if "nothing to commit" in r.stdout or "no changes added" in r.stdout:
                return None
            return r
        m = _SHORT_SHA.search(r.stdout)
        if not m:
            return subprocess.CompletedProcess(r.args, 1, "", "committed, but couldn't read the commit id")
        full = self._git("rev-parse", "--verify", f"{m.group(1)}^{{commit}}")
        return full.stdout.strip() if full.returncode == 0 else m.group(1)


    # ---- history, for deletes ------------------------------------------------------------------

    def created_by_agent(self, rel: str) -> bool:
        """True if the commit that last added `rel` is an agent's (author <name>@vault-mcp, i.e. written
        through vault-mcp). False if John's backup added it, it isn't committed yet, or git can't tell.
        A note that move_note put there was created by whoever created it before the move (followed back
        through its "Moved-from:" trailers), not by the agent that moved it."""
        if not self.available:
            return False
        start = "HEAD"
        for _ in range(MAX_MOVE_HOPS):
            r = self._git("log", "--diff-filter=A", "--no-renames", "-1", "--format=%H%x1f%ae%x1f%b", start,
                          "--", rel)
            if r.returncode != 0 or not r.stdout.strip():
                return False
            sha, email, body = (r.stdout.split("\x1f", 2) + ["", ""])[:3]
            moved_from = _trailer(body, "Moved-from")
            if not moved_from or not _is_agent(email.strip()):
                return _is_agent(email.strip())
            rel, start = moved_from, f"{sha.strip()}^"
        return False

    def deletions(self, since: str) -> list[dict]:
        """Notes deleted in commits since `since` (git's --since, e.g. "24 hours ago"), newest first:
        {path, commit, author, agent, when, reason}. agent is the agent's name, or None for John's backup."""
        if not self.available:
            return []
        r = self._git("log", f"--since={since}", "--diff-filter=D", "--no-renames", "--name-only",
                      "--format=%x1e%H%x1f%an%x1f%ae%x1f%aI%x1f%b%x1f")
        if r.returncode != 0:
            return []
        out = []
        for record in r.stdout.split("\x1e")[1:]:
            fields = record.split("\x1f")
            if len(fields) < 6:
                continue
            sha, name, email, when, body, names = fields[:6]
            if _trailer(body, "Moved-from"):
                continue  # a move (move_note), not a delete
            reason = next((l.strip()[len("Reason:"):].strip() for l in body.splitlines()
                           if l.strip().startswith("Reason:")), "")
            agent = name if _is_agent(email) else None
            for path in (n.strip() for n in names.splitlines()):
                if path:
                    out.append({"path": path, "commit": sha, "author": name, "agent": agent, "when": when,
                                "reason": reason})
        return out


    def moves(self, since: str) -> list[dict]:
        """Notes moved with move_note in commits since `since`, newest first:
        {old, new, commit, agent, when, reason, links_updated}."""
        if not self.available:
            return []
        r = self._git("log", f"--since={since}", "--grep=^Moved-from: ", "--format=%x1e%H%x1f%an%x1f%ae%x1f%aI%x1f%b")
        if r.returncode != 0:
            return []
        out = []
        for record in r.stdout.split("\x1e")[1:]:
            fields = record.split("\x1f")
            if len(fields) < 5:
                continue
            sha, name, email, when, body = fields[:5]
            old, new = _trailer(body, "Moved-from"), _trailer(body, "Moved-to")
            if not (old and new and _is_agent(email)):
                continue
            links = _trailer(body, "Links-updated")
            out.append({"old": old, "new": new, "commit": sha, "agent": name, "when": when,
                        "reason": _trailer(body, "Reason"), "links_updated": int(links) if links.isdigit() else 0})
        return out


MAX_MOVE_HOPS = 50


def _trailer(body: str, key: str) -> str:
    prefix = key + ":"
    return next((l.strip()[len(prefix):].strip() for l in body.splitlines() if l.strip().startswith(prefix)), "")


def _is_agent(email: str) -> bool:
    return email.endswith("@vault-mcp") and email != "vault-mcp@vault-mcp"


def _locked(stderr: str) -> bool:
    return "index.lock" in stderr or "Unable to create" in stderr and ".lock" in stderr


def _summary(text: str) -> str:
    """git's own one-line reason: its first fatal:/error: line, else its last line."""
    lines = [l.strip() for l in (text or "").strip().splitlines() if l.strip()]
    for line in lines:
        if line.startswith(("fatal:", "error:")):
            return line
    return lines[-1] if lines else ""


def _last_line(text: str) -> str:
    lines = [l.strip() for l in (text or "").strip().splitlines() if l.strip()]
    return lines[-1] if lines else ""
