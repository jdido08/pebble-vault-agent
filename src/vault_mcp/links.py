"""Links between notes, for move_note: find every link that points at a note, and rewrite links so that a
move breaks none of them.

Two kinds of link are understood, as Obsidian writes them:

- wikilinks: ``[[Name]]``, ``[[Folder/Name]]``, ``[[Name#Heading]]``, ``[[Name|alias]]``, ``![[Name]]``
  (an embed), with or without ``.md``;
- Markdown links to notes: ``[text](Folder/Name.md)``, ``[text](../Name.md#heading)``,
  ``[text](<Folder/My Note.md>)``, ``[text](Folder/My%20Note.md)``.

Links inside code (fenced blocks and `inline code`) are not links and are left alone. Links to anything
that isn't a note (images, PDFs, web pages) are left alone.

How a link is resolved follows Obsidian closely enough for this job (matching ignores case):

1. a target with a folder in it is first tried as a path from the vault root (and, for Markdown links, from
   the linking note's folder first);
2. otherwise any note whose path ends with the target counts; if several do, the one in the linking note's
   own folder wins, then the shortest path, then the first alphabetically.

A move rewrites only what it has to: each link is resolved before the move and after it, and if it would
now point somewhere else (or nowhere), it is rewritten to point where it pointed before, at the note's new
path if it pointed at the moved note. A link that resolves the same way after the move stays exactly as
it was, so ``[[Name]]`` survives a move to another folder untouched. A link that didn't resolve to any
note before the move is left alone.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from urllib.parse import quote, unquote

NOTE_SUFFIX = ".md"

_WIKI = re.compile(r"(!?)\[\[([^\[\]\n|#]*)(#[^\[\]\n|]*)?(\|[^\[\]\n]*)?\]\]")
_MD = re.compile(r"(!?)\[([^\]\n]*)\]\((<[^>\n]+>|[^)\s]+)(\s+\"[^\"\n]*\")?\)")
_FENCE = re.compile(r"^( {0,3})(`{3,}|~{3,})[^\n]*\n.*?(?:^\1?\2[`~]*[ \t]*$|\Z)", re.MULTILINE | re.DOTALL)
_INLINE = re.compile(r"(`+)(?:(?!\1).)+?\1", re.DOTALL)
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def _key(path: str) -> str:
    return path.casefold()


def _code_ranges(text: str) -> list[tuple[int, int]]:
    ranges = [m.span() for m in _FENCE.finditer(text)]

    def in_fence(i: int) -> bool:
        return any(a <= i < b for a, b in ranges)

    ranges += [m.span() for m in _INLINE.finditer(text) if not in_fence(m.start())]
    return ranges


class Index:
    """Every note path in the vault (vault-relative, with .md), for resolving links."""

    def __init__(self, paths):
        self.paths = sorted(set(paths))
        self._exact: dict[str, list[str]] = {}
        self._by_name: dict[str, list[str]] = {}
        for p in self.paths:
            self._exact.setdefault(_key(p), []).append(p)
            self._by_name.setdefault(_key(posixpath.basename(p)), []).append(p)

    def moved(self, old: str, new: str) -> Index:
        return Index([new if p == old else p for p in self.paths])

    def resolve_wiki(self, target: str, source: str) -> str | None:
        """The note a wikilink target points at, from note `source`, or None."""
        t = target.strip()
        if not t:
            return None  # [[#Heading]]: a link within the same note
        if t.lower().endswith(NOTE_SUFFIX):
            t = t[: -len(NOTE_SUFFIX)]
        t = t.lstrip("/")
        if "/" in t:
            exact = self._exact.get(_key(posixpath.normpath(t) + NOTE_SUFFIX))
            if exact:
                return exact[0]
        return self._suffix(t, source)

    def resolve_md(self, target: str, source: str) -> tuple[str | None, bool]:
        """(note, relative) for a Markdown link target, or (None, _) if it isn't a link to a note.
        relative: it was resolved from the linking note's folder (rather than the vault root)."""
        if _SCHEME.match(target) or target.startswith("#"):
            return None, False
        path = unquote(target.split("#", 1)[0])
        if not path.lower().endswith(NOTE_SUFFIX):
            return None, False
        if not path.startswith("/"):
            rel = posixpath.normpath(posixpath.join(posixpath.dirname(source), path))
            if not rel.startswith("../"):
                hit = self._exact.get(_key(rel))
                if hit:
                    return hit[0], True
        hit = self._exact.get(_key(posixpath.normpath(path.lstrip("/"))))
        if hit:
            return hit[0], False
        return None, False

    def ambiguous(self, target: str) -> bool:
        """A wikilink target that more than one note could answer to (Obsidian's choice is then a guess)."""
        t = target.strip()
        if t.lower().endswith(NOTE_SUFFIX):
            t = t[: -len(NOTE_SUFFIX)]
        t = t.lstrip("/")
        if "/" in t and self._exact.get(_key(posixpath.normpath(t) + NOTE_SUFFIX)):
            return False
        return len(self._candidates(t)) > 1

    def _candidates(self, target: str) -> list[str]:
        want = _key(target + NOTE_SUFFIX)
        return [p for p in self._by_name.get(posixpath.basename(want), ())
                if _key(p) == want or _key(p).endswith("/" + want)]

    def _suffix(self, target: str, source: str) -> str | None:
        hits = self._candidates(target)
        if not hits:
            return None
        here = posixpath.dirname(source)
        hits.sort(key=lambda p: (posixpath.dirname(p) != here, len(p), p))
        return hits[0]


@dataclass
class Rewrite:
    text: str          # the note's text after the move
    changed: int       # links rewritten
    unresolved: int    # links that pointed at a note before the move and couldn't be kept pointing at it


def _wiki_text(note: str, source: str, after: Index, keep_md: bool, had_path: bool) -> str:
    """Wikilink target text that points at `note` from `source` after the move: the bare name if that
    works and the link had none, else the full path."""
    stem = note[: -len(NOTE_SUFFIX)]
    suffix = NOTE_SUFFIX if keep_md else ""
    name = posixpath.basename(stem)
    if not had_path and after.resolve_wiki(name, source) == note and not after.ambiguous(name):
        return name + suffix
    return stem + suffix


def _md_text(note: str, source: str, relative: bool, raw: str) -> str:
    path = posixpath.relpath(note, posixpath.dirname(source) or ".") if relative else note
    if raw.startswith("<"):
        return f"<{path}>"
    return quote(path, safe="/()!$&'*+,;=:@-._~")


def rewrite(text: str, source_before: str, source_after: str, old: str, new: str,
            before: Index, after: Index) -> Rewrite:
    """`text` of the note at `source_before` (which is at `source_after` after the move), with its links
    rewritten so each still points where it did, once `old` has moved to `new`."""
    code = _code_ranges(text)

    def in_code(i: int) -> bool:
        return any(a <= i < b for a, b in code)

    def want(target_before: str | None) -> str | None:
        if target_before is None:
            return None
        return new if target_before == old else target_before

    counts = {"changed": 0, "unresolved": 0}

    def wiki(m: re.Match) -> str:
        if in_code(m.start()):
            return m.group(0)
        bang, target, heading, alias = m.group(1), m.group(2), m.group(3) or "", m.group(4) or ""
        if not target.strip():
            return m.group(0)
        goal = want(before.resolve_wiki(target, source_before))
        if goal is None:
            return m.group(0)
        if after.resolve_wiki(target, source_after) == goal and (before.ambiguous(target)
                                                                 or not after.ambiguous(target)):
            return m.group(0)
        t = target.strip()
        fresh = _wiki_text(goal, source_after, after, keep_md=t.lower().endswith(NOTE_SUFFIX), had_path="/" in t)
        if after.resolve_wiki(fresh, source_after) != goal:
            counts["unresolved"] += 1
            return m.group(0)
        counts["changed"] += 1
        return f"{bang}[[{fresh}{heading}{alias}]]"

    def md(m: re.Match) -> str:
        if in_code(m.start()):
            return m.group(0)
        bang, label, raw, title = m.group(1), m.group(2), m.group(3), m.group(4) or ""
        target = raw[1:-1] if raw.startswith("<") else raw
        hit, relative = before.resolve_md(target, source_before)
        goal = want(hit)
        if goal is None or after.resolve_md(target, source_after)[0] == goal:
            return m.group(0)
        anchor = "#" + target.split("#", 1)[1] if "#" in target else ""
        fresh = _md_text(goal, source_after, relative, raw)
        inner = fresh[1:-1] if fresh.startswith("<") else fresh
        if after.resolve_md(inner, source_after)[0] != goal:
            counts["unresolved"] += 1
            return m.group(0)
        counts["changed"] += 1
        if fresh.startswith("<"):
            fresh = f"<{inner}{anchor}>"
        else:
            fresh += anchor
        return f"{bang}[{label}]({fresh}{title})"

    out = _WIKI.sub(wiki, text)
    if out != text:
        code = _code_ranges(out)
    out2 = _MD.sub(md, out)
    return Rewrite(out2, counts["changed"], counts["unresolved"])


def may_change(text: str, old: str, new: str) -> bool:
    """Cheap pre-filter for notes other than the moved one: only links naming the old or the new file name
    can resolve differently after the move (the moved note's own links are always checked)."""
    low = text.casefold()
    names = {_key(posixpath.basename(p)[: -len(NOTE_SUFFIX)]) for p in (old, new)}
    return any(n in low or quote(n) in low for n in names)
