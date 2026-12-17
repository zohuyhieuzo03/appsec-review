"""Parse unified diffs and annotate added lines with their new-file line numbers.

The model cites line numbers much more reliably when every line it sees already
carries the number it should quote, so we rewrite each hunk into a compact,
numbered form before sending it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")

# Files that rarely hold reviewable logic and blow up the prompt.
SKIP_PATTERNS = [
    re.compile(p)
    for p in (
        r"(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Pipfile\.lock|Cargo\.lock|go\.sum)$",
        r"\.(png|jpe?g|gif|ico|svg|pdf|zip|gz|woff2?|ttf|min\.js|map)$",
        r"(^|/)(vendor|node_modules|dist|build)/",
    )
]


@dataclass
class Hunk:
    header: str
    new_start: int
    lines: List[str] = field(default_factory=list)  # raw lines with +/-/space prefix


@dataclass
class FileDiff:
    path: str
    old_path: Optional[str] = None
    is_new: bool = False
    is_deleted: bool = False
    is_binary: bool = False
    hunks: List[Hunk] = field(default_factory=list)

    @property
    def added_lines(self) -> int:
        return sum(1 for h in self.hunks for l in h.lines if l.startswith("+"))

    @property
    def removed_lines(self) -> int:
        return sum(1 for h in self.hunks for l in h.lines if l.startswith("-"))

    def should_skip(self) -> bool:
        if self.is_deleted or self.is_binary or not self.hunks:
            return True
        return any(p.search(self.path) for p in SKIP_PATTERNS)

    def annotated(self) -> str:
        """Render hunks as `L<new line> + code` / `      - code` / `L<n>   code`."""
        out: List[str] = []
        for h in self.hunks:
            out.append(h.header)
            new_no = h.new_start
            for raw in h.lines:
                tag, text = (raw[:1], raw[1:]) if raw else (" ", "")
                if tag == "+":
                    out.append(f"L{new_no:<5}+ {text}")
                    new_no += 1
                elif tag == "-":
                    out.append(f"{'':6}- {text}")
                elif tag == "\\":
                    continue  # "\ No newline at end of file"
                else:
                    out.append(f"L{new_no:<5}  {text}")
                    new_no += 1
        return "\n".join(out)


def _strip_prefix(p: str) -> str:
    p = p.strip()
    if p.startswith('"') and p.endswith('"'):
        p = p[1:-1]
    if p.startswith(("a/", "b/")):
        return p[2:]
    return p


def parse_diff(text: str) -> List[FileDiff]:
    files: List[FileDiff] = []
    cur: Optional[FileDiff] = None
    hunk: Optional[Hunk] = None

    old_left = new_left = 0  # lines still expected in the current hunk

    for line in text.splitlines():
        if hunk is not None and (old_left > 0 or new_left > 0):
            tag = line[:1] if line else " "
            if tag == "\\":
                continue
            hunk.lines.append(line if line else " ")
            if tag == "+":
                new_left -= 1
            elif tag == "-":
                old_left -= 1
            else:
                old_left -= 1
                new_left -= 1
            continue
        if line.startswith("diff --git "):
            parts = line[len("diff --git "):].split(" b/", 1)
            path = parts[1] if len(parts) == 2 else _strip_prefix(parts[0])
            cur = FileDiff(path=path.strip().strip('"'))
            files.append(cur)
            hunk = None
            continue
        if line.startswith("--- "):
            if cur is None or cur.hunks:  # plain diff without "diff --git" header
                cur = FileDiff(path="")
                files.append(cur)
            src = line[4:].split("\t")[0]
            if src.strip() == "/dev/null":
                cur.is_new = True
            else:
                cur.old_path = _strip_prefix(src)
            hunk = None
            continue
        if line.startswith("+++ ") and cur is not None:
            dst = line[4:].split("\t")[0]
            if dst.strip() == "/dev/null":
                cur.is_deleted = True
                cur.path = cur.path or (cur.old_path or "")
            else:
                cur.path = _strip_prefix(dst)
            continue
        if cur is None:
            continue
        if line.startswith("new file mode"):
            cur.is_new = True
        elif line.startswith("deleted file mode"):
            cur.is_deleted = True
        elif line.startswith("Binary files ") or line.startswith("GIT binary patch"):
            cur.is_binary = True
        else:
            m = HUNK_RE.match(line)
            if m:
                hunk = Hunk(header=line, new_start=int(m.group(3)))
                cur.hunks.append(hunk)
                old_left = int(m.group(2)) if m.group(2) is not None else 1
                new_left = int(m.group(4)) if m.group(4) is not None else 1

    return [f for f in files if f.path]
