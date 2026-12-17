"""Render a Review as a PR-comment-style Markdown report or JSON."""
from __future__ import annotations

import json

from .review import Review

SEV_BADGE = {
    "critical": "🔴 Critical",
    "high": "🟠 High",
    "medium": "🟡 Medium",
    "low": "🔵 Low",
    "info": "⚪ Info",
}
VERDICT = {
    "changes_requested": "❌ Changes requested",
    "needs_attention": "⚠️ Needs attention",
    "approve": "✅ No blocking security issues",
}
COMMENT_MARKER = "<!-- appsec-review -->"


def _loc(f) -> str:
    if f.line and f.end_line and f.end_line != f.line:
        return f"`{f.file}:{f.line}-{f.end_line}`"
    if f.line:
        return f"`{f.file}:{f.line}`"
    return f"`{f.file}`"


def _cell(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def to_markdown(r: Review) -> str:
    out = [COMMENT_MARKER, "## 🛡️ AppSec review", ""]
    out.append(f"**{VERDICT.get(r.verdict, r.verdict)}**  ")
    counts = r.counts()
    out.append(" · ".join(f"{SEV_BADGE[s]}: {n}" for s, n in counts.items() if n) or "No findings")
    out += ["", r.summary, ""]

    if r.findings:
        out += ["| # | Severity | Issue | Location | CWE |", "|---|---|---|---|---|"]
        for i, f in enumerate(r.findings, 1):
            out.append(f"| {i} | {SEV_BADGE.get(f.severity, f.severity)} | {_cell(f.title)} | {_loc(f)} | {f.cwe} |")
        out.append("")
        for i, f in enumerate(r.findings, 1):
            out.append(f"<details><summary><b>{i}. {f.title}</b> — {SEV_BADGE.get(f.severity)} at {_loc(f)}</summary>")
            out.append("")
            meta = [x for x in (f.category, f.cwe, f"confidence: {f.confidence}") if x]
            out.append(f"_{' · '.join(meta)}_")
            out += ["", f"**Why it matters:** {f.why}", ""]
            fix = f.fix.strip()
            if fix:
                out.append("**Suggested fix:**")
                out.append("")
                out.append(fix if fix.startswith("```") else f"```\n{fix}\n```")
                out.append("")
            out += ["</details>", ""]

    if r.missing_tests:
        out += ["### 🧪 Missing security tests", ""]
        for t in r.missing_tests:
            where = f"`{t.file}` — " if t.file else ""
            why = f" _({t.why})_" if t.why else ""
            out.append(f"- [ ] {where}{t.test}{why}")
        out.append("")

    if r.errors:
        out += ["### ⚠️ Errors", ""] + [f"- {e}" for e in r.errors] + [""]

    foot = [f"Reviewed {len(r.files_reviewed)} file(s)"]
    if r.files_skipped:
        foot.append(f"skipped {len(r.files_skipped)}")
    if r.usage and r.usage.calls:
        models = ", ".join(f"`{m}` ×{n}" for m, n in r.usage.models().items())
        foot.append(f"Fireworks Nexus `{r.model_requested}` routed {len(r.usage.calls)} call(s) to {models}")
        foot.append(f"{r.usage.prompt_tokens:,} in / {r.usage.completion_tokens:,} out tokens")
    out.append(f"<sub>{' · '.join(foot)}</sub>")
    return "\n".join(out) + "\n"


def to_json(r: Review) -> str:
    return json.dumps(r.to_dict(), indent=2, ensure_ascii=False) + "\n"
