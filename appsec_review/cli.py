"""appsec-review: security review of a pull-request diff via Fireworks Nexus.

Input (pick one):
  appsec-review changes.diff                 a diff file
  gh pr diff 42 | appsec-review -            stdin
  appsec-review --git main...HEAD            local `git diff <range>`
  appsec-review https://github.com/o/r/pull/42   a GitHub PR (GITHUB_TOKEN for private repos)
  appsec-review                              no argument: `git diff HEAD` (uncommitted work)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Optional, Tuple

from . import __version__
from .llm import DEFAULT_MODEL, FireworksClient, LLMError
from .render import COMMENT_MARKER, to_json, to_markdown
from .review import SEV_RANK, review_diff

PR_URL_RE = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/pull/(\d+)")


def _gh_request(url: str, *, accept: str, data: Optional[bytes] = None, method: str = "GET") -> bytes:
    headers = {"Accept": accept, "User-Agent": "appsec-review", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def parse_pr_url(url: str) -> Optional[Tuple[str, str, int]]:
    m = PR_URL_RE.match(url.strip())
    return (m.group(1), m.group(2), int(m.group(3))) if m else None


def fetch_pr_diff(owner: str, repo: str, number: int) -> str:
    api = f"https://api.github.com/repos/{owner}/{repo}/pulls/{number}"
    return _gh_request(api, accept="application/vnd.github.v3.diff").decode("utf-8", "replace")


def post_pr_comment(owner: str, repo: str, number: int, body: str) -> str:
    """Create or update (by hidden marker) one review comment on the PR."""
    base = f"https://api.github.com/repos/{owner}/{repo}/issues/{number}/comments"
    existing = None
    try:
        comments = json.loads(_gh_request(base + "?per_page=100", accept="application/vnd.github+json"))
        existing = next((c for c in comments if COMMENT_MARKER in (c.get("body") or "")), None)
    except urllib.error.HTTPError:
        pass
    payload = json.dumps({"body": body}).encode("utf-8")
    if existing:
        res = _gh_request(existing["url"], accept="application/vnd.github+json", data=payload, method="PATCH")
    else:
        res = _gh_request(base, accept="application/vnd.github+json", data=payload, method="POST")
    return json.loads(res).get("html_url", "")


def read_input(args) -> Tuple[str, Optional[Tuple[str, str, int]]]:
    if args.git:
        return subprocess.run(["git", "diff", args.git], check=True, capture_output=True, text=True).stdout, None
    src = args.input
    if src is None:
        if not sys.stdin.isatty():
            return sys.stdin.read(), None
        return subprocess.run(["git", "diff", "HEAD"], check=True, capture_output=True, text=True).stdout, None
    if src == "-":
        return sys.stdin.read(), None
    pr = parse_pr_url(src)
    if pr:
        return fetch_pr_diff(*pr), pr
    with open(src, encoding="utf-8", errors="replace") as fh:
        return fh.read(), None


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="appsec-review",
        description="AppSec review of a PR diff, powered by Fireworks Nexus.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("input", nargs="?", help="diff file, '-' for stdin, or a GitHub PR URL")
    p.add_argument("--git", metavar="RANGE", help="review `git diff RANGE` (e.g. main...HEAD)")
    p.add_argument("--format", choices=["md", "json", "both"], default="md", help="stdout format (default md)")
    p.add_argument("--out-md", metavar="PATH", help="also write Markdown report here")
    p.add_argument("--out-json", metavar="PATH", help="also write JSON report here")
    p.add_argument("--model", default=None, help=f"Fireworks model id (default: {DEFAULT_MODEL} = Nexus auto routing)")
    p.add_argument("--base-url", default=None, help="Fireworks OpenAI-compatible base URL")
    p.add_argument("--workers", type=int, default=6, help="parallel per-file reviews (default 6)")
    p.add_argument("--no-triage", action="store_true", help="skip the consolidation pass")
    p.add_argument("--fail-on", choices=list(SEV_RANK), help="exit 2 if any finding is at or above this severity")
    p.add_argument("--post-comment", action="store_true", help="post/update the report as a comment on the PR URL")
    p.add_argument("-q", "--quiet", action="store_true", help="no progress on stderr")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)

    progress = None if args.quiet else (lambda m: print(m, file=sys.stderr, flush=True))
    try:
        diff_text, pr = read_input(args)
    except (OSError, subprocess.CalledProcessError, urllib.error.URLError) as e:
        print(f"error: could not read input: {e}", file=sys.stderr)
        return 1
    if not diff_text.strip():
        print("error: empty diff", file=sys.stderr)
        return 1

    try:
        client = FireworksClient(model=args.model, base_url=args.base_url)
        review = review_diff(diff_text, client, max_workers=args.workers, triage=not args.no_triage, progress=progress)
    except LLMError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    md, js = to_markdown(review), to_json(review)
    if args.out_md:
        with open(args.out_md, "w", encoding="utf-8") as fh:
            fh.write(md)
    if args.out_json:
        with open(args.out_json, "w", encoding="utf-8") as fh:
            fh.write(js)
    if args.format in ("md", "both"):
        sys.stdout.write(md)
    if args.format == "both":
        sys.stdout.write("\n")
    if args.format in ("json", "both"):
        sys.stdout.write(js)

    if args.post_comment:
        if not pr:
            print("warning: --post-comment needs a GitHub PR URL as input", file=sys.stderr)
        else:
            try:
                url = post_pr_comment(*pr, md)
                if progress:
                    progress(f"Posted review comment: {url}")
            except urllib.error.HTTPError as e:
                print(f"warning: could not post comment (HTTP {e.code})", file=sys.stderr)

    if args.fail_on and review.errors and not review.findings:
        return 1
    if args.fail_on and any(SEV_RANK[f.severity] <= SEV_RANK[args.fail_on] for f in review.findings):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
