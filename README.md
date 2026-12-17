# appsec-review

**An AppSec reviewer for pull requests, powered by Fireworks Nexus.**
Give it a PR diff; it returns the security issues the change introduces (with file, line, severity, why it matters and a concrete fix) and the security tests the PR is missing. Output is a ready-to-post PR comment in Markdown, plus JSON for tooling.

Built during the Fireworks + HackerSquad Ultra-fast Buildathon (Dec 14–20, 2026).

## The problem

Most teams have one security engineer for dozens of developers. Pull requests merge every hour; a security review happens, if at all, weeks later. SAST tools catch patterns but drown reviewers in noise and say nothing about *missing* checks: the delete endpoint without an ownership check, the new route without a test for the 403 case.

`appsec-review` reads the diff the way an AppSec engineer does, at PR time:

- finds injection, broken authz / IDOR, hard-coded secrets, unsafe deserialization, SSRF, path traversal, command injection, insecure defaults and more,
- cites the exact line in the new file,
- proposes a fix in the file's language,
- lists the security tests that should come with the change.

**Who it's for:** developers who want security feedback before merge, and AppSec / product-security engineers who want to scale review across many repos without reading every diff.

## Quick start

Requires Python 3.9+ and nothing else (standard library only).

```bash
git clone https://github.com/zohuyhieuzo03/appsec-review.git && cd appsec-review
export FIREWORKS_API_KEY=fw_...        # read from the environment only, never logged
./examples/run-demo.sh                 # reviews the sample vulnerable PR end to end
```

Or install the CLI:

```bash
pip install .
appsec-review --help
```

## Usage

```bash
appsec-review examples/sample-pr.diff                     # a diff file
gh pr diff 42 | appsec-review -                           # stdin
appsec-review --git main...HEAD                           # local branch vs main
appsec-review https://github.com/owner/repo/pull/42       # a GitHub PR (GITHUB_TOKEN for private repos)
appsec-review                                             # uncommitted work (git diff HEAD)
```

| Option | What it does |
|---|---|
| `--format md\|json\|both` | stdout format (default `md`) |
| `--out-md PATH`, `--out-json PATH` | also write the reports to files |
| `--model ID` | Fireworks model id; default `auto` (Nexus routing) |
| `--fail-on SEVERITY` | exit code 2 if any finding is at or above it (CI gate) |
| `--post-comment` | with a PR URL: create or update one review comment on the PR |
| `--workers N` | parallel per-file reviews (default 6) |
| `--no-triage` | skip the consolidation pass |

### GitHub Action

```yaml
# .github/workflows/appsec-review.yml
on: pull_request
permissions: { contents: read, pull-requests: write }
jobs:
  review:
    runs-on: ubuntu-latest
    if: ${{ github.event.pull_request.head.repo.full_name == github.repository }}
    steps:
      - uses: actions/checkout@v4
      - uses: zohuyhieuzo03/appsec-review@main
        with:
          fireworks-api-key: ${{ secrets.FIREWORKS_API_KEY }}
          fail-on: critical
```

The action posts (and on new pushes, updates) a single comment on the PR, writes the report to the job summary, and fails the job when `fail-on` is met. It skips PRs from forks, which never receive repository secrets.

## How it works and how Nexus is used

```
PR diff ──► parse + number every line ──► per-file review (parallel) ──► triage pass ──► Markdown / JSON / PR comment
                                            │  Fireworks Nexus "auto"     │  Fireworks Nexus "auto"
```

1. **Parse.** The unified diff is split per file; lockfiles, binaries and vendored code are skipped. Each line is rewritten as `L<n> + code` with its line number in the new file, so the model cites real lines instead of guessing (every citation in the sample run matches the source).
2. **Review each file in parallel.** Every changed file is one call to the Fireworks OpenAI-compatible endpoint `https://api.fireworks.ai/inference/v1/chat/completions` with `"model": "auto"`. Nexus Auto picks the model for each request, so a big, risky file and a small test file do not have to go to the same model.
3. **Triage.** One more `auto` call sees every candidate finding with the full diff, drops false positives, merges duplicates, settles severity, and writes the summary for the PR author.
4. **Report.** The response `model` field tells us which model actually served each call; the report footer and the JSON `nexus` block show it, with token counts, so routing is visible in every review.

From the sample run in [`examples/sample-output/`](examples/sample-output/):

```json
"nexus": {
  "model_requested": "auto",
  "served_models": { "deepseek-v4p1-flash-1214-ultrafast": 3 },
  "prompt_tokens": 5861,
  "completion_tokens": 6719
}
```

On another run of the same PR Nexus sent the large `app.py` review to `glm-5p3`, the small test file to `deepseek-v4p1-flash-1214`, and the triage pass to `deepseek-v4p1-flash-1214-ultrafast`: three models, no code change. A full review of the sample PR takes about 13–20 seconds.

Configuration: `FIREWORKS_API_KEY` (required), `FIREWORKS_BASE_URL` (optional, e.g. `https://us.api.fireworks.ai/inference/v1`), `APPSEC_REVIEW_MODEL` (optional, defaults to `auto`).

The project itself was also built with Claude Code routed through Fireworks Nexus (`nexus claude`).

## Sample output

[`examples/sample-pr.diff`](examples/sample-pr.diff) adds six endpoints to a small Flask notes service ([`examples/notes-app/`](examples/notes-app/)) with planted bugs. Excerpt of the review ([full report](examples/sample-output/review.md)):

> ## 🛡️ AppSec review
> **❌ Changes requested**
> 🔴 Critical: 2 · 🟠 High: 6 · 🟡 Medium: 1
>
> | # | Severity | Issue | Location | CWE |
> |---|---|---|---|---|
> | 1 | 🔴 Critical | SQL injection in note search via f-string interpolation | `app.py:54` | CWE-89 |
> | 2 | 🔴 Critical | Unsafe deserialization of pickle payload from client cookie (RCE) | `app.py:88` | CWE-502 |
> | 3 | 🟠 High | Hard-coded fallback Flask secret key | `app.py:14` | CWE-798 |
> | 4 | 🟠 High | Missing ownership check on note deletion (IDOR) | `app.py:61` | CWE-639 |
> | 5 | 🟠 High | Path traversal in export download | `app.py:69` | CWE-22 |
> | 6 | 🟠 High | SSRF in import-from-URL endpoint | `app.py:76` | CWE-918 |
> | 7 | 🟠 High | OS command injection in admin backup via shell=True | `app.py:97` | CWE-78 |
> | 8 | 🟠 High | Debug mode enabled on all interfaces | `app.py:102` | CWE-489 |
> | 9 | 🟡 Medium | Hard-coded Slack webhook token in source | `app.py:17` | CWE-798 |
>
> ### 🧪 Missing security tests
> - [ ] `app.py`: DELETE /notes/<id owned by user 2> as user 1 expects 404 and the note still exists
> - [ ] `app.py`: GET /notes/export/../../etc/passwd and /notes/export//etc/passwd expect 404
> - [ ] `test_app.py`: request GET /notes/search?q=groceries without authentication and assert 401
> - …

Each finding expands to the reason it is exploitable and a code fix.

## Development

```bash
python3 -m unittest discover -s tests      # offline tests: diff parsing, line numbers, JSON parsing, rendering
```

Layout: `appsec_review/diff.py` (parser), `llm.py` (Fireworks client), `review.py` (pipeline and prompts), `render.py` (Markdown/JSON), `cli.py`; `action.yml` is the GitHub Action.

## Limits

- It reviews the diff, not the whole repository: a missing check that lives in an unchanged file can be missed, and context outside the hunk is limited.
- LLM output varies between runs; severity in particular can shift by one level. Use `--fail-on critical` rather than `low` as a CI gate.
- The diff is sent to Fireworks. Don't run it on code you are not allowed to send to a third-party API.
- The diff is untrusted input; the prompt tells the model to ignore instructions inside it, but prompt injection is not a solved problem.

## License

MIT
