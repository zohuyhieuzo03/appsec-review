#!/usr/bin/env bash
# End-to-end demo: build a throwaway git repo with the notes-app "main" branch
# and a "feature" branch that adds new endpoints, then review the PR diff.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
OUT="${OUT:-$ROOT/out}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

: "${FIREWORKS_API_KEY:?Set FIREWORKS_API_KEY first (export FIREWORKS_API_KEY=fw_...)}"

git -C "$WORK" init -q -b main
git -C "$WORK" -c user.name=demo -c user.email=demo@example.com commit -q --allow-empty -m init
cp "$HERE"/notes-app/base/*.py "$WORK"/
git -C "$WORK" add -A
git -C "$WORK" -c user.name=demo -c user.email=demo@example.com commit -q -m "notes-app: list and read notes"
git -C "$WORK" checkout -q -b feature/search-export-import
cp "$HERE"/notes-app/pr/*.py "$WORK"/
git -C "$WORK" add -A
git -C "$WORK" -c user.name=demo -c user.email=demo@example.com commit -q -m "Add search, delete, export, URL import, prefs and backup"

echo "PR: feature/search-export-import -> main ($(git -C "$WORK" diff --shortstat main...HEAD))" >&2
mkdir -p "$OUT"
cd "$WORK"
PYTHONPATH="$ROOT" python3 -m appsec_review --git main...HEAD \
  --out-md "$OUT/review.md" --out-json "$OUT/review.json" "$@"
echo "Wrote $OUT/review.md and $OUT/review.json" >&2
