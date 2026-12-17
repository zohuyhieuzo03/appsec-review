import unittest
from pathlib import Path

from appsec_review.diff import parse_diff
from appsec_review.llm import extract_json
from appsec_review.render import to_markdown
from appsec_review.review import Finding, Review, verdict_for

SAMPLE = Path(__file__).resolve().parent.parent / "examples" / "sample-pr.diff"


class DiffTests(unittest.TestCase):
    def test_sample_files(self):
        files = parse_diff(SAMPLE.read_text())
        self.assertEqual([f.path for f in files], ["app.py", "test_app.py"])

    def test_line_numbers_match_new_file(self):
        app = parse_diff(SAMPLE.read_text())[0]
        new_src = (SAMPLE.parent / "notes-app" / "pr" / "app.py").read_text().splitlines()
        for line in app.annotated().splitlines():
            if line.startswith("L") and line[6:8] == "+ ":
                no = int(line[1:6])
                self.assertEqual(new_src[no - 1], line[8:], line)

    def test_removed_sql_comment_not_header(self):
        diff = (
            "diff --git a/q.sql b/q.sql\n--- a/q.sql\n+++ b/q.sql\n"
            "@@ -1,2 +1,1 @@\n--- old comment\n select 1;\n"
        )
        f = parse_diff(diff)[0]
        self.assertEqual(f.path, "q.sql")
        self.assertEqual(f.removed_lines, 1)

    def test_skip_lockfile(self):
        diff = "diff --git a/package-lock.json b/package-lock.json\n--- a/package-lock.json\n+++ b/package-lock.json\n@@ -1 +1 @@\n-a\n+b\n"
        self.assertTrue(parse_diff(diff)[0].should_skip())


class JsonTests(unittest.TestCase):
    def test_fenced_and_think(self):
        self.assertEqual(extract_json('<think>x</think>```json\n{"a": 1}\n```'), {"a": 1})
        self.assertEqual(extract_json('Here you go: {"a": {"b": "}"}} done'), {"a": {"b": "}"}})


class RenderTests(unittest.TestCase):
    def test_markdown(self):
        f = Finding(title="SQL injection", severity="critical", file="app.py", line=52, why="w", fix="x = 1")
        r = Review(summary="s", verdict=verdict_for([f]), findings=[f])
        md = to_markdown(r)
        self.assertIn("Changes requested", md)
        self.assertIn("`app.py:52`", md)


if __name__ == "__main__":
    unittest.main()
