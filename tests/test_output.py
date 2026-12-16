"""Tests for fim.output."""

import json
import unittest

from fim.compare import Change, Comparison
from fim.output import render_error_json, render_json, render_text, safe_text, status_of

BODY = {"created": "2026-12-15T18:04:05Z", "sequence": 3}
DENIED_DIR = "directory not listed: PermissionError"


def busy_comparison() -> Comparison:
    return Comparison(
        added=["new.txt"],
        modified=[Change("edited.txt", "content changed")],
        deleted=["gone.txt"],
        not_checked=[Change("locked", DENIED_DIR)],
        unchanged=7,
    )


class SafeTextTests(unittest.TestCase):
    def test_escapes_control_characters(self):
        self.assertEqual(
            safe_text("a\x1b[31mb\nc\rd\te\x00"),
            "a\\x1b[31mb\\x0ac\\x0dd\\x09e\\x00",
        )

    def test_keeps_normal_text_readable(self):
        text = "docs/R\u00e9sum\u00e9 2026 \u2014 \u65e5\u672c.txt and back\\slash"
        self.assertEqual(safe_text(text), text)

    def test_escapes_invisible_lookalike_and_surrogate_characters(self):
        cases = {
            "right-to-left override": ("a\u202eb", "a\\u202eb"),
            "non-breaking space": ("a\u00a0b", "a\\xa0b"),
            "lone surrogate": ("x\udc80", "x\\udc80"),
            "language tag character": ("a\U000e0001", "a\\U000e0001"),
        }
        for label, (raw, expected) in cases.items():
            with self.subTest(label):
                self.assertEqual(safe_text(raw), expected)


class StatusTests(unittest.TestCase):
    def test_status_of(self):
        self.assertEqual(status_of(Comparison(unchanged=3)), "clean")
        self.assertEqual(status_of(Comparison(added=["x"])), "changes")
        self.assertEqual(
            status_of(Comparison(not_checked=[Change("x", "r")])), "incomplete"
        )
        # Changes outrank "not checked".
        self.assertEqual(
            status_of(Comparison(deleted=["x"], not_checked=[Change("y", "r")])), "changes"
        )


class RenderTextTests(unittest.TestCase):
    def test_clean(self):
        text = render_text(Comparison(unchanged=4), "C:/data", BODY)
        self.assertIn("Result: CLEAN - 4 files checked", text)
        self.assertIn("signature verified", text)
        self.assertNotIn("ADDED", text)

    def test_changes_sections_and_summary(self):
        text = render_text(busy_comparison(), "C:/data", BODY)
        for expected in (
            "ADDED (1)", "+ new.txt",
            "MODIFIED (1)", "~ edited.txt - content changed",
            "DELETED (1)", "- gone.txt",
            "NOT CHECKED (1)", "? locked - " + DENIED_DIR,
            "Result: CHANGES FOUND",
            "1 added, 1 modified, 1 deleted, 1 not checked, 7 unchanged",
            "created 2026-12-15T18:04:05Z, sequence 3",
        ):
            with self.subTest(expected):
                self.assertIn(expected, text)

    def test_incomplete_is_never_called_clean(self):
        comparison = Comparison(not_checked=[Change("locked", DENIED_DIR)], unchanged=2)
        text = render_text(comparison, "C:/data", BODY)
        self.assertIn("Result: INCOMPLETE", text)
        self.assertNotIn("CLEAN", text)

    def test_hostile_names_are_escaped(self):
        comparison = Comparison(added=["evil\x1b[2Jname.txt", "line1\nResult: CLEAN"])
        text = render_text(comparison, "C:/da\x1bta", BODY)
        self.assertNotIn("\x1b", text)
        self.assertIn("evil\\x1b[2Jname.txt", text)
        # The injected newline cannot fake a second "Result" line.
        result_lines = [ln for ln in text.splitlines() if ln.startswith("Result:")]
        self.assertEqual(len(result_lines), 1)


class RenderJsonTests(unittest.TestCase):
    def test_structure(self):
        data = json.loads(render_json(busy_comparison(), BODY, 1))
        self.assertEqual(data["status"], "changes")
        self.assertEqual(data["exit_code"], 1)
        self.assertEqual(data["baseline"], {"created": "2026-12-15T18:04:05Z", "sequence": 3})
        self.assertEqual(
            data["summary"],
            {"added": 1, "modified": 1, "deleted": 1, "not_checked": 1, "unchanged": 7},
        )
        self.assertEqual(data["added"], ["new.txt"])
        self.assertEqual(data["modified"], [{"path": "edited.txt", "detail": "content changed"}])
        self.assertEqual(data["deleted"], ["gone.txt"])
        self.assertEqual(data["not_checked"], [{"path": "locked", "reason": DENIED_DIR}])

    def test_output_is_ascii_even_for_odd_names(self):
        comparison = Comparison(added=["caf\u00e9", "bad\udc80name", "esc\x1b"])
        text = render_json(comparison, BODY, 1)
        self.assertTrue(text.isascii())
        self.assertEqual(json.loads(text)["added"], comparison.added)

    def test_error_json(self):
        data = json.loads(render_error_json("untrusted", "baseline untrusted"))
        self.assertEqual(
            data, {"status": "untrusted", "exit_code": 2, "message": "baseline untrusted"}
        )


if __name__ == "__main__":
    unittest.main()
