"""Tests for fim.compare. Pure logic, so no files or folders are needed."""

import copy
import unittest

from fim.compare import Change, CompareError, compare
from fim.scanner import ScanResult


def file_entry(letter: str, size: int = 1) -> dict:
    return {"type": "file", "sha256": letter * 64, "size": size}


def link_entry(target: str, kind: str = "symlink") -> dict:
    return {"type": kind, "target": target}


def scan_of(entries=None, not_checked=None) -> ScanResult:
    return ScanResult(entries=entries or {}, not_checked=not_checked or {})


DENIED_FILE = "cannot read: PermissionError"
DENIED_DIR = "directory not listed: PermissionError"


class CompareTests(unittest.TestCase):
    def test_identical_is_clean(self):
        files = {"a.txt": file_entry("a"), "d/b.txt": file_entry("b", 2)}
        result = compare(files, scan_of(copy.deepcopy(files)))
        self.assertTrue(result.is_clean)
        self.assertFalse(result.has_changes)
        self.assertEqual(result.unchanged, 2)
        self.assertEqual(
            (result.added, result.modified, result.deleted, result.not_checked),
            ([], [], [], []),
        )

    def test_added_file(self):
        baseline = {"a.txt": file_entry("a")}
        scan = scan_of({"a.txt": file_entry("a"), "new.txt": file_entry("n")})
        result = compare(baseline, scan)
        self.assertEqual(result.added, ["new.txt"])
        self.assertTrue(result.has_changes)
        self.assertFalse(result.is_clean)

    def test_modified_content(self):
        result = compare({"a.txt": file_entry("a")}, scan_of({"a.txt": file_entry("b")}))
        self.assertEqual(result.modified, [Change("a.txt", "content changed")])
        self.assertEqual(result.unchanged, 0)

    def test_modified_content_and_size(self):
        result = compare({"a.txt": file_entry("a", 1)}, scan_of({"a.txt": file_entry("b", 5)}))
        self.assertEqual(
            result.modified,
            [Change("a.txt", "content changed, size changed from 1 to 5 bytes")],
        )

    def test_deleted_file(self):
        baseline = {"a.txt": file_entry("a"), "gone.txt": file_entry("g")}
        result = compare(baseline, scan_of({"a.txt": file_entry("a")}))
        self.assertEqual(result.deleted, ["gone.txt"])

    def test_emptied_folder_reports_everything_deleted(self):
        baseline = {"b.txt": file_entry("b"), "a.txt": file_entry("a")}
        result = compare(baseline, scan_of())
        self.assertEqual(result.deleted, ["a.txt", "b.txt"])
        self.assertEqual(result.unchanged, 0)

    def test_empty_baseline_and_empty_scan_are_clean(self):
        self.assertTrue(compare({}, scan_of()).is_clean)

    def test_type_change_is_modified(self):
        cases = {
            "file to symlink": (file_entry("a"), link_entry("x"),
                                "type changed from file to symlink"),
            "symlink to file": (link_entry("x"), file_entry("a"),
                                "type changed from symlink to file"),
            "junction to symlink": (link_entry("x", "junction"), link_entry("x"),
                                    "type changed from junction to symlink"),
        }
        for label, (old, new, detail) in cases.items():
            with self.subTest(label):
                result = compare({"p": old}, scan_of({"p": new}))
                self.assertEqual(result.modified, [Change("p", detail)])

    def test_link_target_change_is_modified(self):
        result = compare(
            {"changed": link_entry("one"), "same": link_entry("s")},
            scan_of({"changed": link_entry("two"), "same": link_entry("s")}),
        )
        self.assertEqual(result.modified, [Change("changed", "link target changed")])
        self.assertEqual(result.unchanged, 1)

    def test_unreadable_file_is_not_checked_never_unchanged_or_deleted(self):
        result = compare(
            {"a.txt": file_entry("a")},
            scan_of(not_checked={"a.txt": DENIED_FILE}),
        )
        self.assertEqual(result.deleted, [])
        self.assertEqual(result.modified, [])
        self.assertEqual(result.unchanged, 0)
        self.assertEqual(result.not_checked, [Change("a.txt", DENIED_FILE)])
        self.assertFalse(result.is_clean)

    def test_unreadable_file_not_in_baseline_is_not_added(self):
        result = compare({}, scan_of(not_checked={"new.txt": DENIED_FILE}))
        self.assertEqual(result.added, [])
        self.assertEqual(result.not_checked, [Change("new.txt", DENIED_FILE)])

    def test_unreadable_directory_covers_files_beneath_it(self):
        baseline = {
            "locked/a.txt": file_entry("a"),
            "locked/sub/b.txt": file_entry("b"),
            "other/c.txt": file_entry("c"),
        }
        result = compare(baseline, scan_of(not_checked={"locked": DENIED_DIR}))
        self.assertEqual(result.deleted, ["other/c.txt"])
        self.assertEqual(result.not_checked, [Change("locked", DENIED_DIR)])

    def test_not_checked_folder_does_not_cover_look_alike_names(self):
        baseline = {
            "dir/y.txt": file_entry("y"),
            "dir2/x.txt": file_entry("x"),
            "directory.txt": file_entry("d"),
        }
        result = compare(baseline, scan_of(not_checked={"dir": DENIED_DIR}))
        self.assertEqual(result.deleted, ["dir2/x.txt", "directory.txt"])

    def test_case_sensitive_by_default(self):
        result = compare({"A.txt": file_entry("a")}, scan_of({"a.txt": file_entry("a")}))
        self.assertEqual(result.added, ["a.txt"])
        self.assertEqual(result.deleted, ["A.txt"])

    def test_case_insensitive_matches_different_spelling(self):
        result = compare(
            {"Docs/A.TXT": file_entry("a")},
            scan_of({"docs/a.txt": file_entry("a")}),
            case_insensitive=True,
        )
        self.assertTrue(result.is_clean)
        self.assertEqual(result.unchanged, 1)

    def test_case_insensitive_still_detects_modification_with_current_spelling(self):
        result = compare(
            {"Docs/A.TXT": file_entry("a")},
            scan_of({"docs/a.txt": file_entry("b")}),
            case_insensitive=True,
        )
        self.assertEqual(result.modified, [Change("docs/a.txt", "content changed")])
        self.assertEqual((result.added, result.deleted), ([], []))

    def test_case_insensitive_handles_non_ascii(self):
        result = compare(
            {"\u00c9.txt": file_entry("a")},
            scan_of({"\u00e9.txt": file_entry("a")}),
            case_insensitive=True,
        )
        self.assertTrue(result.is_clean)

    def test_case_insensitive_not_checked_folder_coverage(self):
        baseline = {"dir/x.txt": file_entry("x")}
        scan = scan_of(not_checked={"DIR": DENIED_DIR})
        self.assertEqual(compare(baseline, scan, case_insensitive=True).deleted, [])
        self.assertEqual(compare(baseline, scan).deleted, ["dir/x.txt"])

    def test_case_collisions_are_an_error_only_when_insensitive(self):
        clash = {"a.txt": file_entry("a"), "A.TXT": file_entry("b")}
        with self.assertRaises(CompareError):
            compare(clash, scan_of(), case_insensitive=True)
        with self.assertRaises(CompareError):
            compare({}, scan_of(copy.deepcopy(clash)), case_insensitive=True)
        compare(clash, scan_of(copy.deepcopy(clash)))  # case-sensitive: fine

    def test_results_are_sorted(self):
        baseline = {"z.txt": file_entry("z"), "m.txt": file_entry("m"), "k.txt": file_entry("k")}
        scan = scan_of(
            {"y.txt": file_entry("y"), "b.txt": file_entry("b"),
             "m.txt": file_entry("q"), "k.txt": file_entry("r")},
            not_checked={"t": DENIED_DIR, "c": DENIED_DIR},
        )
        result = compare(baseline, scan)
        self.assertEqual(result.added, ["b.txt", "y.txt"])
        self.assertEqual([c.path for c in result.modified], ["k.txt", "m.txt"])
        self.assertEqual(result.deleted, ["z.txt"])
        self.assertEqual([c.path for c in result.not_checked], ["c", "t"])

    def test_all_categories_together(self):
        baseline = {
            "keep.txt": file_entry("a"),
            "edited.txt": file_entry("b"),
            "gone.txt": file_entry("c"),
            "locked/x.txt": file_entry("d"),
        }
        scan = scan_of(
            {"keep.txt": file_entry("a"), "edited.txt": file_entry("e", 5),
             "new.txt": file_entry("f")},
            not_checked={"locked": DENIED_DIR},
        )
        result = compare(baseline, scan)
        self.assertEqual(result.added, ["new.txt"])
        self.assertEqual(
            result.modified,
            [Change("edited.txt", "content changed, size changed from 1 to 5 bytes")],
        )
        self.assertEqual(result.deleted, ["gone.txt"])
        self.assertEqual(result.not_checked, [Change("locked", DENIED_DIR)])
        self.assertEqual(result.unchanged, 1)

    def test_inputs_are_not_modified(self):
        baseline = {"a.txt": file_entry("a"), "locked/x.txt": file_entry("x")}
        scan = scan_of({"a.txt": file_entry("b"), "n.txt": file_entry("n")},
                       not_checked={"locked": DENIED_DIR})
        before = (copy.deepcopy(baseline), copy.deepcopy(scan))
        compare(baseline, scan)
        self.assertEqual((baseline, scan), before)

    def test_clean_and_has_changes_meanings(self):
        only_unchecked = compare({}, scan_of(not_checked={"x": DENIED_FILE}))
        self.assertFalse(only_unchecked.has_changes)
        self.assertFalse(only_unchecked.is_clean)
        only_unchanged = compare({"a": file_entry("a")}, scan_of({"a": file_entry("a")}))
        self.assertFalse(only_unchanged.has_changes)
        self.assertTrue(only_unchanged.is_clean)


if __name__ == "__main__":
    unittest.main()
