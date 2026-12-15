"""Tests for fim.baseline. Every file is created in a temp folder."""

import copy
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from fim.baseline import (
    BaselineError,
    build_baseline,
    canonical_bytes,
    parse_json_strict,
    read_limited,
    to_file_bytes,
    validate_baseline_body,
    write_atomic,
)

FIXED_TIME = datetime(2026, 12, 15, 18, 4, 5, tzinfo=timezone.utc)
ENTRIES = {
    "a.txt": {"type": "file", "sha256": "a" * 64, "size": 3},
    "dir/link": {"type": "symlink", "target": "a.txt"},
    "dir/junction": {"type": "junction", "target": "C:/elsewhere"},
}


def good_body() -> dict:
    return build_baseline(ENTRIES, 1, FIXED_TIME)


class BuildBaselineTests(unittest.TestCase):
    def test_structure(self):
        self.assertEqual(
            good_body(),
            {
                "format_version": 1,
                "algorithm": "sha256",
                "created": "2026-12-15T18:04:05Z",
                "sequence": 1,
                "files": ENTRIES,
            },
        )

    def test_empty_folder_is_valid(self):
        self.assertEqual(build_baseline({}, 1, FIXED_TIME)["files"], {})

    def test_time_is_converted_to_utc(self):
        plus_two = timezone(timedelta(hours=2))
        created = datetime(2026, 12, 15, 18, 4, 5, tzinfo=plus_two)
        self.assertEqual(build_baseline({}, 1, created)["created"], "2026-12-15T16:04:05Z")

    def test_naive_time_is_rejected(self):
        with self.assertRaises(ValueError):
            build_baseline({}, 1, datetime(2026, 12, 15, 18, 4, 5))

    def test_entries_are_copied_not_shared(self):
        body = good_body()
        body["files"]["a.txt"]["size"] = 99
        self.assertEqual(ENTRIES["a.txt"]["size"], 3)

    def test_invalid_sequence_is_rejected(self):
        for bad in (0, -1, True, "1", 1.0):
            with self.subTest(sequence=bad):
                with self.assertRaises(BaselineError):
                    build_baseline({}, bad, FIXED_TIME)

    def test_unsafe_path_is_rejected(self):
        entries = {"../x": {"type": "file", "sha256": "a" * 64, "size": 1}}
        with self.assertRaises(BaselineError):
            build_baseline(entries, 1, FIXED_TIME)


class CanonicalTests(unittest.TestCase):
    def test_key_order_does_not_matter(self):
        expected = b'{"a":2,"b":1}'
        self.assertEqual(canonical_bytes({"b": 1, "a": 2}), expected)
        self.assertEqual(canonical_bytes({"a": 2, "b": 1}), expected)

    def test_non_ascii_is_escaped(self):
        result = canonical_bytes({"\u00e9": 1})
        self.assertEqual(result, b'{"\\u00e9":1}')
        self.assertTrue(result.isascii())

    def test_lone_surrogate_is_handled(self):
        # Linux file names that are not valid UTF-8 decode to lone surrogates.
        result = canonical_bytes({"\udc80": 1})
        self.assertEqual(result, b'{"\\udc80":1}')

    def test_non_finite_numbers_are_rejected(self):
        for value in (float("nan"), float("inf")):
            with self.subTest(value=value):
                with self.assertRaises(BaselineError):
                    canonical_bytes({"x": value})

    def test_unserialisable_object_is_rejected(self):
        with self.assertRaises(BaselineError):
            canonical_bytes({"x": object()})

    def test_file_bytes_round_trip_to_same_canonical_form(self):
        body = good_body()
        data = to_file_bytes(body)
        self.assertTrue(data.isascii())
        self.assertTrue(data.endswith(b"\n"))
        self.assertNotIn(b"\r", data)
        self.assertEqual(canonical_bytes(parse_json_strict(data)), canonical_bytes(body))


class ParseJsonStrictTests(unittest.TestCase):
    def test_duplicate_keys_rejected(self):
        for raw in (b'{"a":1,"a":2}', b'{"x":{"a":1,"a":2}}'):
            with self.subTest(raw=raw):
                with self.assertRaises(BaselineError):
                    parse_json_strict(raw)

    def test_non_finite_and_float_numbers_rejected(self):
        for raw in (b'{"a": NaN}', b'{"a": Infinity}', b'{"a": -Infinity}',
                    b'{"a": 1.5}', b'{"a": 1e999}'):
            with self.subTest(raw=raw):
                with self.assertRaises(BaselineError):
                    parse_json_strict(raw)

    def test_malformed_input_rejected(self):
        cases = {
            "invalid utf-8": b"\xff\xfe",
            "byte order mark": b"\xef\xbb\xbf{}",
            "truncated": b'{"a": ',
            "not json": b"hello",
            "empty": b"",
            "deep nesting": b"[" * 200000,
        }
        for label, raw in cases.items():
            with self.subTest(label):
                with self.assertRaises(BaselineError):
                    parse_json_strict(raw)

    def test_valid_json_is_returned(self):
        self.assertEqual(
            parse_json_strict(b'{"a": [1, "x", null, true]}'),
            {"a": [1, "x", None, True]},
        )


# Each mutation breaks a valid body in exactly one way. All must be refused.
MUTATIONS = {
    "missing key": lambda b: b.pop("sequence"),
    "extra key": lambda b: b.update(extra=1),
    "version 2": lambda b: b.update(format_version=2),
    "version is a bool": lambda b: b.update(format_version=True),
    "algorithm md5": lambda b: b.update(algorithm="md5"),
    "algorithm None": lambda b: b.update(algorithm=None),
    "time is words": lambda b: b.update(created="yesterday"),
    "time has space": lambda b: b.update(created="2026-12-15 18:04:05"),
    "time has offset": lambda b: b.update(created="2026-12-15T18:04:05+00:00"),
    "time has non-Western digit": lambda b: b.update(created="\u0662026-12-15T18:04:05Z"),
    "time is impossible": lambda b: b.update(created="2026-13-45T25:61:61Z"),
    "time is an int": lambda b: b.update(created=12345),
    "sequence 0": lambda b: b.update(sequence=0),
    "sequence bool": lambda b: b.update(sequence=True),
    "sequence string": lambda b: b.update(sequence="1"),
    "sequence float": lambda b: b.update(sequence=1.0),
    "files is a list": lambda b: b.update(files=[]),
    "files is None": lambda b: b.update(files=None),
    "path escapes root": lambda b: b["files"].update({"../x": b["files"]["a.txt"]}),
    "absolute path": lambda b: b["files"].update({"/etc/passwd": b["files"]["a.txt"]}),
    "entry is a string": lambda b: b["files"].update({"x": "text"}),
    "unknown entry type": lambda b: b["files"]["a.txt"].update(type="socket"),
    "entry type is a list": lambda b: b["files"]["a.txt"].update(type=["file"]),
    "file without size": lambda b: b["files"]["a.txt"].pop("size"),
    "file with extra key": lambda b: b["files"]["a.txt"].update(mode=1),
    "uppercase hash": lambda b: b["files"]["a.txt"].update(sha256="A" * 64),
    "short hash": lambda b: b["files"]["a.txt"].update(sha256="a" * 63),
    "hash with trailing newline": lambda b: b["files"]["a.txt"].update(sha256="a" * 63 + "\n"),
    "hash is an int": lambda b: b["files"]["a.txt"].update(sha256=123),
    "negative size": lambda b: b["files"]["a.txt"].update(size=-1),
    "size is a bool": lambda b: b["files"]["a.txt"].update(size=True),
    "size is a string": lambda b: b["files"]["a.txt"].update(size="3"),
    "size is a float": lambda b: b["files"]["a.txt"].update(size=1.5),
    "link without target": lambda b: b["files"]["dir/link"].pop("target"),
    "link target is an int": lambda b: b["files"]["dir/link"].update(target=5),
    "link with hash": lambda b: b["files"]["dir/link"].update(sha256="a" * 64),
    "file with target": lambda b: b["files"]["a.txt"].update(target="x"),
}


class ValidateTests(unittest.TestCase):
    def test_built_body_is_valid(self):
        validate_baseline_body(good_body())  # must not raise

    def test_malformed_bodies_are_rejected(self):
        for label, mutate in MUTATIONS.items():
            with self.subTest(label):
                body = copy.deepcopy(good_body())
                mutate(body)
                with self.assertRaises(BaselineError):
                    validate_baseline_body(body)

    def test_non_dict_bodies_are_rejected(self):
        for body in ([], None, "text", 1, 1.5):
            with self.subTest(body=body):
                with self.assertRaises(BaselineError):
                    validate_baseline_body(body)


class TempFolderTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)


class WriteAtomicTests(TempFolderTestCase):
    def test_creates_file_with_exact_bytes(self):
        target = self.dir / "b.json"
        data = b"a\r\nb\x00c\n"
        write_atomic(target, data)
        self.assertEqual(target.read_bytes(), data)

    def test_replaces_existing_file(self):
        target = self.dir / "b.json"
        target.write_bytes(b"old")
        write_atomic(target, b"new")
        self.assertEqual(target.read_bytes(), b"new")

    def test_leaves_no_temp_files(self):
        target = self.dir / "b.json"
        write_atomic(target, b"one")
        write_atomic(target, b"two")
        self.assertEqual(os.listdir(self.dir), ["b.json"])

    def test_temp_file_is_in_same_folder(self):
        # A rename is only atomic within one filesystem, so the temp file
        # must be created next to the target.
        target = self.dir / "b.json"
        real_replace = os.replace
        seen = {}

        def spy(src, dst):
            seen["src"] = os.path.dirname(os.path.abspath(src))
            seen["dst"] = os.path.dirname(os.path.abspath(dst))
            return real_replace(src, dst)

        with mock.patch("fim.baseline.os.replace", side_effect=spy):
            write_atomic(target, b"x")
        self.assertEqual(seen["src"], seen["dst"])

    def test_failed_replace_keeps_original(self):
        target = self.dir / "b.json"
        target.write_bytes(b"old")
        with mock.patch("fim.baseline.os.replace", side_effect=OSError("boom")):
            with self.assertRaises(OSError):
                write_atomic(target, b"new")
        self.assertEqual(target.read_bytes(), b"old")
        self.assertEqual(os.listdir(self.dir), ["b.json"])

    def test_failed_write_keeps_original(self):
        target = self.dir / "b.json"
        target.write_bytes(b"old")
        with mock.patch("fim.baseline.os.fsync", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                write_atomic(target, b"new")
        self.assertEqual(target.read_bytes(), b"old")
        self.assertEqual(os.listdir(self.dir), ["b.json"])

    def test_missing_folder_raises(self):
        with self.assertRaises(OSError):
            write_atomic(self.dir / "nope" / "b.json", b"x")


class ReadLimitedTests(TempFolderTestCase):
    def test_returns_exact_bytes(self):
        path = self.dir / "b.json"
        data = b"a\r\nb\x00"
        path.write_bytes(data)
        self.assertEqual(read_limited(path), data)

    def test_limit_boundary(self):
        path = self.dir / "b.json"
        path.write_bytes(b"x" * 10)
        self.assertEqual(read_limited(path, limit=10), b"x" * 10)
        path.write_bytes(b"x" * 11)
        with self.assertRaises(BaselineError):
            read_limited(path, limit=10)

    def test_missing_file_and_folder_raise(self):
        for path in (self.dir / "nope.json", self.dir):
            with self.subTest(path=path.name):
                with self.assertRaises(BaselineError):
                    read_limited(path)


if __name__ == "__main__":
    unittest.main()
