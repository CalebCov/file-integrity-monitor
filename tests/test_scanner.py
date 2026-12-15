"""Tests for fim.scanner. Every folder and file is built in a temp dir."""

import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fim.hashing import hash_file
from fim.scanner import ScanError, is_safe_relative_path, scan


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ScannerTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base / "monitored"   # the folder we scan
        self.root.mkdir()
        self.outside = self.base / "outside"  # sibling folder, never scanned
        self.outside.mkdir()

    def write(self, rel: str, data: bytes = b"data", folder: Path | None = None) -> Path:
        path = (folder or self.root) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def make_symlink(self, link: Path, target, is_dir: bool = False) -> None:
        try:
            os.symlink(target, link, target_is_directory=is_dir)
        except (OSError, NotImplementedError):
            # Windows only allows symlinks with Developer Mode or admin rights.
            self.skipTest("cannot create symlinks on this machine")


class ScanTests(ScannerTestCase):
    def test_empty_folder(self):
        result = scan(self.root)
        self.assertEqual(result.entries, {})
        self.assertEqual(result.not_checked, {})

    def test_nested_files_use_forward_slash_relative_paths(self):
        self.write("a.txt", b"A")
        self.write("sub/b.txt", b"BB")
        self.write("sub/deeper/c.txt", b"CCC")
        result = scan(self.root)
        self.assertEqual(list(result.entries), ["a.txt", "sub/b.txt", "sub/deeper/c.txt"])
        self.assertEqual(
            result.entries["sub/b.txt"],
            {"type": "file", "sha256": sha(b"BB"), "size": 2},
        )
        self.assertEqual(result.not_checked, {})

    def test_empty_subfolders_are_not_tracked(self):
        # Known limitation: only files are tracked, not folders.
        (self.root / "empty").mkdir()
        result = scan(self.root)
        self.assertEqual(result.entries, {})
        self.assertEqual(result.not_checked, {})

    def test_excluded_paths_are_skipped(self):
        self.write("keep.txt")
        baseline = self.write("scan.baseline.json")
        self.write("scan.key")
        (self.root / "sub").mkdir()
        # Spelled with ".." to prove exclusions are normalised first.
        sneaky_key = self.root / "sub" / ".." / "scan.key"
        result = scan(self.root, exclude=[baseline, sneaky_key])
        self.assertEqual(list(result.entries), ["keep.txt"])

    @unittest.skipUnless(os.name == "nt", "case-insensitive paths are Windows behaviour")
    def test_exclusion_ignores_case_on_windows(self):
        self.write("keep.txt")
        baseline = self.write("scan.baseline.json")
        result = scan(self.root, exclude=[str(baseline).upper()])
        self.assertEqual(list(result.entries), ["keep.txt"])

    def test_exclusion_outside_root_is_harmless(self):
        self.write("a.txt")
        result = scan(self.root, exclude=[self.outside / "elsewhere.key"])
        self.assertEqual(list(result.entries), ["a.txt"])

    def test_symlinks_are_recorded_not_followed(self):
        self.write("real/inner.txt", b"inner")
        self.write("target.txt", b"t")
        secret = self.write("secret.txt", b"top secret", folder=self.outside)
        self.make_symlink(self.root / "link.txt", "target.txt")
        self.make_symlink(self.root / "linkdir", "real", is_dir=True)
        self.make_symlink(self.root / "escape.txt", secret)

        result = scan(self.root)

        for name in ("link.txt", "linkdir", "escape.txt"):
            self.assertEqual(result.entries[name]["type"], "symlink", name)
        self.assertTrue(result.entries["link.txt"]["target"].endswith("target.txt"))
        # The folder behind the link was not walked through the link...
        self.assertNotIn("linkdir/inner.txt", result.entries)
        self.assertIn("real/inner.txt", result.entries)
        # ...and a link pointing outside the root never exposed the target file.
        hashes = [entry.get("sha256") for entry in result.entries.values()]
        self.assertNotIn(sha(b"top secret"), hashes)

    def test_unreadable_file_is_not_checked(self):
        self.write("ok.txt", b"ok")
        self.write("locked.txt", b"secret")

        def fake_hash(path, *args, **kwargs):
            if os.path.basename(path) == "locked.txt":
                raise PermissionError("denied")
            return hash_file(path, *args, **kwargs)

        # chmod cannot simulate this on Windows (or as root), so we replace
        # the hashing function inside fim.scanner for the duration of the block.
        with mock.patch("fim.scanner.hash_file", side_effect=fake_hash):
            result = scan(self.root)

        self.assertEqual(list(result.entries), ["ok.txt"])
        self.assertEqual(result.not_checked, {"locked.txt": "cannot read: PermissionError"})

    def test_unreadable_directory_is_not_checked(self):
        self.write("locked/inside.txt")
        self.write("open/x.txt")
        real_scandir = os.scandir

        def fake_scandir(path):
            if os.path.basename(os.fspath(path)) == "locked":
                raise PermissionError("denied")
            return real_scandir(path)

        with mock.patch("fim.scanner.os.scandir", side_effect=fake_scandir):
            result = scan(self.root)

        self.assertEqual(list(result.entries), ["open/x.txt"])
        self.assertEqual(
            result.not_checked, {"locked": "directory not listed: PermissionError"}
        )

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFOs exist only on Unix")
    def test_fifo_is_not_hashed(self):
        # If the scanner tried to open this, the test would hang forever.
        os.mkfifo(self.root / "pipe")
        result = scan(self.root)
        self.assertEqual(result.entries, {})
        self.assertEqual(result.not_checked, {"pipe": "not a regular file"})

    def test_missing_root_raises(self):
        with self.assertRaises(ScanError):
            scan(self.base / "nope")

    def test_file_as_root_raises(self):
        path = self.write("a.txt")
        with self.assertRaises(ScanError):
            scan(path)

    @unittest.skipIf(os.name == "nt", "Windows file names cannot contain backslashes")
    def test_backslash_name_is_not_checked(self):
        self.write("bad\\name.txt")
        result = scan(self.root)
        self.assertEqual(result.entries, {})
        self.assertEqual(result.not_checked, {"bad\\name.txt": "unsupported file name"})

    def test_scan_leaves_folder_untouched(self):
        self.write("a.txt", b"A")
        self.write("sub/b.txt", b"B")

        def snapshot():
            return sorted(
                (
                    str(path.relative_to(self.root)),
                    path.read_bytes() if path.is_file() else None,
                    path.stat().st_mtime_ns,
                )
                for path in self.root.rglob("*")
            )

        before = snapshot()
        scan(self.root)
        self.assertEqual(snapshot(), before)


class SafeRelativePathTests(unittest.TestCase):
    def test_accepts_normal_relative_paths(self):
        for rel in ("a.txt", "dir/a.txt", "dir/sub dir/file name.txt",
                    "..hidden", "dir/..hidden/f", "dir/...", "é.txt", "dir/a:b"):
            with self.subTest(rel=rel):
                self.assertTrue(is_safe_relative_path(rel))

    def test_rejects_escaping_and_malformed_paths(self):
        for rel in ("", ".", "..", "/", "/etc/passwd", "../x", "a/../b", "a/./b",
                    "a//b", "a/", "C:/x", "C:x", "//server/share/x",
                    "\\\\server\\share\\x", "a\\b", "..\\x", "a\x00b"):
            with self.subTest(rel=rel):
                self.assertFalse(is_safe_relative_path(rel))

    def test_rejects_non_strings(self):
        for value in (None, 123, b"a.txt", ["a"]):
            with self.subTest(value=value):
                self.assertFalse(is_safe_relative_path(value))


if __name__ == "__main__":
    unittest.main()
