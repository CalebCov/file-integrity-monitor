"""End-to-end tests for the init and check commands.

Each test builds a monitored folder and a separate "vault" folder (for the
key and baseline) inside a temp directory.
"""

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fim.cli import main
from fim.keys import ENV_KEY, ENV_KEY_FILE, create_key_file


def _make_writable(path: Path) -> None:
    # Key files are read-only; undo that so the temp folder can be deleted.
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)


def snapshot(folder: Path):
    return sorted(
        (str(p.relative_to(folder)), p.read_bytes() if p.is_file() else None, p.stat().st_mtime_ns)
        for p in folder.rglob("*")
    )


class CommandTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.root = base / "monitored"
        self.root.mkdir()
        self.vault = base / "vault"
        self.vault.mkdir()
        self.baseline = self.vault / "data.baseline.json"

        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop(ENV_KEY, None)
        os.environ.pop(ENV_KEY_FILE, None)

        self.key = self.make_key("fim.key")

    def make_key(self, name: str, folder: Path | None = None) -> Path:
        path = (folder or self.vault) / name
        create_key_file(path)
        self.addCleanup(_make_writable, path)
        return path

    def write(self, rel: str, data: bytes = b"data") -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def run_main_expecting_exit(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as caught:
                main(list(argv))
        return caught.exception.code, out.getvalue(), err.getvalue()

    def cli(self, command: str, *extra: str, key: Path | None = None, use_key: bool = True):
        argv = [command, str(self.root), "--baseline", str(self.baseline)]
        if use_key:
            argv += ["--key-file", str(key or self.key)]
        return self.run_main(*argv, *extra)

    def init(self):
        code, _, err = self.cli("init")
        self.assertEqual(code, 0, err)


class InitTests(CommandTestCase):
    def test_creates_signed_baseline_and_check_is_clean(self):
        self.write("a.txt", b"abc")
        code, out, _ = self.cli("init")
        self.assertEqual(code, 0)
        self.assertIn("Baseline created", out)
        self.assertTrue(self.baseline.exists())
        self.assertEqual(self.cli("check")[0], 0)

    def test_refuses_to_overwrite_existing_baseline(self):
        self.write("a.txt")
        self.init()
        before = self.baseline.read_bytes()
        code, _, err = self.cli("init")
        self.assertEqual(code, 2)
        self.assertIn("already exists", err)
        self.assertEqual(self.baseline.read_bytes(), before)

    def test_refuses_key_inside_monitored_folder(self):
        inside = self.make_key("inside.key", folder=self.root)
        code, _, err = self.cli("init", key=inside)
        self.assertEqual(code, 2)
        self.assertIn("inside the monitored folder", err)
        self.assertFalse(self.baseline.exists())

    def test_baseline_inside_folder_warns_and_is_excluded(self):
        self.write("a.txt")
        self.baseline = self.root / "in.baseline.json"
        code, _, err = self.cli("init")
        self.assertEqual(code, 0)
        self.assertIn("inside the monitored folder", err)
        # The baseline must not report on itself.
        self.assertEqual(self.cli("check")[0], 0)

    def test_empty_folder_warns(self):
        code, _, err = self.cli("init")
        self.assertEqual(code, 0)
        self.assertIn("no files", err)

    def test_unreadable_files_are_reported_as_not_covered(self):
        self.write("ok.txt")
        self.write("locked.txt")
        real = __import__("fim.hashing", fromlist=["hash_file"]).hash_file

        def fake(path, *args, **kwargs):
            if os.path.basename(path) == "locked.txt":
                raise PermissionError("denied")
            return real(path, *args, **kwargs)

        with mock.patch("fim.scanner.hash_file", side_effect=fake):
            code, out, err = self.cli("init")
        self.assertEqual(code, 0)
        self.assertIn("Baseline created", out)
        self.assertIn("NOT covered", err)
        self.assertIn("locked.txt", err)

    def test_without_key_fails_and_writes_nothing(self):
        code, _, err = self.cli("init", use_key=False)
        self.assertEqual(code, 2)
        self.assertIn("no key provided", err)
        self.assertFalse(self.baseline.exists())

    def test_missing_folder_fails_and_writes_nothing(self):
        self.root = self.root / "does-not-exist"
        code, _, err = self.cli("init")
        self.assertEqual(code, 2)
        self.assertIn("error:", err)
        self.assertFalse(self.baseline.exists())

    def test_leaves_monitored_folder_untouched(self):
        self.write("a.txt", b"A")
        self.write("sub/b.txt", b"B")
        before = snapshot(self.root)
        self.init()
        self.assertEqual(snapshot(self.root), before)


class CheckTests(CommandTestCase):
    def test_clean_exits_0(self):
        self.write("a.txt", b"abc")
        self.init()
        code, out, _ = self.cli("check")
        self.assertEqual(code, 0)
        self.assertIn("Result: CLEAN", out)
        self.assertIn("signature verified", out)

    def test_added_modified_deleted_exit_1(self):
        self.write("keep.txt", b"k")
        self.write("edit.txt", b"before")
        self.write("gone.txt", b"g")
        self.init()
        self.write("new.txt", b"n")
        self.write("edit.txt", b"after!")
        (self.root / "gone.txt").unlink()
        code, out, _ = self.cli("check")
        self.assertEqual(code, 1)
        for expected in ("ADDED (1)", "+ new.txt", "MODIFIED (1)", "~ edit.txt",
                         "DELETED (1)", "- gone.txt", "CHANGES FOUND"):
            with self.subTest(expected):
                self.assertIn(expected, out)

    def test_wrong_key_is_untrusted_and_reports_nothing_else(self):
        self.write("a.txt")
        self.init()
        code, out, err = self.cli("check", key=self.make_key("other.key"))
        self.assertEqual(code, 2)
        self.assertIn("BASELINE UNTRUSTED", err)
        self.assertEqual(out, "")
        self.assertNotIn("a.txt", out + err)

    def test_edited_baseline_is_untrusted(self):
        self.write("a.txt", b"abc")
        self.init()
        genuine = self.baseline.read_bytes()
        forged = genuine.replace(b'"size": 3', b'"size": 4')
        self.assertNotEqual(forged, genuine)
        self.baseline.write_bytes(forged)
        code, out, err = self.cli("check")
        self.assertEqual(code, 2)
        self.assertIn("BASELINE UNTRUSTED", err)
        self.assertEqual(out, "")

    def test_untrusted_baseline_is_never_used_to_scan(self):
        self.write("a.txt")
        self.init()
        with mock.patch("fim.cli.scan") as fake_scan:
            code, _, _ = self.cli("check", key=self.make_key("other.key"))
        self.assertEqual(code, 2)
        fake_scan.assert_not_called()

    def test_missing_baseline_is_an_error_not_untrusted(self):
        code, out, err = self.cli("check")
        self.assertEqual(code, 2)
        self.assertIn("error:", err)
        self.assertNotIn("UNTRUSTED", err)
        self.assertEqual(out, "")

    def test_unreadable_file_is_not_checked_and_not_clean(self):
        self.write("ok.txt")
        self.write("locked.txt")
        self.init()
        real = __import__("fim.hashing", fromlist=["hash_file"]).hash_file

        def fake(path, *args, **kwargs):
            if os.path.basename(path) == "locked.txt":
                raise PermissionError("denied")
            return real(path, *args, **kwargs)

        with mock.patch("fim.scanner.hash_file", side_effect=fake):
            code, out, _ = self.cli("check")
        self.assertEqual(code, 1)
        self.assertIn("NOT CHECKED", out)
        self.assertIn("locked.txt", out)
        self.assertIn("INCOMPLETE", out)
        self.assertNotIn("CLEAN", out)

    def test_json_output(self):
        self.write("a.txt", b"abc")
        self.init()
        code, out, _ = self.cli("check", "--json")
        data = json.loads(out)  # stdout must be nothing but JSON
        self.assertEqual((code, data["status"], data["exit_code"]), (0, "clean", 0))
        self.assertEqual(data["summary"]["unchanged"], 1)

        self.write("new.txt")
        code, out, _ = self.cli("check", "--json")
        data = json.loads(out)
        self.assertEqual((code, data["status"]), (1, "changes"))
        self.assertEqual(data["added"], ["new.txt"])
        self.assertTrue(out.isascii())

    def test_json_untrusted_contains_nothing_else(self):
        self.write("a.txt")
        self.init()
        code, out, _ = self.cli("check", "--json", key=self.make_key("other.key"))
        self.assertEqual(code, 2)
        self.assertEqual(
            json.loads(out),
            {"status": "untrusted", "exit_code": 2, "message": "baseline untrusted"},
        )

    def test_key_from_environment_variables(self):
        self.write("a.txt")
        self.init()
        key_hex = self.key.read_text().strip()

        os.environ[ENV_KEY] = key_hex
        self.assertEqual(self.cli("check", use_key=False)[0], 0)
        del os.environ[ENV_KEY]

        os.environ[ENV_KEY_FILE] = str(self.key)
        self.assertEqual(self.cli("check", use_key=False)[0], 0)

    def test_key_inside_folder_is_refused(self):
        self.write("a.txt")
        self.init()
        inside = self.make_key("inside.key", folder=self.root)
        code, _, err = self.cli("check", key=inside)
        self.assertEqual(code, 2)
        self.assertIn("inside the monitored folder", err)

    def test_case_flags(self):
        self.write("A.txt", b"x")
        self.init()
        os.rename(self.root / "A.txt", self.root / "a.txt")
        self.assertEqual(self.cli("check", "--case-sensitive")[0], 1)
        self.assertEqual(self.cli("check", "--case-insensitive")[0], 0)

    def test_symlink_replacing_file_is_reported(self):
        self.write("doc.txt", b"original")
        self.write("other.txt", b"o")
        self.init()
        (self.root / "doc.txt").unlink()
        try:
            os.symlink("other.txt", self.root / "doc.txt")
        except (OSError, NotImplementedError):
            self.skipTest("cannot create symlinks on this machine")
        code, out, _ = self.cli("check")
        self.assertEqual(code, 1)
        self.assertIn("type changed from file to symlink", out)

    def test_key_option_is_rejected(self):
        for command in ("init", "check"):
            with self.subTest(command):
                code, _, _ = self.run_main_expecting_exit(
                    command, str(self.root), "--baseline", str(self.baseline),
                    "--key", "ab" * 32,
                )
                self.assertEqual(code, 2)

    def test_leaves_monitored_folder_untouched(self):
        self.write("a.txt", b"A")
        self.write("sub/b.txt", b"B")
        self.init()
        before = snapshot(self.root)
        self.cli("check")
        self.assertEqual(snapshot(self.root), before)

    @unittest.skipUnless(os.name == "posix", "control characters are not allowed in Windows names")
    def test_hostile_filename_is_escaped(self):
        self.write("a.txt")
        self.init()
        self.write("evil\x1b[31mred.txt")
        code, out, _ = self.cli("check")
        self.assertEqual(code, 1)
        self.assertNotIn("\x1b", out)
        self.assertIn("evil\\x1b[31mred.txt", out)

    def test_warnings_go_to_stderr_not_stdout(self):
        self.write("a.txt")
        self.baseline = self.root / "in.baseline.json"
        self.init()
        code, out, err = self.cli("check", "--json")
        self.assertEqual(code, 0)
        json.loads(out)  # stdout is still pure JSON
        self.assertIn("inside the monitored folder", err)


if __name__ == "__main__":
    unittest.main()
