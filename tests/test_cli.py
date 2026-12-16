"""Tests for fim.cli (keygen only for now; later commits add more)."""

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from fim import __version__
from fim.cli import main

REPO_ROOT = Path(__file__).resolve().parent.parent


class CliTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def key_path(self, name: str = "test.key") -> Path:
        path = self.dir / name
        # keygen makes the file read-only; undo that so cleanup works on Windows.
        self.addCleanup(self._make_writable, path)
        return path

    @staticmethod
    def _make_writable(path: Path):
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)

    def run_main(self, *argv):
        """Run main() and capture its output. Returns (exit_code, stdout, stderr)."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def run_main_expecting_exit(self, *argv):
        """For argparse errors and --version, which call sys.exit themselves."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as caught:
                main(list(argv))
        return caught.exception.code, out.getvalue(), err.getvalue()


class KeygenCliTests(CliTestCase):
    def test_creates_key_and_never_prints_it(self):
        path = self.key_path()
        code, out, err = self.run_main("keygen", "--key-file", str(path))
        self.assertEqual(code, 0)
        key_hex = path.read_text().strip()
        self.assertEqual(len(key_hex), 64)
        self.assertIn(str(path), out)
        for stream in (out, err):
            self.assertNotIn(key_hex, stream)
            self.assertNotIn(key_hex[:16], stream)

    def test_prints_security_warning_to_stderr(self):
        _, out, err = self.run_main("keygen", "--key-file", str(self.key_path()))
        self.assertIn("OUTSIDE", err)
        self.assertIn("read-only flag", err)
        self.assertNotIn("WARNING", out)

    def test_refuses_to_overwrite(self):
        path = self.key_path()
        path.write_text("original")
        code, _, err = self.run_main("keygen", "--key-file", str(path))
        self.assertEqual(code, 2)
        self.assertIn("already exists", err)
        self.assertEqual(path.read_text(), "original")

    def test_key_option_is_rejected(self):
        # There must be no way to pass a key on the command line.
        code, _, _ = self.run_main_expecting_exit("keygen", "--key", "ab" * 32)
        self.assertEqual(code, 2)

    def test_abbreviated_option_is_rejected(self):
        path = self.key_path()
        code, _, _ = self.run_main_expecting_exit("keygen", "--key-f", str(path))
        self.assertEqual(code, 2)
        self.assertFalse(path.exists())

    def test_key_file_is_required(self):
        code, _, _ = self.run_main_expecting_exit("keygen")
        self.assertEqual(code, 2)

    def test_command_is_required(self):
        code, _, _ = self.run_main_expecting_exit()
        self.assertEqual(code, 2)

    def test_version_flag(self):
        code, out, _ = self.run_main_expecting_exit("--version")
        self.assertEqual(code, 0)
        self.assertIn(__version__, out)

    def test_missing_folder_is_a_clean_error(self):
        path = self.dir / "nope" / "test.key"
        code, _, err = self.run_main("keygen", "--key-file", str(path))
        self.assertEqual(code, 2)
        self.assertIn("error:", err)

    def test_module_entry_point_works(self):
        # Proves fim/__main__.py is wired up: "python -m fim" runs the CLI.
        result = subprocess.run(
            [sys.executable, "-m", "fim", "--version"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn(__version__, result.stdout)


if __name__ == "__main__":
    unittest.main()
