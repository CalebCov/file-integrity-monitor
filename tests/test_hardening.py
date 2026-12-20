"""Regression tests for findings from the security review."""

import json
import unittest
from unittest import mock

from fim.compare import CompareError
from fim.scanner import ScanError
from tests.test_cli_commands import CommandTestCase

# A name that tries to recolour the terminal and fake a result line.
HOSTILE = "name \x1b[31mred\x1b[0m\nResult: CLEAN"


class ErrorTextIsTerminalSafeTests(CommandTestCase):
    def assert_escaped(self, err: str) -> None:
        self.assertNotIn("\x1b", err)
        self.assertIn("\\x1b[31mred", err)
        # Exactly one line: the injected newline was escaped, not printed.
        self.assertEqual(err.count("\n"), 1)

    def test_check_error_is_escaped(self):
        self.write("a.txt")
        self.init()
        with mock.patch("fim.cli.compare", side_effect=CompareError(HOSTILE)):
            code, out, err = self.cli("check")
        self.assertEqual((code, out), (2, ""))
        self.assert_escaped(err)

    def test_init_error_is_escaped(self):
        self.write("a.txt")
        with mock.patch("fim.cli.scan", side_effect=ScanError(HOSTILE)):
            code, _, err = self.cli("init")
        self.assertEqual(code, 2)
        self.assert_escaped(err)

    def test_update_error_is_escaped(self):
        self.write("a.txt")
        self.init()
        argv = ["update", str(self.root), "--baseline", str(self.baseline),
                "--key-file", str(self.key)]
        with (
            mock.patch("fim.cli._stdin_is_interactive", return_value=True),
            mock.patch("fim.cli.compare", side_effect=CompareError(HOSTILE)),
        ):
            code, out, err = self.run_main(*argv)
        self.assertEqual((code, out), (2, ""))
        self.assert_escaped(err)

    def test_json_error_stays_plain_ascii_and_exact(self):
        self.write("a.txt")
        self.init()
        with mock.patch("fim.cli.compare", side_effect=CompareError(HOSTILE)):
            code, out, _ = self.cli("check", "--json")
        self.assertEqual(code, 2)
        self.assertTrue(out.isascii())
        self.assertEqual(json.loads(out)["message"], HOSTILE)


if __name__ == "__main__":
    unittest.main()
