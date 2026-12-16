"""Tests for fim.keys. The keys used here are made up for testing only."""

import contextlib
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fim.keys import (
    ENV_KEY,
    ENV_KEY_FILE,
    KEY_BYTES,
    KeyFileError,
    create_key_file,
    encode_key,
    generate_key,
    load_key,
    parse_key,
)

KEY_A = bytes(range(32))         # 32 distinct byte values
KEY_B = bytes(range(32, 64))
KEY_C = bytes(range(64, 96))
HEX_A, HEX_B, HEX_C = KEY_A.hex(), KEY_B.hex(), KEY_C.hex()


class KeyGenerationTests(unittest.TestCase):
    def test_generated_keys_are_32_bytes_and_differ(self):
        first, second = generate_key(), generate_key()
        self.assertEqual(len(first), KEY_BYTES)
        self.assertEqual(len(second), KEY_BYTES)
        self.assertNotEqual(first, second)

    def test_generation_uses_secrets_with_32_bytes(self):
        with mock.patch("fim.keys.secrets.token_bytes", return_value=KEY_A) as fake:
            self.assertEqual(generate_key(), KEY_A)
        fake.assert_called_once_with(32)

    def test_encode_and_parse_round_trip(self):
        self.assertEqual(parse_key(encode_key(KEY_A)), KEY_A)


class ParseKeyTests(unittest.TestCase):
    def test_accepts_any_case_and_surrounding_whitespace(self):
        for text in (HEX_A, HEX_A.upper(), f"  {HEX_A}\n", f"{HEX_A}\r\n"):
            with self.subTest(text=text[:8]):
                self.assertEqual(parse_key(text), KEY_A)

    def test_rejects_malformed_keys(self):
        bad = [
            "", "abc", HEX_A[:-2], HEX_A + "00", "g" * 64, "0x" + HEX_A[:62],
            HEX_A[:32] + " " + HEX_A[32:], HEX_A[:32] + "\n" + HEX_A[32:],
            "\u0662" * 64,  # non-Western digits must not pass as hex
        ]
        for text in bad:
            with self.subTest(length=len(text)):
                with self.assertRaises(KeyFileError):
                    parse_key(text)

    def test_rejects_repetitive_hand_made_keys(self):
        for text in ("00" * 32, "ab" * 32, "0123456789abcdef" * 4):
            with self.subTest(text=text[:8]):
                with self.assertRaises(KeyFileError):
                    parse_key(text)

    def test_errors_do_not_echo_key_material(self):
        almost = HEX_A[:-2] + "zz"
        with self.assertRaises(KeyFileError) as caught:
            parse_key(almost)
        self.assertNotIn(HEX_A[:20], str(caught.exception))


class TempFolderTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def path_for(self, name: str) -> Path:
        path = self.dir / name
        # Key files are made read-only. Undo that first so the temp folder
        # can be deleted on Windows. Cleanups run last-in, first-out.
        self.addCleanup(self._make_writable, path)
        return path

    @staticmethod
    def _make_writable(path: Path):
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)


class CreateKeyFileTests(TempFolderTestCase):
    def test_creates_a_valid_key_file(self):
        path = self.path_for("a.key")
        create_key_file(path)
        text = path.read_text()
        self.assertEqual(len(text), 65)  # 64 hex characters + newline
        self.assertEqual(len(parse_key(text)), 32)

    def test_refuses_to_overwrite_and_leaves_original_untouched(self):
        path = self.path_for("a.key")
        path.write_text("original")
        with self.assertRaises(KeyFileError):
            create_key_file(path)
        self.assertEqual(path.read_text(), "original")

    def test_each_key_file_is_different(self):
        first, second = self.path_for("a.key"), self.path_for("b.key")
        create_key_file(first)
        create_key_file(second)
        self.assertNotEqual(first.read_text(), second.read_text())

    def test_missing_folder_is_a_clean_error(self):
        with self.assertRaises(KeyFileError):
            create_key_file(self.dir / "nope" / "a.key")

    def test_file_is_read_only_afterwards(self):
        path = self.path_for("a.key")
        create_key_file(path)
        self.assertEqual(path.stat().st_mode & stat.S_IWUSR, 0)

    @unittest.skipUnless(os.name == "posix", "Unix permission bits")
    def test_not_accessible_to_group_or_others_on_unix(self):
        path = self.path_for("a.key")
        create_key_file(path)
        self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_failed_write_leaves_no_partial_file(self):
        path = self.path_for("a.key")
        with mock.patch("fim.keys.os.fsync", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                create_key_file(path)
        self.assertFalse(path.exists())


class LoadKeyTests(TempFolderTestCase):
    def write_key(self, name: str, hex_text: str) -> Path:
        path = self.path_for(name)
        path.write_text(hex_text + "\n")
        return path

    def test_from_argument(self):
        path = self.write_key("a.key", HEX_A)
        self.assertEqual(load_key(key_file=path, environ={}), KEY_A)

    def test_from_key_file_environment_variable(self):
        path = self.write_key("a.key", HEX_A)
        self.assertEqual(load_key(environ={ENV_KEY_FILE: str(path)}), KEY_A)

    def test_from_key_environment_variable(self):
        self.assertEqual(load_key(environ={ENV_KEY: HEX_A}), KEY_A)

    def test_precedence_argument_then_file_variable_then_key_variable(self):
        arg_file = self.write_key("a.key", HEX_A)
        env_file = self.write_key("b.key", HEX_B)
        environ = {ENV_KEY_FILE: str(env_file), ENV_KEY: HEX_C}
        self.assertEqual(load_key(key_file=arg_file, environ=environ), KEY_A)
        self.assertEqual(load_key(environ=environ), KEY_B)
        self.assertEqual(load_key(environ={ENV_KEY: HEX_C}), KEY_C)

    def test_nothing_provided_is_an_error(self):
        for environ in ({}, {ENV_KEY: "", ENV_KEY_FILE: ""}):
            with self.subTest(environ=environ):
                with self.assertRaises(KeyFileError):
                    load_key(environ=environ)

    def test_missing_file_and_folder_are_errors(self):
        for path in (self.dir / "nope.key", self.dir):
            with self.subTest(path=path.name):
                with self.assertRaises(KeyFileError):
                    load_key(key_file=path, environ={})

    def test_oversized_file_is_refused(self):
        path = self.path_for("big.key")
        path.write_bytes(b"a" * 2000)
        with self.assertRaises(KeyFileError):
            load_key(key_file=path, environ={})

    def test_byte_order_mark_and_crlf_are_accepted(self):
        path = self.path_for("a.key")
        path.write_bytes(b"\xef\xbb\xbf" + HEX_A.encode("ascii") + b"\r\n")
        self.assertEqual(load_key(key_file=path, environ={}), KEY_A)

    def test_non_text_file_is_refused(self):
        path = self.path_for("a.key")
        path.write_bytes(b"\xff\xfe\x00\x01")
        with self.assertRaises(KeyFileError):
            load_key(key_file=path, environ={})

    def test_bad_format_error_does_not_leak_contents(self):
        path = self.write_key("a.key", HEX_A[:-2] + "zz")
        with self.assertRaises(KeyFileError) as caught:
            load_key(key_file=path, environ={})
        self.assertNotIn(HEX_A[:20], str(caught.exception))


if __name__ == "__main__":
    unittest.main()
