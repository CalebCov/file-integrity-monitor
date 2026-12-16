"""Tests for the update command and its backup step."""

import hashlib
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from fim.baseline import build_baseline
from fim.hashing import hash_file as real_hash_file
from fim.keys import load_key
from fim.signing import load_baseline, save_baseline
from fim.update import BackupError, backup_baseline, backup_name
from tests.test_cli_commands import CommandTestCase, snapshot

FIXED_NOW = datetime(2026, 12, 15, 18, 4, 5, tzinfo=timezone.utc)


class BackupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.key = os.urandom(32)
        self.baseline = str(self.folder / "data.baseline.json")
        entry = {"type": "file", "sha256": hashlib.sha256(b"x").hexdigest(), "size": 1}
        save_baseline(self.baseline, self.key, build_baseline({"a.txt": entry}, sequence=1))

    def test_exact_copy_that_verifies(self):
        original = Path(self.baseline).read_bytes()
        backup = backup_baseline(self.baseline, self.key, 1, now=FIXED_NOW)
        self.assertEqual(Path(backup).read_bytes(), original)
        self.assertEqual(load_baseline(backup, self.key)["sequence"], 1)

    def test_name_uses_utc_timestamp(self):
        expected = "x.json.20261215T180405Z.bak"
        self.assertEqual(backup_name("x.json", FIXED_NOW), expected)
        local = FIXED_NOW.astimezone(timezone(timedelta(hours=-6)))
        self.assertEqual(backup_name("x.json", local), expected)
        self.assertEqual(
            backup_name("x.json", FIXED_NOW, attempt=2), "x.json.20261215T180405Z-2.bak"
        )

    def test_never_overwrites_an_earlier_backup(self):
        first = backup_baseline(self.baseline, self.key, 1, now=FIXED_NOW)
        Path(first).write_bytes(b"precious")
        second = backup_baseline(self.baseline, self.key, 1, now=FIXED_NOW)
        self.assertNotEqual(first, second)
        self.assertTrue(second.endswith("Z-1.bak"))
        self.assertEqual(Path(first).read_bytes(), b"precious")

    def test_wrong_key_fails_and_leaves_nothing(self):
        with self.assertRaises(BackupError):
            backup_baseline(self.baseline, os.urandom(32), 1, now=FIXED_NOW)
        self.assertEqual(os.listdir(self.folder), ["data.baseline.json"])

    def test_sequence_mismatch_fails_and_leaves_nothing(self):
        with self.assertRaises(BackupError):
            backup_baseline(self.baseline, self.key, 2, now=FIXED_NOW)
        self.assertEqual(os.listdir(self.folder), ["data.baseline.json"])

    def test_missing_baseline_fails(self):
        with self.assertRaises(BackupError):
            backup_baseline(str(self.folder / "nope.json"), self.key, 1, now=FIXED_NOW)

    def test_oversized_baseline_fails(self):
        with mock.patch("fim.update.MAX_BASELINE_BYTES", 10):
            with self.assertRaises(BackupError) as caught:
                backup_baseline(self.baseline, self.key, 1, now=FIXED_NOW)
        self.assertIn("too large", str(caught.exception))
        self.assertEqual(os.listdir(self.folder), ["data.baseline.json"])


class UpdateCommandTests(CommandTestCase):
    def update(self, *extra, answer="update", interactive=True, key=None):
        argv = [
            "update", str(self.root), "--baseline", str(self.baseline),
            "--key-file", str(key or self.key), *extra,
        ]
        # An exception or a function is played back by side_effect;
        # a plain string is simply returned by the fake input().
        if isinstance(answer, BaseException) or callable(answer):
            fake_kwargs = {"side_effect": answer}
        else:
            fake_kwargs = {"return_value": answer}
        with (
            mock.patch("fim.cli._stdin_is_interactive", return_value=interactive),
            mock.patch("builtins.input", **fake_kwargs) as fake_input,
        ):
            code, out, err = self.run_main(*argv)
        return code, out, err, fake_input

    def backups(self):
        return sorted(self.vault.glob("data.baseline.json.*.bak"))

    def load(self, path):
        return load_baseline(str(path), load_key(str(self.key)))

    def test_accept_replaces_baseline_and_keeps_signed_backup(self):
        self.write("keep.txt", b"k")
        self.write("edit.txt", b"before")
        self.write("gone.txt", b"g")
        self.init()
        old_bytes = self.baseline.read_bytes()
        self.write("new.txt", b"n")
        self.write("edit.txt", b"after!")
        (self.root / "gone.txt").unlink()

        code, out, err, _ = self.update()
        self.assertEqual(code, 0, err)
        self.assertIn("Baseline updated: sequence 1 -> 2", out)
        self.assertEqual(self.cli("check")[0], 0)
        self.assertEqual(self.load(self.baseline)["sequence"], 2)

        (backup,) = self.backups()
        self.assertEqual(backup.read_bytes(), old_bytes)
        self.assertEqual(self.load(backup)["sequence"], 1)

    def test_review_screen_is_shown_before_the_prompt(self):
        self.write("a.txt", b"A")
        self.init()
        self.write("new.txt")
        shown_before_prompt = []

        def answer(prompt):
            # sys.stdout is the captured buffer, so this is what the person
            # would already have seen when the prompt appears.
            shown_before_prompt.append(sys.stdout.getvalue())
            return "no"

        _, _, _, fake_input = self.update(answer=answer)
        fake_input.assert_called_once()
        shown = shown_before_prompt[0]
        for expected in ("ADDED (1)", "+ new.txt", "REPLACE", "signature verified"):
            with self.subTest(expected):
                self.assertIn(expected, shown)

    def test_anything_but_the_exact_word_cancels(self):
        self.write("a.txt", b"A")
        self.init()
        before = self.baseline.read_bytes()
        self.write("new.txt")
        for answer in ("y", "yes", "", "UPDATE", "update now"):
            with self.subTest(answer=answer):
                code, out, _, _ = self.update(answer=answer)
                self.assertEqual(code, 1)
                self.assertIn("Cancelled", out)
                self.assertEqual(self.baseline.read_bytes(), before)
                self.assertEqual(self.backups(), [])

    def test_end_of_input_or_ctrl_c_cancels(self):
        self.write("a.txt", b"A")
        self.init()
        before = self.baseline.read_bytes()
        self.write("new.txt")
        for interruption in (EOFError(), KeyboardInterrupt()):
            with self.subTest(type(interruption).__name__):
                code, out, _, _ = self.update(answer=interruption)
                self.assertEqual(code, 1)
                self.assertIn("Cancelled", out)
                self.assertEqual(self.baseline.read_bytes(), before)
                self.assertEqual(self.backups(), [])

    def test_refuses_without_an_interactive_terminal(self):
        self.write("a.txt", b"A")
        self.init()
        before = self.baseline.read_bytes()
        self.write("new.txt")
        code, _, err, fake_input = self.update(interactive=False)
        self.assertEqual(code, 2)
        self.assertIn("interactive terminal", err)
        fake_input.assert_not_called()
        self.assertEqual(self.baseline.read_bytes(), before)
        self.assertEqual(self.backups(), [])

    def test_wrong_key_is_untrusted_and_nothing_is_prompted(self):
        self.write("a.txt")
        self.init()
        before = self.baseline.read_bytes()
        code, out, err, fake_input = self.update(key=self.make_key("other.key"))
        self.assertEqual(code, 2)
        self.assertIn("BASELINE UNTRUSTED", err)
        self.assertEqual(out, "")
        fake_input.assert_not_called()
        self.assertEqual(self.baseline.read_bytes(), before)
        self.assertEqual(self.backups(), [])

    def test_edited_baseline_is_refused(self):
        self.write("a.txt", b"abc")
        self.init()
        forged = self.baseline.read_bytes().replace(b'"size": 3', b'"size": 4')
        self.baseline.write_bytes(forged)
        code, out, err, fake_input = self.update()
        self.assertEqual(code, 2)
        self.assertIn("BASELINE UNTRUSTED", err)
        self.assertEqual(out, "")
        fake_input.assert_not_called()
        self.assertEqual(self.baseline.read_bytes(), forged)
        self.assertEqual(self.backups(), [])

    def test_no_differences_changes_nothing(self):
        self.write("a.txt")
        self.init()
        before = self.baseline.read_bytes()
        code, out, _, fake_input = self.update()
        self.assertEqual(code, 0)
        self.assertIn("No differences", out)
        fake_input.assert_not_called()
        self.assertEqual(self.baseline.read_bytes(), before)
        self.assertEqual(self.backups(), [])

    def test_unreadable_files_block_the_update(self):
        self.write("ok.txt")
        self.write("locked.txt")
        self.init()
        before = self.baseline.read_bytes()
        self.write("new.txt")

        def fake(path, *args, **kwargs):
            if os.path.basename(path) == "locked.txt":
                raise PermissionError("denied")
            return real_hash_file(path, *args, **kwargs)

        with mock.patch("fim.scanner.hash_file", side_effect=fake):
            code, _, err, fake_input = self.update()
        self.assertEqual(code, 2)
        self.assertIn("could not be checked", err)
        self.assertIn("locked.txt", err)
        fake_input.assert_not_called()
        self.assertEqual(self.baseline.read_bytes(), before)
        self.assertEqual(self.backups(), [])

    def test_key_inside_folder_is_refused(self):
        self.write("a.txt")
        self.init()
        inside = self.make_key("inside.key", folder=self.root)
        code, _, err, fake_input = self.update(key=inside)
        self.assertEqual(code, 2)
        self.assertIn("inside the monitored folder", err)
        fake_input.assert_not_called()

    def test_missing_baseline_is_an_error(self):
        code, out, err, fake_input = self.update()
        self.assertEqual(code, 2)
        self.assertIn("error:", err)
        self.assertNotIn("UNTRUSTED", err)
        self.assertEqual(out, "")
        fake_input.assert_not_called()

    def test_repeated_updates_keep_every_backup(self):
        self.write("a.txt", b"1")
        self.init()
        for content in (b"2", b"3"):
            self.write("a.txt", content)
            code, _, err, _ = self.update()
            self.assertEqual(code, 0, err)
        self.assertEqual(self.load(self.baseline)["sequence"], 3)
        backups = self.backups()
        self.assertEqual(len(backups), 2)
        self.assertEqual({self.load(b)["sequence"] for b in backups}, {1, 2})

    def test_saves_the_state_that_was_reviewed(self):
        self.write("a.txt", b"A")
        self.init()
        self.write("a.txt", b"B")  # the change the person reviews

        def change_during_prompt(prompt):
            self.write("a.txt", b"C")  # sneaks in after the review
            return "update"

        code, _, err, _ = self.update(answer=change_during_prompt)
        self.assertEqual(code, 0, err)
        # The baseline holds "B", what was approved, so "C" is still caught.
        code, out, _ = self.cli("check")
        self.assertEqual(code, 1)
        self.assertIn("~ a.txt", out)

    def test_leaves_monitored_folder_untouched(self):
        self.write("a.txt", b"A")
        self.write("sub/b.txt", b"B")
        self.init()
        self.write("new.txt")
        before = snapshot(self.root)
        code, _, err, _ = self.update()
        self.assertEqual(code, 0, err)
        self.assertEqual(snapshot(self.root), before)

    def test_key_option_is_rejected(self):
        code, _, _ = self.run_main_expecting_exit(
            "update", str(self.root), "--baseline", str(self.baseline),
            "--key", "ab" * 32,
        )
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
