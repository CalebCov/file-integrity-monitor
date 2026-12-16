"""The attack this tool exists to stop, as tests.

Scenario: an attacker who can write to the monitored folder edits a file and
then rewrites the baseline so it matches. Against an unsigned baseline that
goes unnoticed. Against the HMAC-signed baseline it cannot succeed without
the key.
"""

import json
import os
import tempfile
import unittest
from pathlib import Path

from fim.baseline import build_baseline
from fim.compare import compare
from fim.keys import load_key
from fim.scanner import scan
from fim.signing import save_baseline
from tests.test_cli_commands import CommandTestCase

ORIGINAL = b"pay: 1000"
TAMPERED = b"pay: 9999"


class AttackOnUnsignedBaselineTests(unittest.TestCase):
    """A hash-list tool with no signature. naive_check models it honestly:
    it uses this project's scanner and compare engine, but trusts whatever
    baseline file it finds."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.root = base / "monitored"
        self.root.mkdir()
        self.baseline = base / "plain.baseline.json"
        (self.root / "payroll.txt").write_bytes(ORIGINAL)
        (self.root / "notes.txt").write_bytes(b"hello")
        self.write_unsigned_baseline()

    def write_unsigned_baseline(self):
        body = build_baseline(scan(self.root).entries, sequence=1)
        self.baseline.write_text(json.dumps(body), encoding="utf-8")

    def naive_check(self):
        files = json.loads(self.baseline.read_text(encoding="utf-8"))["files"]
        return compare(files, scan(self.root))

    def test_control_editing_a_file_alone_is_caught(self):
        (self.root / "payroll.txt").write_bytes(TAMPERED)
        comparison = self.naive_check()
        self.assertEqual([c.path for c in comparison.modified], ["payroll.txt"])

    def test_editing_the_file_and_the_baseline_together_goes_undetected(self):
        (self.root / "payroll.txt").write_bytes(TAMPERED)
        self.write_unsigned_baseline()  # the attacker covers their tracks
        # The edit really happened, so a clean result below is a missed attack.
        self.assertEqual((self.root / "payroll.txt").read_bytes(), TAMPERED)
        self.assertTrue(self.naive_check().is_clean)


class AttackOnSignedBaselineTests(CommandTestCase):
    def setUp(self):
        super().setUp()
        self.write("payroll.txt", ORIGINAL)
        self.write("notes.txt", b"hello")
        self.init()
        self.original = self.baseline.read_bytes()

    def attacker_edits_file(self) -> dict:
        """Edit a file, then build the baseline body that matches the new state."""
        self.write("payroll.txt", TAMPERED)
        return build_baseline(scan(self.root).entries, sequence=1)

    def test_control_editing_a_file_alone_is_caught(self):
        self.write("payroll.txt", TAMPERED)
        code, out, _ = self.cli("check")
        self.assertEqual(code, 1)
        self.assertIn("~ payroll.txt", out)

    def test_forged_baselines_without_the_key_are_all_rejected(self):
        forged = self.attacker_edits_file()
        self.assertEqual((self.root / "payroll.txt").read_bytes(), TAMPERED)
        old_signature = json.loads(self.original)["hmac"]

        def envelope(signature: str) -> bytes:
            return json.dumps({"baseline": forged, "hmac": signature}).encode()

        def reuse_old_signature():
            self.baseline.write_bytes(envelope(old_signature))

        def invent_signature():
            self.baseline.write_bytes(envelope("ab" * 32))

        def sign_with_attackers_key():
            save_baseline(str(self.baseline), os.urandom(32), forged)

        def strip_signature():
            self.baseline.write_bytes(json.dumps(forged).encode())

        # (label, how the attacker writes the forgery, expect the standard notice)
        attacks = [
            ("reuse the old signature", reuse_old_signature, True),
            ("invent a signature", invent_signature, True),
            ("sign with the attacker's own key", sign_with_attackers_key, True),
            ("strip the signature", strip_signature, False),
        ]
        for label, write_forgery, expects_notice in attacks:
            with self.subTest(label):
                write_forgery()
                code, out, err = self.cli("check")
                self.assertEqual(code, 2)
                self.assertEqual(out, "")  # no file results at all
                self.assertNotIn("CLEAN", err)
                if expects_notice:
                    self.assertIn("BASELINE UNTRUSTED", err)

    def test_limit_an_attacker_who_has_the_key_wins(self):
        # The documented boundary: the tool cannot stop someone who holds the
        # signing key. Keep the key off the monitored machine.
        forged = self.attacker_edits_file()
        save_baseline(str(self.baseline), load_key(str(self.key)), forged)
        code, out, _ = self.cli("check")
        self.assertEqual(code, 0)
        self.assertIn("Result: CLEAN", out)


if __name__ == "__main__":
    unittest.main()
