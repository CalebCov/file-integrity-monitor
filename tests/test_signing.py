"""Tests for fim.signing, including the attack this project exists to stop."""

import hashlib
import hmac
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from fim.baseline import BaselineError, build_baseline, canonical_bytes
from fim.signing import (
    UNTRUSTED_MESSAGE,
    UntrustedBaselineError,
    envelope_bytes,
    load_baseline,
    make_envelope,
    save_baseline,
    sign_body,
    verify_envelope,
)

KEY = bytes(range(32))           # made-up test keys; never used anywhere real
OTHER_KEY = bytes(range(32, 64))
FIXED_TIME = datetime(2026, 12, 15, 18, 4, 5, tzinfo=timezone.utc)
ENTRIES = {
    "a.txt": {"type": "file", "sha256": "a" * 64, "size": 3},
    "dir/link": {"type": "symlink", "target": "a.txt"},
}


def good_body(sequence: int = 1) -> dict:
    return build_baseline(ENTRIES, sequence, FIXED_TIME)


def good_bytes() -> bytes:
    return envelope_bytes(KEY, good_body())


def tampered(mutate) -> bytes:
    """Take a genuine signed file, change it WITHOUT re-signing, return bytes."""
    envelope = json.loads(good_bytes())
    mutate(envelope)
    return json.dumps(envelope).encode("utf-8")


class SignBodyTests(unittest.TestCase):
    def test_signature_matches_independent_hmac_computation(self):
        # Recompute with a different code path (hmac.new + hashlib) to prove
        # the formula is exactly: HMAC-SHA256(key, label + canonical bytes).
        body = good_body()
        expected = hmac.new(
            KEY, b"fim-baseline-v1\n" + canonical_bytes(body), hashlib.sha256
        ).hexdigest()
        self.assertEqual(sign_body(KEY, body), expected)

    def test_signature_is_deterministic_lowercase_hex(self):
        first, second = sign_body(KEY, good_body()), sign_body(KEY, good_body())
        self.assertEqual(first, second)
        self.assertRegex(first, r"\A[0-9a-f]{64}\Z")

    def test_different_keys_give_different_signatures(self):
        self.assertNotEqual(sign_body(KEY, good_body()), sign_body(OTHER_KEY, good_body()))

    def test_unlabelled_mac_is_rejected(self):
        # Domain separation: a plain HMAC without our purpose label must fail.
        body = good_body()
        plain = hmac.new(KEY, canonical_bytes(body), hashlib.sha256).hexdigest()
        data = json.dumps({"baseline": body, "hmac": plain}).encode("utf-8")
        with self.assertRaises(UntrustedBaselineError):
            verify_envelope(KEY, data)

    def test_key_must_be_32_bytes(self):
        for bad_key in (b"", b"short", bytes(31), bytes(33)):
            with self.subTest(length=len(bad_key)):
                with self.assertRaises(ValueError):
                    sign_body(bad_key, good_body())
                with self.assertRaises(ValueError):
                    verify_envelope(bad_key, good_bytes())


class VerifyTests(unittest.TestCase):
    def test_round_trip(self):
        self.assertEqual(verify_envelope(KEY, good_bytes()), good_body())

    def test_wrong_key_is_untrusted(self):
        with self.assertRaises(UntrustedBaselineError):
            verify_envelope(OTHER_KEY, good_bytes())

    def test_baseline_forged_with_attackers_own_key_is_untrusted(self):
        # The attacker builds a perfect baseline for their modified files and
        # signs it with a key they invented. The real key rejects it.
        evil_entries = {"a.txt": {"type": "file", "sha256": "b" * 64, "size": 3}}
        evil = envelope_bytes(OTHER_KEY, build_baseline(evil_entries, 1, FIXED_TIME))
        with self.assertRaises(UntrustedBaselineError):
            verify_envelope(KEY, evil)

    def test_every_content_edit_is_untrusted(self):
        def rename_path(e):
            files = e["baseline"]["files"]
            files["b.txt"] = files.pop("a.txt")

        edits = {
            "change a file hash": lambda e: e["baseline"]["files"]["a.txt"].update(sha256="b" * 64),
            "change a size": lambda e: e["baseline"]["files"]["a.txt"].update(size=4),
            "add a file": lambda e: e["baseline"]["files"].update(
                {"evil.txt": {"type": "file", "sha256": "c" * 64, "size": 1}}
            ),
            "remove a file": lambda e: e["baseline"]["files"].pop("a.txt"),
            "rename a path": rename_path,
            "change a link target": lambda e: e["baseline"]["files"]["dir/link"].update(target="x"),
            "change the sequence": lambda e: e["baseline"].update(sequence=2),
            "change the time": lambda e: e["baseline"].update(created="2026-12-16T00:00:00Z"),
            "change the algorithm": lambda e: e["baseline"].update(algorithm="md5"),
            "swap in a different body": lambda e: e.update(
                baseline=build_baseline({}, 1, FIXED_TIME)
            ),
        }
        for label, mutate in edits.items():
            with self.subTest(label):
                with self.assertRaises(UntrustedBaselineError):
                    verify_envelope(KEY, tampered(mutate))

    def test_malformed_envelopes_are_untrusted(self):
        body = good_body()
        signature = sign_body(KEY, body)
        envelope = {"baseline": body, "hmac": signature}
        duplicate_hmac = (
            '{"baseline":' + json.dumps(body)
            + f',"hmac":"{signature}","hmac":"{signature}"}}'
        ).encode("utf-8")
        cases = {
            "empty": b"",
            "not json": b"hello",
            "a list": b"[]",
            "null": b"null",
            "missing hmac": json.dumps({"baseline": body}).encode(),
            "missing baseline": json.dumps({"hmac": signature}).encode(),
            "extra top-level key": json.dumps({**envelope, "note": 1}).encode(),
            "hmac is an int": json.dumps({**envelope, "hmac": 5}).encode(),
            "hmac is null": json.dumps({**envelope, "hmac": None}).encode(),
            "hmac uppercase": json.dumps({**envelope, "hmac": signature.upper()}).encode(),
            "hmac too short": json.dumps({**envelope, "hmac": signature[:-2]}).encode(),
            "hmac with newline": json.dumps({**envelope, "hmac": signature + "\n"}).encode(),
            "hmac all zeros": json.dumps({**envelope, "hmac": "0" * 64}).encode(),
            "duplicate hmac key": duplicate_hmac,
            "byte order mark": b"\xef\xbb\xbf" + good_bytes(),
            "invalid utf-8": good_bytes() + b"\xff",
            "trailing garbage": good_bytes() + b"garbage",
        }
        for label, data in cases.items():
            with self.subTest(label):
                with self.assertRaises(UntrustedBaselineError):
                    verify_envelope(KEY, data)

    def test_formatting_changes_do_not_break_the_signature(self):
        # The signature covers the parsed content in canonical form, so
        # harmless reformatting (Windows line endings, minified JSON,
        # different key order) must still verify.
        genuine = good_bytes()
        parsed = json.loads(genuine)
        variants = {
            "CRLF line endings": genuine.replace(b"\n", b"\r\n"),
            "minified": json.dumps(parsed, separators=(",", ":")).encode(),
            "reversed key order": json.dumps(dict(reversed(list(parsed.items())))).encode(),
        }
        for label, data in variants.items():
            with self.subTest(label):
                self.assertEqual(verify_envelope(KEY, data), good_body())

    def test_verification_happens_before_validation(self):
        invalid = good_body()
        invalid["sequence"] = "x"  # not a valid sequence number

        # Genuinely signed but invalid: a plain BaselineError, not "untrusted".
        signed = json.dumps({"baseline": invalid, "hmac": sign_body(KEY, invalid)}).encode()
        with self.assertRaises(BaselineError) as caught:
            verify_envelope(KEY, signed)
        self.assertNotIsInstance(caught.exception, UntrustedBaselineError)

        # Invalid AND unsigned: must be "untrusted", and the validator must
        # never have looked at the content at all.
        unsigned = json.dumps({"baseline": invalid, "hmac": "0" * 64}).encode()
        with mock.patch("fim.signing.validate_baseline_body") as validator:
            with self.assertRaises(UntrustedBaselineError):
                verify_envelope(KEY, unsigned)
        validator.assert_not_called()

    def test_uses_constant_time_comparison(self):
        real = hmac.compare_digest
        with mock.patch("fim.signing.hmac.compare_digest", wraps=real) as spy:
            verify_envelope(KEY, good_bytes())
        spy.assert_called_once()

    def test_every_failure_gives_the_same_message(self):
        # "Report nothing else": the error must not reveal which check failed.
        attempts = [
            (OTHER_KEY, good_bytes()),                                    # wrong key
            (KEY, tampered(lambda e: e["baseline"].update(sequence=9))),  # edited
            (KEY, b"hello"),                                              # not JSON
            (KEY, json.dumps({"hmac": "0" * 64}).encode()),               # malformed
        ]
        messages = set()
        for key, data in attempts:
            with self.assertRaises(UntrustedBaselineError) as caught:
                verify_envelope(key, data)
            messages.add(str(caught.exception))
        self.assertEqual(messages, {UNTRUSTED_MESSAGE})

    def test_key_is_never_stored_in_the_file(self):
        data = good_bytes()
        self.assertNotIn(KEY, data)
        self.assertNotIn(KEY.hex().encode("ascii"), data)

    def test_old_validly_signed_baseline_still_verifies_known_limitation(self):
        # A signature proves WHO made a baseline, not that it is the LATEST.
        # An attacker who swaps in an older genuine baseline passes this check.
        # Commit 14 adds the rollback guard (a signed sequence state file).
        old = envelope_bytes(KEY, good_body(sequence=1))
        envelope_bytes(KEY, good_body(sequence=2))  # the "current" one exists too
        self.assertEqual(verify_envelope(KEY, old)["sequence"], 1)

    def test_make_envelope_refuses_invalid_body(self):
        invalid = good_body()
        invalid["sequence"] = 0
        with self.assertRaises(BaselineError):
            make_envelope(KEY, invalid)


class FileTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "test.baseline.json"

    def test_save_and_load_round_trip(self):
        save_baseline(self.path, KEY, good_body())
        self.assertEqual(load_baseline(self.path, KEY), good_body())
        on_disk = json.loads(self.path.read_bytes())
        self.assertEqual(set(on_disk), {"baseline", "hmac"})
        self.assertTrue(self.path.read_bytes().isascii())

    def test_tampered_file_on_disk_is_untrusted(self):
        save_baseline(self.path, KEY, good_body())
        genuine = self.path.read_bytes()
        forged = genuine.replace(b'"' + b"a" * 64 + b'"', b'"' + b"b" * 64 + b'"')
        self.assertNotEqual(forged, genuine)  # the edit really happened
        self.path.write_bytes(forged)
        with self.assertRaises(UntrustedBaselineError):
            load_baseline(self.path, KEY)

    def test_wrong_key_on_disk_is_untrusted(self):
        save_baseline(self.path, KEY, good_body())
        with self.assertRaises(UntrustedBaselineError):
            load_baseline(self.path, OTHER_KEY)

    def test_missing_file_is_an_error_not_untrusted(self):
        with self.assertRaises(BaselineError) as caught:
            load_baseline(self.path, KEY)
        self.assertNotIsInstance(caught.exception, UntrustedBaselineError)

    def test_save_refuses_invalid_body_and_writes_nothing(self):
        invalid = good_body()
        invalid["sequence"] = 0
        with self.assertRaises(BaselineError):
            save_baseline(self.path, KEY, invalid)
        self.assertFalse(self.path.exists())


if __name__ == "__main__":
    unittest.main()
