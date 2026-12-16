"""Sign baselines with HMAC-SHA256 and verify them before trusting anything.

HMAC is a fingerprint that can only be produced, or checked, by someone who
holds the secret key. An attacker who edits a file AND rewrites the baseline
to match cannot recompute the fingerprint without the key.

Trust order (never reorder this):
  1. parse the JSON strictly (this only locates the fields),
  2. check the envelope shape,
  3. verify the HMAC with a constant-time comparison,
  4. ONLY THEN validate and use the baseline's contents.
"""

import hmac
import re

from fim.baseline import (
    BaselineError,
    canonical_bytes,
    parse_json_strict,
    read_limited,
    to_file_bytes,
    validate_baseline_body,
    write_atomic,
)
from fim.keys import KEY_BYTES

# Domain separation: the same key will also sign other file types in later
# commits. A fixed label per purpose stops a signature made for one purpose
# from being accepted as another.
PURPOSE_BASELINE = b"fim-baseline-v1\n"

_ENVELOPE_KEYS = frozenset({"baseline", "hmac"})
# Lowercase only: we always write lowercase, so anything else is not ours.
_HMAC_PATTERN = re.compile(r"[0-9a-f]{64}")

UNTRUSTED_MESSAGE = "baseline untrusted"


class UntrustedBaselineError(BaselineError):
    """The baseline's signature did not verify (or the file is not a valid
    envelope). Deliberately one generic message for every cause, so the error
    reveals nothing about which check failed."""


def _mac(key: bytes, purpose: bytes, data: bytes) -> bytes:
    # HMAC accepts keys of any length, including empty, which would silently
    # weaken security. Refuse anything that is not exactly our key size.
    if len(key) != KEY_BYTES:
        raise ValueError("key must be exactly 32 bytes")
    # The algorithm is fixed here in code. It is never read from the file,
    # so an attacker cannot downgrade it by editing the baseline.
    return hmac.digest(key, purpose + data, "sha256")


def sign_body(key: bytes, body: dict) -> str:
    """Return the signature for `body` as 64 lowercase hex characters."""
    return _mac(key, PURPOSE_BASELINE, canonical_bytes(body)).hex()


def make_envelope(key: bytes, body: dict) -> dict:
    # Never sign something we would refuse to load.
    validate_baseline_body(body)
    return {"baseline": body, "hmac": sign_body(key, body)}


def envelope_bytes(key: bytes, body: dict) -> bytes:
    return to_file_bytes(make_envelope(key, body))


def verify_envelope(key: bytes, data: bytes) -> dict:
    """Return the baseline body ONLY if its signature verifies.

    Raises UntrustedBaselineError for any signature or envelope problem, and
    BaselineError if the signature is genuine but the content is invalid.
    """
    untrusted = UntrustedBaselineError(UNTRUSTED_MESSAGE)

    try:
        envelope = parse_json_strict(data)
    except BaselineError as exc:
        raise untrusted from exc

    # Anything outside "baseline" is NOT covered by the signature, so no
    # extra fields are allowed.
    if not isinstance(envelope, dict) or set(envelope) != _ENVELOPE_KEYS:
        raise untrusted

    claimed = envelope["hmac"]
    if not isinstance(claimed, str) or not _HMAC_PATTERN.fullmatch(claimed):
        raise untrusted

    body = envelope["baseline"]
    try:
        message = canonical_bytes(body)
    except BaselineError as exc:
        raise untrusted from exc

    expected = _mac(key, PURPOSE_BASELINE, message)
    # compare_digest takes the same time wherever the values differ; "==" can
    # return sooner on an early mismatch and leak how much matched.
    if not hmac.compare_digest(expected, bytes.fromhex(claimed)):
        raise untrusted

    # Only now, with authenticity proven, do we look at the contents.
    validate_baseline_body(body)
    return body


def load_baseline(path, key: bytes) -> dict:
    """Read, verify and return a baseline. A missing or unreadable file raises
    a plain BaselineError (an error, not an untrusted baseline)."""
    return verify_envelope(key, read_limited(path))


def save_baseline(path, key: bytes, body: dict) -> None:
    """Sign `body` and write it atomically. Overwrite protection is the
    caller's job (the CLI), not this function's."""
    write_atomic(path, envelope_bytes(key, body))
