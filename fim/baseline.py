"""Baseline format v1: build, serialise, parse strictly, validate, write atomically.

A baseline file is UNTRUSTED INPUT until its HMAC is verified (signing.py).
Everything here is written on that assumption.
"""

import contextlib
import copy
import json
import os
import re
import tempfile
from datetime import datetime, timezone

from fim.hashing import ALGORITHM
from fim.scanner import is_safe_relative_path

FORMAT_VERSION = 1

# Real baselines are a few MB. A hard cap stops a hostile file from
# exhausting memory before its signature has even been checked.
MAX_BASELINE_BYTES = 256 * 1024 * 1024

_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
# [0-9], not \d: in Python \d also matches non-Western digits.
_TIME_PATTERN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")

_BODY_KEYS = frozenset({"format_version", "algorithm", "created", "sequence", "files"})
_FILE_KEYS = frozenset({"type", "sha256", "size"})
_LINK_KEYS = frozenset({"type", "target"})


class BaselineError(Exception):
    """The baseline is malformed or cannot be read. The CLI maps this to exit 2.

    Messages are deliberately generic: they never echo file contents, which
    an attacker controls and could use to spoof terminal output.
    """


def _is_int(value) -> bool:
    # bool is a subclass of int in Python (True == 1), so isinstance() would
    # wrongly accept True/False. An exact type check does not.
    return type(value) is int


def validate_baseline_body(body) -> None:
    """Raise BaselineError unless `body` is exactly a valid v1 baseline body."""
    if not isinstance(body, dict) or set(body) != _BODY_KEYS:
        raise BaselineError("baseline structure is not recognised")
    if not _is_int(body["format_version"]) or body["format_version"] != FORMAT_VERSION:
        raise BaselineError("unsupported baseline format version")
    if body["algorithm"] != ALGORITHM:
        raise BaselineError("unsupported hash algorithm")

    created = body["created"]
    if not isinstance(created, str) or not _TIME_PATTERN.fullmatch(created):
        raise BaselineError("baseline creation time is malformed")
    try:
        datetime.strptime(created, _TIME_FORMAT)  # catches "month 13", "hour 25"
    except ValueError as exc:
        raise BaselineError("baseline creation time is malformed") from exc

    if not _is_int(body["sequence"]) or body["sequence"] < 1:
        raise BaselineError("baseline sequence number is invalid")

    files = body["files"]
    if not isinstance(files, dict):
        raise BaselineError("baseline file list is malformed")
    for path, entry in files.items():
        if not is_safe_relative_path(path):
            raise BaselineError("baseline contains an unsafe path")
        _validate_entry(entry)


def _validate_entry(entry) -> None:
    if not isinstance(entry, dict):
        raise BaselineError("baseline contains a malformed entry")
    kind = entry.get("type")
    if kind == "file":
        valid = (
            set(entry) == _FILE_KEYS
            and isinstance(entry["sha256"], str)
            and _SHA256_PATTERN.fullmatch(entry["sha256"]) is not None
            and _is_int(entry["size"])
            and entry["size"] >= 0
        )
    elif kind in ("symlink", "junction"):
        valid = set(entry) == _LINK_KEYS and isinstance(entry["target"], str)
    else:
        valid = False
    if not valid:
        raise BaselineError("baseline contains a malformed entry")


def build_baseline(entries: dict, sequence: int, created: datetime | None = None) -> dict:
    """Build a baseline body from scanner entries.

    `created` is injectable so tests are deterministic. It must be
    timezone-aware: a naive time would silently mean "local time".
    """
    if created is None:
        created = datetime.now(timezone.utc)
    if created.tzinfo is None:
        raise ValueError("created must be timezone-aware")
    body = {
        "format_version": FORMAT_VERSION,
        "algorithm": ALGORITHM,
        "created": created.astimezone(timezone.utc).strftime(_TIME_FORMAT),
        "sequence": sequence,
        # Deep copy so later changes to the caller's dict cannot alter a
        # baseline that is about to be signed.
        "files": copy.deepcopy(entries),
    }
    # Never produce something we would refuse to load.
    validate_baseline_body(body)
    return body


def canonical_bytes(obj) -> bytes:
    """The exact bytes that get signed: sorted keys, fixed separators.

    ensure_ascii=True writes every non-ASCII character as a \\uXXXX escape,
    so the output is pure ASCII (valid UTF-8) and cannot fail on odd file
    names or differ by Unicode normalisation. allow_nan=False refuses
    NaN/Infinity, which have no valid JSON form.
    """
    try:
        text = json.dumps(
            obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError, RecursionError) as exc:
        raise BaselineError("baseline cannot be serialised") from exc
    return text.encode("utf-8")


def to_file_bytes(obj) -> bytes:
    """Human-readable form for the file on disk. Signatures are checked on the
    canonical form of the PARSED data, so whitespace here cannot matter."""
    try:
        text = json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise BaselineError("baseline cannot be serialised") from exc
    return (text + "\n").encode("utf-8")


def _reject_duplicate_keys(pairs):
    # json.loads silently keeps the LAST duplicate. An attacker can exploit
    # that to make a parser and a human disagree about a file's contents.
    result = {}
    for key, value in pairs:
        if key in result:
            raise BaselineError("baseline JSON contains a duplicate key")
        result[key] = value
    return result


def _reject_constant(_name):
    raise BaselineError("baseline JSON contains a non-finite number")


def _reject_float(_text):
    # The format has no fractional numbers, so any float is a red flag.
    raise BaselineError("baseline JSON contains a floating-point number")


def parse_json_strict(data: bytes):
    """Parse untrusted bytes as JSON, rejecting everything the format forbids."""
    try:
        text = data.decode("utf-8")  # strict: invalid UTF-8 raises
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
            parse_float=_reject_float,
        )
    except BaselineError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        # ValueError covers JSONDecodeError, a BOM, and over-long integers.
        raise BaselineError("baseline is not valid JSON") from exc


def read_limited(path, limit: int = MAX_BASELINE_BYTES) -> bytes:
    """Read a baseline file, refusing anything larger than `limit` bytes."""
    try:
        with open(path, "rb") as handle:
            # Read one byte past the limit: if we get it, the file is too big.
            # Cheaper and race-free compared with a separate stat() call.
            data = handle.read(limit + 1)
    except OSError as exc:
        raise BaselineError(f"cannot read baseline file ({type(exc).__name__})") from exc
    if len(data) > limit:
        raise BaselineError("baseline file is too large")
    return data


def write_atomic(path, data: bytes) -> None:
    """Replace `path` with `data` so readers never see a half-written file.

    The temp file lives in the SAME folder because a rename is only atomic
    within one filesystem. If anything fails, the old file is untouched and
    the temp file is removed.
    """
    directory = os.path.dirname(os.path.abspath(path))
    fd, temp_path = tempfile.mkstemp(dir=directory, prefix=".fim-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            # Push the bytes to disk BEFORE the swap, so a crash cannot leave
            # the new name pointing at empty or partial data.
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
    except BaseException:
        # BaseException so Ctrl+C also cleans up. Cleanup errors must not
        # hide the original error.
        with contextlib.suppress(OSError):
            os.unlink(temp_path)
        raise
