"""Back up the current baseline before the update command replaces it.

The backup is a byte-for-byte copy made with exclusive creation, so an
earlier backup can never be overwritten, and it is re-verified with the key
before the caller is allowed to continue.
"""

import contextlib
import os
from datetime import datetime, timezone

from fim.baseline import MAX_BASELINE_BYTES, BaselineError
from fim.signing import load_baseline

# Two updates in the same second get "-1", "-2"... after the timestamp.
MAX_NAME_ATTEMPTS = 100


class BackupError(Exception):
    """The backup was not made or did not verify. The baseline was NOT replaced."""


def backup_name(baseline_path, now: datetime, attempt: int = 0) -> str:
    # UTC keeps names sortable and identical on every machine.
    stamp = now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    suffix = f"-{attempt}" if attempt else ""
    return f"{os.fspath(baseline_path)}.{stamp}{suffix}.bak"


def _read_limited(path) -> bytes:
    # Same size cap as the baseline parser: never read an unbounded file.
    with open(path, "rb") as handle:
        data = handle.read(MAX_BASELINE_BYTES + 1)
    if len(data) > MAX_BASELINE_BYTES:
        raise BackupError("the baseline is too large to back up")
    return data


def _discard(path: str) -> None:
    with contextlib.suppress(OSError):
        os.remove(path)


def _create_new_file(path: str, data: bytes) -> None:
    created = False
    try:
        # Mode "xb" fails if the file exists: a backup must never replace another.
        with open(path, "xb") as handle:
            created = True
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        # Remove a half-written file, but only one this call created.
        if created:
            _discard(path)
        raise


def _verify_backup(path: str, key: bytes, expected_sequence: int) -> str:
    # Trust nothing: the file may have been swapped between our verification
    # and our copy, so the copy must verify on its own, with the same sequence.
    try:
        copy = load_baseline(path, key)
    except (BaselineError, OSError) as exc:
        _discard(path)
        raise BackupError("the backup did not verify with the key") from exc
    if copy["sequence"] != expected_sequence:
        _discard(path)
        raise BackupError("the baseline changed while it was being backed up")
    return path


def backup_baseline(baseline_path, key: bytes, expected_sequence: int, now=None) -> str:
    """Copy the baseline file beside itself and return the backup's path."""
    now = now or datetime.now(timezone.utc)
    try:
        data = _read_limited(baseline_path)
    except OSError as exc:
        raise BackupError(
            f"cannot read the baseline to back it up ({type(exc).__name__})"
        ) from exc

    for attempt in range(MAX_NAME_ATTEMPTS):
        candidate = backup_name(baseline_path, now, attempt)
        try:
            _create_new_file(candidate, data)
        except FileExistsError:
            continue  # name taken, try the next suffix
        except OSError as exc:
            raise BackupError(f"cannot write the backup ({type(exc).__name__})") from exc
        return _verify_backup(candidate, key, expected_sequence)
    raise BackupError("could not find an unused backup name")
