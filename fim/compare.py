"""Compare a TRUSTED baseline with a fresh scan.

Pure logic: this module never touches the filesystem, so it cannot modify
anything and is easy to test. Callers must only pass a baseline that has
already passed signature verification.
"""

import os
from dataclasses import dataclass, field

from fim.scanner import ScanResult


class CompareError(Exception):
    """The comparison cannot be done reliably. The CLI maps this to exit 2.

    Messages are generic: file names are attacker-influenced and are only
    ever shown through the CLI's output sanitising.
    """


@dataclass(frozen=True)
class Change:
    path: str
    detail: str


@dataclass
class Comparison:
    added: list[str] = field(default_factory=list)
    modified: list[Change] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)
    not_checked: list[Change] = field(default_factory=list)
    unchanged: int = 0

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.modified or self.deleted)

    @property
    def is_clean(self) -> bool:
        # "Clean" means we looked at everything and found no difference.
        # Anything we could not check means we cannot honestly say clean.
        return not self.has_changes and not self.not_checked


def platform_is_case_insensitive() -> bool:
    # Windows file systems treat "A.txt" and "a.txt" as the same file.
    return os.name == "nt"


def _identity(text: str) -> str:
    return text


def _index(entries: dict, fold) -> dict:
    """Map folded path -> (original path, entry), refusing ambiguous names."""
    index = {}
    for path, entry in entries.items():
        key = fold(path)
        if key in index:
            # Two paths that differ only by case: we cannot know which one
            # a case-insensitive file system means, so we refuse to guess.
            raise CompareError(
                "two paths differ only by letter case, so they cannot be compared reliably"
            )
        index[key] = (path, entry)
    return index


def _is_covered(key: str, unchecked_keys: set) -> bool:
    """True if `key` or any parent folder of it was not checked.

    Compares whole path components, so "dir" covers "dir/x.txt" but NOT
    "dir2/x.txt" or "directory.txt".
    """
    parts = key.split("/")
    for end in range(1, len(parts) + 1):
        if "/".join(parts[:end]) in unchecked_keys:
            return True
    return False


def _describe_change(old: dict, new: dict) -> str | None:
    """Plain-English description of what changed, or None if identical."""
    if old == new:
        return None
    if old["type"] != new["type"]:
        return f"type changed from {old['type']} to {new['type']}"
    if old["type"] == "file":
        parts = []
        if old["sha256"] != new["sha256"]:
            parts.append("content changed")
        if old["size"] != new["size"]:
            parts.append(f"size changed from {old['size']} to {new['size']} bytes")
        return ", ".join(parts) or "file entry changed"
    return "link target changed"


def compare(baseline_files: dict, scan_result: ScanResult,
            case_insensitive: bool = False) -> Comparison:
    """Classify every path as added, modified, deleted, not checked or unchanged."""
    fold = str.casefold if case_insensitive else _identity
    old = _index(baseline_files, fold)
    new = _index(scan_result.entries, fold)
    unchecked_keys = {fold(path) for path in scan_result.not_checked}

    result = Comparison()

    for key, (path, entry) in new.items():
        if key not in old:
            result.added.append(path)
            continue
        detail = _describe_change(old[key][1], entry)
        if detail is None:
            result.unchanged += 1
        else:
            # Report the CURRENT spelling of the path, as found on disk.
            result.modified.append(Change(path, detail))

    for key, (path, _entry) in old.items():
        if key in new:
            continue
        # Missing from the scan because we could not look, NOT because it is
        # gone. Claiming "deleted" here would be a false alarm, and claiming
        # "unchanged" would be a dangerous false all-clear.
        if _is_covered(key, unchecked_keys):
            continue
        result.deleted.append(path)

    result.not_checked = [
        Change(path, reason) for path, reason in scan_result.not_checked.items()
    ]

    # Sorted so reports are identical from run to run.
    result.added.sort()
    result.deleted.sort()
    result.modified.sort(key=lambda change: change.path)
    result.not_checked.sort(key=lambda change: change.path)
    return result
