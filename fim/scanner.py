"""Walk a monitored folder and describe what is in it.

Strictly read-only: files are opened only through hash_file (read mode).
The scanner never writes, renames or deletes anything in the folder.
"""

import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import PurePosixPath, PureWindowsPath

from fim.hashing import hash_file


class ScanError(Exception):
    """The scan cannot give a trustworthy answer (for example, the folder is
    missing). The CLI will map this to exit code 2."""


@dataclass
class ScanResult:
    # relative path -> {"type": "file", "sha256": ..., "size": ...}
    #               or {"type": "symlink" | "junction", "target": ...}
    entries: dict[str, dict] = field(default_factory=dict)
    # relative path -> short reason. A key may be a FOLDER we could not list;
    # then everything beneath it is also unchecked (compare.py applies this).
    not_checked: dict[str, str] = field(default_factory=dict)


def is_safe_relative_path(rel) -> bool:
    """True only for plain relative paths with forward slashes.

    Rejects anything that could point outside the monitored root on ANY
    platform: absolute paths, drive letters, UNC shares, "..", backslashes.
    Baseline paths are only compared as text, never opened, so this is
    defence in depth: it keeps a hostile baseline from ever being trusted
    to name something outside the root.
    """
    if not isinstance(rel, str) or not rel:
        return False
    # Backslash is a separator on Windows, so "..\\x" would escape there.
    if "\x00" in rel or "\\" in rel:
        return False
    # Check both path flavours: a path safe on Linux can be absolute or
    # drive-relative on Windows ("C:x", "//server/share").
    if PurePosixPath(rel).is_absolute():
        return False
    windows = PureWindowsPath(rel)
    if windows.drive or windows.root:
        return False
    # Empty segments ("a//b", "a/"), "." and ".." are never legitimate here.
    # Names merely containing dots, like "..hidden", are fine.
    return all(part not in ("", ".", "..") for part in rel.split("/"))


def _normalise(path) -> str:
    # realpath resolves "..", symlinked parents and (on Windows) short names.
    # normcase lowercases on Windows so exclusions match case-insensitively.
    return os.path.normcase(os.path.realpath(path))


def _is_junction(entry: os.DirEntry) -> bool:
    # DirEntry.is_junction() was added in Python 3.12 and only matters on
    # Windows. Guarding with os.name keeps other platforms out of it.
    return os.name == "nt" and entry.is_junction()


def scan(root, exclude: Iterable = ()) -> ScanResult:
    """Describe every file under `root`.

    `exclude` holds files to skip: the baseline, key, state file, logs and
    reports, so the tool never reports on its own files.
    """
    # Resolve the root once so every path below is built from one spelling.
    real_root = os.path.realpath(root)
    if not os.path.isdir(real_root):
        raise ScanError("the monitored path does not exist or is not a folder")

    excluded = {_normalise(path) for path in exclude}
    result = ScanResult()

    # Explicit stack instead of recursion: very deep folder trees cannot hit
    # Python's recursion limit. Each item is (absolute folder, relative folder).
    pending = [(real_root, "")]
    while pending:
        abs_dir, rel_dir = pending.pop()

        try:
            with os.scandir(abs_dir) as iterator:
                # Sorted so results never depend on filesystem order.
                children = sorted(iterator, key=lambda child: child.name)
        except OSError as exc:
            if not rel_dir:
                # An unlistable root would look like "everything deleted".
                raise ScanError(
                    f"cannot list the monitored folder ({type(exc).__name__})"
                ) from exc
            result.not_checked[rel_dir] = f"directory not listed: {type(exc).__name__}"
            continue

        for child in children:
            # Build relative paths by hand so they always use forward slashes.
            rel = f"{rel_dir}/{child.name}" if rel_dir else child.name

            if os.path.normcase(child.path) in excluded:
                continue

            if not is_safe_relative_path(rel):
                result.not_checked[rel] = "unsupported file name"
                continue

            try:
                # Order matters: a symlink to a folder also answers True to
                # is_dir(), so links must be handled before folders.
                if child.is_symlink() or _is_junction(child):
                    kind = "symlink" if child.is_symlink() else "junction"
                    result.entries[rel] = {
                        "type": kind,
                        "target": os.readlink(child.path),
                    }
                elif child.is_dir(follow_symlinks=False):
                    pending.append((child.path, rel))
                elif child.is_file(follow_symlinks=False):
                    sha256, size = hash_file(child.path)
                    result.entries[rel] = {"type": "file", "sha256": sha256, "size": size}
                else:
                    # FIFOs, sockets, devices: opening a FIFO can block forever.
                    result.not_checked[rel] = "not a regular file"
            except OSError as exc:
                # Only the exception's class name is kept. Its message holds
                # the full path, which would leak into reports.
                result.not_checked[rel] = f"cannot read: {type(exc).__name__}"

    # Sorted output keeps baselines and reports identical between runs.
    result.entries = dict(sorted(result.entries.items()))
    result.not_checked = dict(sorted(result.not_checked.items()))
    return result
