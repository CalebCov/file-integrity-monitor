"""Hash files with SHA-256 without ever loading a whole file into memory."""

import hashlib
import os

# Single source of truth for the algorithm name. The baseline file will
# record this string so a future version can tell which hash was used.
ALGORITHM = "sha256"

# 1 MiB: large enough to keep the number of read calls low, small enough
# that memory use stays flat even for multi-gigabyte files.
CHUNK_SIZE = 1024 * 1024


def hash_file(path: str | os.PathLike[str], chunk_size: int = CHUNK_SIZE) -> tuple[str, int]:
    """Return (hex_digest, size_in_bytes) for the file at `path`.

    Errors such as PermissionError or FileNotFoundError are deliberately NOT
    caught here. The scanner decides what an unreadable file means (it must
    be reported as "not checked", never silently treated as unchanged).

    This follows symlinks if given one, so the scanner must never pass it a
    symlink path (that rule is enforced in the scanner, commit 3).
    """
    # read(0) returns b"" immediately and read(-1) loads the entire file.
    # The first would silently hash nothing, the second would break the
    # "never load whole files" rule, so both are rejected up front.
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")

    digest = hashlib.new(ALGORITHM)
    size = 0

    # "rb" = read-only, binary. Read-only guarantees we can never modify a
    # monitored file. Binary stops Windows from translating line endings,
    # which would make the same file hash differently on different systems.
    with open(path, "rb") as handle:
        # read() returns b"" at end of file, which ends the loop.
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
            # Count the bytes we actually hashed instead of asking the OS
            # for the size separately. If the file changes mid-read, the
            # recorded size still matches the recorded hash.
            size += len(chunk)

    return digest.hexdigest(), size
