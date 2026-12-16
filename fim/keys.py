"""Signing-key handling.

The key is 32 random bytes stored as 64 hex characters. It may come from a
key file or an environment variable, NEVER from a command-line argument
(arguments leak into shell history and process lists).

Rules for this module: never print, log or return the key inside an error
message, and never write it anywhere except the file the user chose.
"""

import contextlib
import os
import re
import secrets

KEY_BYTES = 32

ENV_KEY = "FIM_KEY"            # the key itself, as 64 hex characters
ENV_KEY_FILE = "FIM_KEY_FILE"  # path to a key file

# A real key file is 65 bytes. Refusing anything larger stops us from reading
# a huge file by mistake (for example, pointing --key-file at a database).
MAX_KEY_FILE_BYTES = 1024

# A random 32-byte key has about 30 distinct byte values. Fewer than 16 means
# a hand-made key such as all zeros or "abab...". Heuristic, not an entropy proof.
MIN_DISTINCT_BYTES = 16

_KEY_PATTERN = re.compile(r"[0-9a-fA-F]{64}")


class KeyFileError(Exception):
    """The key is missing, malformed or cannot be created.

    Messages are generic on purpose: they must never contain key material.
    """


def generate_key() -> bytes:
    # secrets uses the operating system's secure random source. The random
    # module does not, and must never be used for keys.
    return secrets.token_bytes(KEY_BYTES)


def encode_key(key: bytes) -> str:
    return key.hex()


def parse_key(text: str) -> bytes:
    """Turn 64 hex characters (surrounding whitespace allowed) into key bytes."""
    candidate = text.strip()
    # Validate with a regex BEFORE bytes.fromhex, which would quietly accept
    # whitespace between bytes.
    if not _KEY_PATTERN.fullmatch(candidate):
        raise KeyFileError("key must be exactly 64 hexadecimal characters")
    key = bytes.fromhex(candidate)
    if len(set(key)) < MIN_DISTINCT_BYTES:
        raise KeyFileError("key looks hand-made (too repetitive); create one with 'keygen'")
    return key


def create_key_file(path) -> None:
    """Create a NEW key file at `path`. Refuses to overwrite an existing file."""
    key = generate_key()
    data = (encode_key(key) + "\n").encode("ascii")

    # O_EXCL makes "create only if absent" a single step, so there is no gap
    # between checking and creating. O_BINARY (Windows only) stops newline
    # translation. 0o600 = owner-only on Unix; Windows ignores it.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError as exc:
        raise KeyFileError(
            "key file already exists; refusing to overwrite it "
            "(losing a key makes every baseline unverifiable)"
        ) from exc
    except OSError as exc:
        raise KeyFileError(f"cannot create key file ({type(exc).__name__})") from exc

    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        # Never leave a partial key file: a truncated key is unusable, and a
        # later keygen would refuse to replace it.
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise

    # Best effort. On Unix this makes the file owner-read-only. On Windows
    # chmod can only set the read-only flag, so this guards against accidents,
    # NOT attackers. Real access control there needs NTFS permissions (ACLs).
    with contextlib.suppress(OSError):
        os.chmod(path, 0o400)


def _read_key_text(path) -> str:
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_KEY_FILE_BYTES + 1)
    except OSError as exc:
        raise KeyFileError(f"cannot read key file ({type(exc).__name__})") from exc
    if len(data) > MAX_KEY_FILE_BYTES:
        raise KeyFileError("key file is too large to be a key")
    try:
        # utf-8-sig silently drops the byte-order mark that Windows Notepad
        # may add when someone edits the file.
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise KeyFileError("key file is not valid text") from exc


def load_key(key_file=None, environ=None) -> bytes:
    """Load the key. Order: key_file argument, FIM_KEY_FILE, then FIM_KEY.

    `environ` is injectable so tests never depend on the real environment.
    """
    environ = os.environ if environ is None else environ

    if key_file is None:
        key_file = environ.get(ENV_KEY_FILE) or None  # empty string = unset
    if key_file is not None:
        return parse_key(_read_key_text(key_file))

    env_key = environ.get(ENV_KEY)
    if env_key:
        return parse_key(env_key)

    raise KeyFileError("no key provided: use --key-file, or set FIM_KEY_FILE or FIM_KEY")
