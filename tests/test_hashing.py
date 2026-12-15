"""Tests for fim.hashing.

Every test builds its own temp files. We never commit fixture files because
Git line-ending conversion could change their bytes and therefore their hashes.
"""

import hashlib
import tempfile
import unittest
from pathlib import Path

from fim.hashing import CHUNK_SIZE, hash_file

# Well-known SHA-256 test vectors. Fixed constants prove we match the
# standard algorithm, not merely whatever Python's hashlib happens to return.
SHA256_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def expected(data: bytes) -> tuple[str, int]:
    """Compute the expected result the simple way: all in memory, at once."""
    return hashlib.sha256(data).hexdigest(), len(data)


class HashFileTests(unittest.TestCase):
    def setUp(self):
        # A fresh temp folder per test, deleted automatically afterwards.
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def write(self, name: str, data: bytes) -> Path:
        path = self.dir / name
        path.write_bytes(data)
        return path

    def test_known_vector_empty_file(self):
        path = self.write("empty.bin", b"")
        self.assertEqual(hash_file(path), (SHA256_EMPTY, 0))

    def test_known_vector_abc(self):
        path = self.write("abc.txt", b"abc")
        self.assertEqual(hash_file(path), (SHA256_ABC, 3))

    def test_chunk_boundaries_do_not_change_result(self):
        # 100 bytes read with chunk sizes that are: one byte at a time, uneven,
        # exactly the file size, and larger than the file. All must agree.
        data = bytes(range(100))
        path = self.write("data.bin", data)
        for chunk_size in (1, 2, 3, 7, 100, 101):
            with self.subTest(chunk_size=chunk_size):
                self.assertEqual(hash_file(path, chunk_size=chunk_size), expected(data))

    def test_file_larger_than_default_chunk(self):
        # A bit over two chunks, so the real default chunk size is exercised.
        data = b"x" * (CHUNK_SIZE * 2 + 123)
        path = self.write("big.bin", data)
        self.assertEqual(hash_file(path), expected(data))

    def test_line_endings_are_hashed_exactly(self):
        # Mixed CRLF and LF bytes must be hashed as-is. Text mode would
        # translate them and give a different (platform-dependent) hash.
        data = b"line1\r\nline2\n\r\n"
        path = self.write("endings.txt", data)
        self.assertEqual(hash_file(path), expected(data))

    def test_hashing_does_not_modify_file(self):
        data = b"do not touch"
        path = self.write("readonly-check.txt", data)
        mtime_before = path.stat().st_mtime_ns
        hash_file(path)
        self.assertEqual(path.read_bytes(), data)
        self.assertEqual(path.stat().st_mtime_ns, mtime_before)

    def test_missing_file_raises(self):
        # The error must propagate so the scanner can report "not checked".
        with self.assertRaises(FileNotFoundError):
            hash_file(self.dir / "does-not-exist.txt")

    def test_invalid_chunk_size_rejected(self):
        path = self.write("a.txt", b"a")
        for bad in (0, -1):
            with self.subTest(chunk_size=bad):
                with self.assertRaises(ValueError):
                    hash_file(path, chunk_size=bad)

    def test_accepts_str_and_path(self):
        path = self.write("a.txt", b"hello")
        self.assertEqual(hash_file(str(path)), hash_file(path))


if __name__ == "__main__":
    unittest.main()
