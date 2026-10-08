"""
Unit and integration tests for SHA3-256 implementation.

Tests verify:
- NIST FIPS 202 known answer test vectors (empty, 'abc')
- Exact equality with Python standard library `hashlib.sha3_256` across various input lengths:
  - 0 bytes
  - Partial block (< 136 bytes)
  - Exact single block (136 bytes)
  - Multi-block (137 bytes, 1000 bytes, 10_000 bytes)
- Incremental update equivalence (stream chunks vs single chunk)
- File hashing function on small and multi-chunk files
- Security validation integration (path checks, device files)
"""

import hashlib
import os
from pathlib import Path
import pytest

from tasks.task_1.src.sha3_256 import SHA3_256, hash_file
from tasks.task_1.src.security import SecurityError


# NIST FIPS 202 Official Test Vectors
NIST_VECTORS = [
    (
        b"",
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
    ),
    (
        b"abc",
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
    ),
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376",
    ),
]


@pytest.mark.parametrize("msg,expected_hex", NIST_VECTORS)
def test_nist_known_vectors(msg: bytes, expected_hex: str):
    """Verify standard test vectors from NIST FIPS 202."""
    hasher = SHA3_256()
    hasher.update(msg)
    assert hasher.hexdigest() == expected_hex


@pytest.mark.parametrize("length", [0, 1, 10, 135, 136, 137, 271, 272, 273, 1000, 5000])
def test_against_hashlib_various_lengths(length: int):
    """Verify that our implementation exactly matches hashlib.sha3_256 on arbitrary lengths."""
    data = os.urandom(length)
    my_digest = SHA3_256(data).hexdigest()
    ref_digest = hashlib.sha3_256(data).hexdigest()
    assert my_digest == ref_digest


def test_incremental_update_consistency():
    """Updating with small chunks or 1-byte increments must yield the same hash."""
    data = b"The quick brown fox jumps over the lazy dog" * 5
    ref = hashlib.sha3_256(data).hexdigest()

    hasher = SHA3_256()
    for byte in data:
        hasher.update(bytes([byte]))
    assert hasher.hexdigest() == ref


def test_hash_copy_isolation():
    """Copying a hasher must branch the state without side-effects."""
    h1 = SHA3_256(b"prefix_")
    h2 = h1.copy()

    h1.update(b"branch1")
    h2.update(b"branch2")

    assert h1.hexdigest() == hashlib.sha3_256(b"prefix_branch1").hexdigest()
    assert h2.hexdigest() == hashlib.sha3_256(b"prefix_branch2").hexdigest()


def test_hash_file_small(tmp_path: Path):
    """Verify file hashing on a small file."""
    test_file = tmp_path / "small_test.txt"
    content = b"Cybersecurity SHA-3 (256) laboratory assignment test content."
    test_file.write_bytes(content)

    computed = hash_file(test_file)
    expected = hashlib.sha3_256(content).hexdigest()
    assert computed == expected


def test_hash_file_multichunk(tmp_path: Path):
    """Verify file hashing with small chunk size forcing multiple chunk reads."""
    test_file = tmp_path / "multichunk_test.bin"
    content = os.urandom(300_000)  # 300 KB
    test_file.write_bytes(content)

    # Use 1024-byte chunk to force ~300 iterations
    computed = hash_file(test_file, chunk_size=1024)
    expected = hashlib.sha3_256(content).hexdigest()
    assert computed == expected


def test_hash_file_nonexistent(tmp_path: Path):
    """Attempting to hash nonexistent file must raise FileNotFoundError."""
    missing = tmp_path / "nonexistent.bin"
    with pytest.raises(FileNotFoundError):
        hash_file(missing)


def test_hash_file_security_rejection():
    """Attempting to hash Windows reserved device must raise SecurityError."""
    with pytest.raises(SecurityError):
        hash_file("CON")
