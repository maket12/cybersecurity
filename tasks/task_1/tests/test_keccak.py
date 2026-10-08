"""
Unit tests for the Keccak-p[1600, 24] permutation.

Tests cover:
- 64-bit circular left rotation (rol64)
- State roundtrip: bytes -> 25 words -> bytes must be identical
- Round constants correctness against NIST FIPS 202 Appendix B
- Full zero-state permutation produces known non-zero result
- Full permutation produces consistent output (idempotency of same input)
"""

import pytest
from tasks.task_1.src.keccak import (
    rol64,
    bytes_to_state,
    state_to_bytes,
    keccak_f1600,
    ROUND_CONSTANTS,
    ROTATION_OFFSETS,
)


def test_rol64_zero_shift():
    """Shift by 0 should return the same value."""
    x = 0x123456789ABCDEF0
    assert rol64(x, 0) == x


def test_rol64_full_rotation():
    """Shifting by 64 should return the same value (full cycle)."""
    x = 0x1234567890ABCDEF
    assert rol64(x, 64) == x


def test_rol64_known_value():
    """Test known rotation: rotate 0x8000000000000000 left by 1 → 0x0000000000000001."""
    assert rol64(0x8000000000000000, 1) == 0x0000000000000001


def test_rol64_stays_64bit():
    """Output should always be masked to 64 bits."""
    result = rol64(0xFFFFFFFFFFFFFFFF, 1)
    assert result <= 0xFFFFFFFFFFFFFFFF
    assert result == 0xFFFFFFFFFFFFFFFF  # rotating all 1s stays all 1s


def test_bytes_to_state_zero():
    """200-byte zero buffer → 25 zero words."""
    state = bytes_to_state(bytearray(200))
    assert len(state) == 25
    assert all(w == 0 for w in state)


def test_state_roundtrip():
    """bytes_to_state then state_to_bytes must be lossless."""
    import os
    original = bytearray(os.urandom(200))
    state = bytes_to_state(original)
    recovered = state_to_bytes(state)
    assert recovered == original


def test_round_constants_count():
    """SHA-3 uses 24 round constants (nr = 24 for l=6)."""
    assert len(ROUND_CONSTANTS) == 24


def test_round_constants_first():
    """First round constant per FIPS 202 Appendix B must be 0x0000000000000001."""
    assert ROUND_CONSTANTS[0] == 0x0000000000000001


def test_round_constants_last():
    """Last round constant per FIPS 202 Appendix B must be 0x8000000080008008."""
    assert ROUND_CONSTANTS[23] == 0x8000000080008008


def test_rotation_offsets_shape():
    """Rotation offsets should be a 5x5 matrix."""
    assert len(ROTATION_OFFSETS) == 5
    assert all(len(row) == 5 for row in ROTATION_OFFSETS)


def test_rotation_offsets_corner():
    """Lane (0, 0) should have rotation offset 0."""
    assert ROTATION_OFFSETS[0][0] == 0


def test_keccak_f1600_zero_state_nontrivial():
    """Permuting an all-zero state must produce a non-zero output."""
    state = bytearray(200)
    result = keccak_f1600(state)
    assert any(b != 0 for b in result)


def test_keccak_f1600_same_input_same_output():
    """Keccak-f is a deterministic permutation: same in → same out."""
    import os
    data = bytearray(os.urandom(200))
    result1 = keccak_f1600(bytearray(data))  # pass a copy each time
    result2 = keccak_f1600(bytearray(data))
    assert result1 == result2


def test_keccak_f1600_non_invertible_check():
    """Two distinct non-zero inputs must produce distinct outputs (permutation)."""
    import os
    data1 = bytearray(200)
    data2 = bytearray(200)
    data2[0] = 1
    out1 = keccak_f1600(data1)
    out2 = keccak_f1600(data2)
    assert out1 != out2
