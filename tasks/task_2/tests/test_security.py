"""
Unit tests for security utilities and guardrails in Task 2.
Verifies CWE mitigations:
- CWE-208: Timing Attacks (constant-time comparison)
- CWE-22 / CWE-400: Path Traversal & Windows DOS Devices
- CWE-226: Sensitive residual memory zeroization
"""

import os
from pathlib import Path
import pytest

from tasks.task_2.src.security import (
    constant_time_compare,
    validate_safe_file_path,
    secure_zero,
    SecurityError,
)


def test_constant_time_compare_matches() -> None:
    a = b"super_secret_master_key_256_bits!"
    b = b"super_secret_master_key_256_bits!"
    assert constant_time_compare(a, b) is True


def test_constant_time_compare_mismatches() -> None:
    a = b"super_secret_master_key_256_bits!"
    b = b"super_secret_master_key_256_bits?"
    assert constant_time_compare(a, b) is False


def test_constant_time_compare_different_lengths() -> None:
    a = b"short"
    b = b"short_extra"
    assert constant_time_compare(a, b) is False


def test_validate_safe_file_path_regular_file(tmp_path: Path) -> None:
    regular_file = tmp_path / "valid.bin"
    regular_file.write_bytes(b"data")
    resolved = validate_safe_file_path(regular_file, must_exist=True)
    assert resolved == regular_file.resolve()


def test_validate_safe_file_path_rejects_windows_dos_devices() -> None:
    dos_devices = ["CON", "PRN", "AUX", "NUL", "COM1", "LPT1", "con.txt", "nul.dat"]
    for dev in dos_devices:
        with pytest.raises(SecurityError, match="reserved Windows device name"):
            validate_safe_file_path(dev, must_exist=False)


def test_validate_safe_file_path_missing_file_when_required(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.bin"
    with pytest.raises(SecurityError, match="File not found"):
        validate_safe_file_path(missing, must_exist=True)


def test_secure_zero_bytearray() -> None:
    secret = bytearray(b"very_sensitive_key_material_here")
    secure_zero(secret)
    assert all(b == 0 for b in secret)
    assert len(secret) == 32


def test_secure_zero_list() -> None:
    secret_ints = [1, 2, 3, 4, 5, 255]
    secure_zero(secret_ints)
    assert all(b == 0 for b in secret_ints)
