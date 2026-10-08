"""
Unit tests for security utilities and guardrails against common implementation vulnerabilities:
- Timing attacks (CWE-208)
- Path traversal & Windows special device file attacks (CWE-22)
- Sensitive memory residue / zeroization (CWE-226)
"""

from pathlib import Path
import os
import pytest
from tasks.task_1.src.security import (
    constant_time_compare,
    validate_safe_file_path,
    secure_zero,
    SecurityError,
)


def test_constant_time_compare_matching():
    a = b"supersecrettoken12345"
    b = b"supersecrettoken12345"
    assert constant_time_compare(a, b) is True


def test_constant_time_compare_mismatch_same_len():
    a = b"supersecrettoken12345"
    b = b"supersecrettoken12346"
    assert constant_time_compare(a, b) is False


def test_constant_time_compare_different_len():
    a = b"short"
    b = b"longerstring"
    assert constant_time_compare(a, b) is False


def test_validate_safe_file_path_valid(tmp_path: Path):
    safe_file = tmp_path / "valid_data.bin"
    safe_file.write_bytes(b"hello world")
    
    resolved = validate_safe_file_path(safe_file)
    assert resolved == safe_file.resolve()
    assert resolved.is_file()


def test_validate_safe_file_path_nonexistent(tmp_path: Path):
    missing_file = tmp_path / "does_not_exist.bin"
    with pytest.raises(FileNotFoundError):
        validate_safe_file_path(missing_file)


def test_validate_safe_file_path_directory(tmp_path: Path):
    sub_dir = tmp_path / "sub_folder"
    sub_dir.mkdir()
    with pytest.raises(SecurityError, match="not a regular file"):
        validate_safe_file_path(sub_dir)


def test_validate_safe_file_path_windows_reserved_device():
    # Windows special device names (NUL, CON, AUX, COM1, etc.)
    with pytest.raises(SecurityError, match="reserved system device"):
        validate_safe_file_path("CON")

    with pytest.raises(SecurityError, match="reserved system device"):
        validate_safe_file_path("nul.txt")


def test_secure_zero_bytearray():
    data = bytearray(b"highly_confidential_sponge_state")
    assert any(b != 0 for b in data)
    secure_zero(data)
    assert all(b == 0 for b in data)
    assert len(data) == 32


def test_secure_zero_list():
    state_words = [0x123456789ABCDEF0, 0x0FEDCBA987654321]
    secure_zero(state_words)
    assert state_words == [0, 0]
