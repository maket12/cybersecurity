"""
Unit tests for Cipher Modes of Operation (ГОСТ Р 34.13-2015):
- PKCS#7 padding and unpadding
- CBC mode streaming file encryption/decryption
- CTR mode streaming file encryption/decryption
"""

import os
from pathlib import Path
import pytest

from tasks.task_2.src.kuznyechik import Kuznyechik
from tasks.task_2.src.fortuna import generate_key
from tasks.task_2.src.cipher_modes import (
    pkcs7_pad,
    pkcs7_unpad,
    encrypt_file_cbc,
    decrypt_file_cbc,
    encrypt_file_ctr,
    decrypt_file_ctr,
    PaddingError,
)


def test_pkcs7_pad_unpad_aligned() -> None:
    data = b"0123456789abcdef"  # Exactly 16 bytes
    padded = pkcs7_pad(data, 16)
    assert len(padded) == 32
    assert padded[-16:] == b"\x10" * 16
    unpadded = pkcs7_unpad(padded, 16)
    assert unpadded == data


def test_pkcs7_pad_unpad_unaligned() -> None:
    data = b"Hello, Kuznyechik!"  # 18 bytes
    padded = pkcs7_pad(data, 16)
    assert len(padded) == 32
    assert padded[-14:] == b"\x0e" * 14
    unpadded = pkcs7_unpad(padded, 16)
    assert unpadded == data


def test_pkcs7_unpad_invalid_padding() -> None:
    invalid = b"123456789012345\x00"  # Zero byte is invalid padding
    with pytest.raises(PaddingError, match="Invalid PKCS#7 padding"):
        pkcs7_unpad(invalid, 16)

    invalid_tail = b"12345678901234\x01\x02"  # Last byte claims pad_len=2, but preceding byte is 1
    with pytest.raises(PaddingError, match="Invalid PKCS#7 padding"):
        pkcs7_unpad(invalid_tail, 16)


def test_cbc_file_roundtrip(tmp_path: Path) -> None:
    key = generate_key(32, method="fortuna")
    cipher = Kuznyechik(key)

    plain_file = tmp_path / "plain.txt"
    enc_file = tmp_path / "plain.txt.enc"
    dec_file = tmp_path / "plain.txt.dec"

    original_content = b"Cybersecurity symmetric encryption GOST R 34.12-2015 in CBC mode!"
    plain_file.write_bytes(original_content)

    encrypt_file_cbc(plain_file, enc_file, cipher)
    assert enc_file.exists()
    assert enc_file.stat().st_size > len(original_content)  # IV + padding

    decrypt_file_cbc(enc_file, dec_file, cipher)
    assert dec_file.exists()
    assert dec_file.read_bytes() == original_content


def test_ctr_file_roundtrip(tmp_path: Path) -> None:
    key = generate_key(32, method="fortuna")
    cipher = Kuznyechik(key)

    plain_file = tmp_path / "plain_ctr.bin"
    enc_file = tmp_path / "plain_ctr.bin.enc"
    dec_file = tmp_path / "plain_ctr.bin.dec"

    original_content = os.urandom(12345)  # 12,345 bytes (arbitrary non-block aligned)
    plain_file.write_bytes(original_content)

    encrypt_file_ctr(plain_file, enc_file, cipher)
    assert enc_file.exists()
    assert enc_file.stat().st_size == len(original_content) + 8  # 8 bytes Nonce header

    decrypt_file_ctr(enc_file, dec_file, cipher)
    assert dec_file.exists()
    assert dec_file.read_bytes() == original_content
