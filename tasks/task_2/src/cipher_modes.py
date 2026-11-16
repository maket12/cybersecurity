"""
Modes of Operation for Kuznyechik Block Cipher (ГОСТ Р 34.13-2015).

Supports:
- PKCS#7 padding and constant-time unpadding (RFC 5652 / CWE-208)
- GOST CBC (Cipher Block Chaining) Mode with 16-byte random IV header
- GOST CTR (Counter Mode) with 8-byte random Nonce header
- Streaming file-based chunked I/O with constant memory footprint O(1)
"""

import os
from pathlib import Path
from typing import Optional, Union

from tasks.task_2.src.kuznyechik import Kuznyechik
from tasks.task_2.src.fortuna import generate_key
from tasks.task_2.src.security import validate_safe_file_path, SecurityError


class PaddingError(Exception):
    """Raised when block cipher padding verification fails."""
    pass


CHUNK_SIZE = 65536  # 64 KB buffer (4096 16-byte blocks)


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    """
    Apply standard PKCS#7 padding (RFC 5652) to input data.

    :param data: Byte sequence to pad.
    :param block_size: Block cipher block length in bytes (16 for Kuznyechik).
    :return: Padded byte sequence whose length is a multiple of block_size.
    """
    if block_size <= 0 or block_size > 255:
        raise ValueError("block_size must be between 1 and 255.")
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(padded_data: bytes, block_size: int = 16) -> bytes:
    """
    Remove and validate PKCS#7 padding using constant-time checks
    to prevent Padding Oracle attacks (CWE-208 / CWE-326).

    :param padded_data: Padded byte sequence.
    :param block_size: Block cipher block length in bytes.
    :return: Unpadded byte sequence.
    :raises PaddingError: If padding length or values are invalid.
    """
    if len(padded_data) == 0 or len(padded_data) % block_size != 0:
        raise PaddingError("Data length is not a non-zero multiple of block size.")

    pad_len = padded_data[-1]
    if pad_len == 0 or pad_len > block_size or pad_len > len(padded_data):
        raise PaddingError("Invalid PKCS#7 padding length value.")

    # Constant-time padding validation
    diff = 0
    for b in padded_data[-pad_len:]:
        diff |= (b ^ pad_len)

    if diff != 0:
        raise PaddingError("Invalid PKCS#7 padding pattern.")

    return padded_data[:-pad_len]


def encrypt_file_cbc(
    input_file: Union[str, Path],
    output_file: Union[str, Path],
    cipher: Kuznyechik,
    iv: Optional[bytes] = None,
    chunk_size: int = CHUNK_SIZE,
) -> None:
    """
    Encrypt a file using Kuznyechik in Cipher Block Chaining (CBC) mode with PKCS#7 padding.
    Header format: [16 bytes IV] || [Ciphertext blocks...].

    :param input_file: Path to source plaintext file.
    :param output_file: Path to destination ciphertext file.
    :param cipher: Initialized Kuznyechik instance.
    :param iv: Optional 16-byte IV. If None, generated via Fortuna CSPRNG.
    :param chunk_size: Buffer size in bytes (multiple of 16).
    """
    src_path = validate_safe_file_path(input_file, must_exist=True)
    dst_path = validate_safe_file_path(output_file, must_exist=False)

    if iv is None:
        iv = generate_key(16, method="fortuna")
    elif len(iv) != 16:
        raise ValueError("IV must be exactly 16 bytes for CBC mode.")

    dst_path.parent.mkdir(parents=True, exist_ok=True)

    prev_block = iv
    with open(src_path, "rb") as fin, open(dst_path, "wb") as fout:
        # Write 16-byte IV header
        fout.write(iv)

        while True:
            chunk = fin.read(chunk_size)
            if len(chunk) < chunk_size:
                # Last chunk (or EOF): apply PKCS#7 padding
                padded = pkcs7_pad(chunk, 16)
                for i in range(0, len(padded), 16):
                    block = padded[i : i + 16]
                    xored = bytes(x ^ y for x, y in zip(block, prev_block))
                    prev_block = cipher.encrypt_block(xored)
                    fout.write(prev_block)
                break
            else:
                # Full chunk
                for i in range(0, len(chunk), 16):
                    block = chunk[i : i + 16]
                    xored = bytes(x ^ y for x, y in zip(block, prev_block))
                    prev_block = cipher.encrypt_block(xored)
                    fout.write(prev_block)


def decrypt_file_cbc(
    input_file: Union[str, Path],
    output_file: Union[str, Path],
    cipher: Kuznyechik,
    chunk_size: int = CHUNK_SIZE,
) -> None:
    """
    Decrypt a file encrypted with Kuznyechik in CBC mode.
    Reads the 16-byte IV header, decrypts blocks streaming, and removes PKCS#7 padding.

    :param input_file: Path to source ciphertext file.
    :param output_file: Path to destination plaintext file.
    :param cipher: Initialized Kuznyechik instance.
    :param chunk_size: Buffer size in bytes (multiple of 16).
    """
    src_path = validate_safe_file_path(input_file, must_exist=True)
    dst_path = validate_safe_file_path(output_file, must_exist=False)

    file_size = src_path.stat().st_size
    if file_size < 32 or (file_size - 16) % 16 != 0:
        raise ValueError(
            f"Invalid ciphertext file size: {file_size} bytes. "
            f"Must have 16-byte IV header plus multiple of 16-byte blocks."
        )

    dst_path.parent.mkdir(parents=True, exist_ok=True)

    with open(src_path, "rb") as fin, open(dst_path, "wb") as fout:
        # 1. Read IV header
        prev_block = fin.read(16)

        # 2. Process ciphertext blocks, keeping track of the very last block for unpadding
        last_block_decrypted = bytearray()
        first_chunk = True

        while True:
            chunk = fin.read(chunk_size)
            if not chunk:
                break

            decrypted_chunk = bytearray()
            for i in range(0, len(chunk), 16):
                ct_block = chunk[i : i + 16]
                pt_xored = cipher.decrypt_block(ct_block)
                pt_block = bytes(x ^ y for x, y in zip(pt_xored, prev_block))
                prev_block = ct_block
                decrypted_chunk.extend(pt_block)

            # If there was a pending block from previous chunk, write it out
            if last_block_decrypted:
                fout.write(last_block_decrypted)
                last_block_decrypted.clear()

            # Keep the last 16 bytes in memory in case this is the end of file
            if len(decrypted_chunk) >= 16:
                last_block_decrypted = decrypted_chunk[-16:]
                fout.write(decrypted_chunk[:-16])
            else:
                last_block_decrypted = decrypted_chunk

        # Remove PKCS#7 padding from the final block
        if last_block_decrypted:
            unpadded = pkcs7_unpad(bytes(last_block_decrypted), 16)
            fout.write(unpadded)


def encrypt_file_ctr(
    input_file: Union[str, Path],
    output_file: Union[str, Path],
    cipher: Kuznyechik,
    nonce: Optional[bytes] = None,
    chunk_size: int = CHUNK_SIZE,
) -> None:
    """
    Encrypt a file using Kuznyechik in Counter (CTR) mode (ГОСТ Р 34.13-2015).
    Header format: [8 bytes Nonce] || [Ciphertext stream...].
    No padding is required in CTR mode.

    :param input_file: Path to source plaintext file.
    :param output_file: Path to destination ciphertext file.
    :param cipher: Initialized Kuznyechik instance.
    :param nonce: Optional 8-byte nonce. If None, generated via Fortuna CSPRNG.
    :param chunk_size: Buffer size in bytes.
    """
    src_path = validate_safe_file_path(input_file, must_exist=True)
    dst_path = validate_safe_file_path(output_file, must_exist=False)

    if nonce is None:
        nonce = generate_key(8, method="fortuna")
    elif len(nonce) != 8:
        raise ValueError("Nonce must be exactly 8 bytes for CTR mode.")

    dst_path.parent.mkdir(parents=True, exist_ok=True)

    counter = 0
    with open(src_path, "rb") as fin, open(dst_path, "wb") as fout:
        # Write 8-byte Nonce header
        fout.write(nonce)

        while True:
            chunk = fin.read(chunk_size)
            if not chunk:
                break

            out_chunk = bytearray(len(chunk))
            for i in range(0, len(chunk), 16):
                sub = chunk[i : i + 16]
                ctr_block = nonce + counter.to_bytes(8, byteorder="big")
                keystream = cipher.encrypt_block(ctr_block)
                counter = (counter + 1) & 0xFFFFFFFFFFFFFFFF

                for j in range(len(sub)):
                    out_chunk[i + j] = sub[j] ^ keystream[j]

            fout.write(out_chunk)


def decrypt_file_ctr(
    input_file: Union[str, Path],
    output_file: Union[str, Path],
    cipher: Kuznyechik,
    chunk_size: int = CHUNK_SIZE,
) -> None:
    """
    Decrypt a file encrypted with Kuznyechik in Counter (CTR) mode.
    Reads the 8-byte Nonce header and applies the identical keystream.

    :param input_file: Path to source ciphertext file.
    :param output_file: Path to destination plaintext file.
    :param cipher: Initialized Kuznyechik instance.
    :param chunk_size: Buffer size in bytes.
    """
    src_path = validate_safe_file_path(input_file, must_exist=True)
    dst_path = validate_safe_file_path(output_file, must_exist=False)

    file_size = src_path.stat().st_size
    if file_size < 8:
        raise ValueError(f"Invalid CTR ciphertext file: {file_size} bytes (too short for 8-byte nonce).")

    dst_path.parent.mkdir(parents=True, exist_ok=True)

    with open(src_path, "rb") as fin, open(dst_path, "wb") as fout:
        # Read 8-byte Nonce header
        nonce = fin.read(8)
        counter = 0

        while True:
            chunk = fin.read(chunk_size)
            if not chunk:
                break

            out_chunk = bytearray(len(chunk))
            for i in range(0, len(chunk), 16):
                sub = chunk[i : i + 16]
                ctr_block = nonce + counter.to_bytes(8, byteorder="big")
                keystream = cipher.encrypt_block(ctr_block)
                counter = (counter + 1) & 0xFFFFFFFFFFFFFFFF

                for j in range(len(sub)):
                    out_chunk[i + j] = sub[j] ^ keystream[j]

            fout.write(out_chunk)
