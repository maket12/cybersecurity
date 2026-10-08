"""
SHA-3 (256) Cryptographic Hash Function Implementation (FIPS 202).

This module implements the SHA3-256 hash algorithm based on the Keccak[512] sponge
construction with:
- State size: b = 1600 bits (200 bytes)
- Output size: d = 256 bits (32 bytes)
- Capacity: c = 512 bits (64 bytes)
- Rate: r = 1600 - c = 1088 bits (136 bytes)
- Domain separation padding: suffix 0x06 (bits '01' followed by pad10*1)

Cryptographic Security Mitigations:
1. Streaming / Constant-Memory Processing (CWE-400 / CWE-770):
   Reads files in controlled chunks (e.g. 64KB) preventing memory exhaustion (DoS).
2. Path Traversal & Windows Device Protection (CWE-22 / CWE-400):
   Input paths are canonicalized and tested against forbidden DOS devices (CON, NUL).
3. Memory Zeroization (CWE-226):
   Sponge state and unprocessed buffers are explicitly cleared upon reset or context exit.
4. Domain Separation:
   Standard NIST suffix 0x06 ensures distinct sponge output from Keccak-256, SHAKE128/256,
   and prevents length extension attacks.
"""

from pathlib import Path
from typing import Union, Optional
import struct

from tasks.task_1.src.keccak import keccak_f1600, MASK64
from tasks.task_1.src.security import validate_safe_file_path, secure_zero


class SHA3_256:
    """
    SHA3-256 Sponge Hash Function.

    Instances maintain an internal 200-byte Keccak state and an ingestion buffer.
    Supports incremental .update() calls, context manager for zeroization,
    and produces standard 256-bit digests.
    """

    RATE_BYTES: int = 136        # r = 1088 bits = 136 bytes (17 64-bit words)
    STATE_SIZE_BYTES: int = 200  # b = 1600 bits = 200 bytes (25 64-bit words)
    DIGEST_SIZE_BYTES: int = 32  # d = 256 bits = 32 bytes

    def __init__(self, data: Optional[Union[bytes, bytearray]] = None) -> None:
        self._state = bytearray(self.STATE_SIZE_BYTES)
        self._buffer = bytearray()
        if data:
            self.update(data)

    def __enter__(self) -> "SHA3_256":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        # Zeroize sensitive state on context manager exit
        self.destroy()

    def update(self, data: Union[bytes, bytearray, memoryview]) -> None:
        """
        Feed additional data into the sponge state.

        Absorbs full 136-byte blocks into state via XOR and Keccak-f permutation.
        Leftover partial blocks are retained in internal buffer.
        """
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError(f"Data must be bytes-like object, got {type(data).__name__}")

        self._buffer.extend(data)
        rate = self.RATE_BYTES

        # Absorb complete rate-sized blocks
        while len(self._buffer) >= rate:
            block = self._buffer[:rate]
            self._absorb_block(block)
            del self._buffer[:rate]

    def _absorb_block(self, block: Union[bytes, bytearray]) -> None:
        """XOR rate-sized block into the first 136 bytes of state and permute."""
        # XOR 136 bytes into state
        for i in range(self.RATE_BYTES):
            self._state[i] ^= block[i]
        # Run Keccak-f[1600] permutation
        self._state = keccak_f1600(self._state)

    def copy(self) -> "SHA3_256":
        """Return an independent clone of the current hash state."""
        clone = SHA3_256()
        clone._state = bytearray(self._state)
        clone._buffer = bytearray(self._buffer)
        return clone

    def digest(self) -> bytes:
        """
        Finalize hashing and return the 32-byte (256-bit) digest.

        [ИНФОРМАЦИОННАЯ БЕЗОПАСНОСТЬ: Доменное разделение и Padding pad10*1]
        Проблема:
            В губке Keccak без доменного разделения хеши от разных спецификаций
            (например, сырой Keccak-256 из Ethereum vs стандартизированный NIST SHA3-256)
            могли бы совпадать или порождать коллизии между протоколами.
        Защита:
            Согласно NIST FIPS 202 (Section 6.1), к сообщению SHA-3 добавляется суффикс
            доменного разделения '01' (в битовом представлении LSB), который объединяется
            с первым битом '1' схемы pad10*1 в байт 0x06.
            Завершающий бит '1' схемы pad10*1 выставляется в старшем бите (0x80) последнего
            байта блока скорости.
        """
        # Work on cloned state and buffer to leave self intact for further updates if needed
        state_copy = bytearray(self._state)
        buffer_copy = bytearray(self._buffer)

        rate = self.RATE_BYTES
        pad_len = rate - (len(buffer_copy) % rate)

        if pad_len == 1:
            # 0x06 (domain suffix) | 0x80 (final padding bit) = 0x86
            padding = b"\x86"
        else:
            # 0x06 + (pad_len - 2) * 0x00 + 0x80
            padding = b"\x06" + b"\x00" * (pad_len - 2) + b"\x80"

        buffer_copy.extend(padding)

        # Absorb the padded block(s)
        for offset in range(0, len(buffer_copy), rate):
            block = buffer_copy[offset : offset + rate]
            for i in range(rate):
                state_copy[i] ^= block[i]
            state_copy = keccak_f1600(state_copy)

        # Squeezing phase:
        # Since required digest is 32 bytes and rate is 136 bytes >= 32,
        # we extract the first 32 bytes directly without additional permutations.
        result = bytes(state_copy[: self.DIGEST_SIZE_BYTES])

        # Securely zeroize sensitive temporary state copy
        secure_zero(state_copy)
        secure_zero(buffer_copy)

        return result

    def hexdigest(self) -> str:
        """Return the digest as a lowercase hexadecimal string of length 64."""
        return self.digest().hex()

    def destroy(self) -> None:
        """
        Explicitly wipe all internal buffers and state from process memory.

        [ИНФОРМАЦИОННАЯ БЕЗОПАСНОСТЬ: CWE-226]
        Очищает состояние губки и буфер входных данных нулями.
        """
        if self._state:
            secure_zero(self._state)
        if self._buffer:
            secure_zero(self._buffer)
        self._state = bytearray(self.STATE_SIZE_BYTES)
        self._buffer = bytearray()


def hash_file(file_path: Union[str, Path], chunk_size: int = 65536) -> str:
    """
    Compute the SHA3-256 hexadecimal hash of a file on disk.

    Operates directly on the filesystem with robust security controls:
    - Path validation and canonicalization (rejects path traversal, reserved devices).
    - Constant memory streaming ($O(1)$ RAM), preventing Out-Of-Memory DoS on huge files.
    - Automatic zeroization of sensitive hashing buffers after completion.

    :param file_path: Path to the target file.
    :param chunk_size: Read buffer size in bytes (default: 64 KB).
    :return: 64-character lowercase hexadecimal SHA3-256 digest.
    """
    # 1. Security Check: Validate path against traversal and special devices
    safe_path = validate_safe_file_path(file_path)

    # 2. Stream File in fixed chunks to prevent Memory Exhaustion (DoS)
    hasher = SHA3_256()
    try:
        with open(safe_path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
        return hasher.hexdigest()
    finally:
        # 3. Security Check: Zeroize state after computation
        hasher.destroy()
