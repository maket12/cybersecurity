"""
Fortuna Cryptographically Secure Pseudo-Random Number Generator (CSPRNG).

Designed by Niels Ferguson and Bruce Schneier ('Practical Cryptography' / 'Cryptography Engineering').
This implementation utilizes AES-256 in CTR mode (via pycryptodome) for the Generator
and 32 SHA-256 entropy pools for the Accumulator with automatic rekeying for Forward Secrecy.
"""

import hashlib
import os
import secrets
import threading
from typing import Optional, List

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from tasks.task_2.src.security import secure_zero


class FortunaGenerator:
    """
    Fortuna Generator component.
    Produces pseudorandom byte streams using AES-256 in counter mode.
    Implements immediate rekeying to guarantee Forward Secrecy: compromising
    the generator state at time T does not allow recovering previous outputs.
    """

    def __init__(self) -> None:
        self._key: Optional[bytearray] = None
        self._counter: int = 0
        self._seeded: bool = False
        self._lock = threading.Lock()

    def is_seeded(self) -> bool:
        """Return True if the generator has received at least one seed."""
        return self._seeded

    def reseed(self, seed_data: bytes) -> None:
        """
        Reseed the generator with fresh entropy.
        New key K' = SHA256(K || seed_data).
        Counter C is incremented.

        :param seed_data: High-entropy byte sequence.
        """
        with self._lock:
            hasher = hashlib.sha256()
            if self._key is not None:
                hasher.update(bytes(self._key))
            hasher.update(seed_data)
            new_key = hasher.digest()

            if self._key is not None:
                secure_zero(self._key)

            self._key = bytearray(new_key)
            self._counter = (self._counter + 1) & 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
            self._seeded = True

    def _generate_blocks(self, count: int) -> bytes:
        """
        Generate a given number of 16-byte AES-encrypted counter blocks.

        :param count: Number of 16-byte blocks to generate.
        :return: Concatenated bytes of length count * 16.
        """
        if not self._seeded or self._key is None:
            raise RuntimeError("Fortuna generator is not seeded yet.")

        cipher = AES.new(bytes(self._key), AES.MODE_ECB)
        blocks = []
        for _ in range(count):
            ctr_bytes = self._counter.to_bytes(16, byteorder="big")
            blocks.append(cipher.encrypt(ctr_bytes))
            self._counter = (self._counter + 1) & 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
        return b"".join(blocks)

    def pseudo_random_data(self, length: int) -> bytes:
        """
        Generate length bytes of cryptographically secure pseudorandom data,
        then immediately rekey the generator with 32 bytes (2 AES blocks)
        to preserve Forward Secrecy.

        :param length: Desired number of bytes.
        :return: Cryptographically secure random bytes.
        """
        if length <= 0:
            return b""

        with self._lock:
            num_blocks = (length + 15) // 16
            raw_data = self._generate_blocks(num_blocks)[:length]

            # Forward Secrecy Rekey: replace key with 2 fresh blocks
            rekey_bytes = self._generate_blocks(2)
            secure_zero(self._key)
            self._key = bytearray(rekey_bytes)

            return raw_data


class FortunaAccumulator:
    """
    Fortuna Accumulator component.
    Collects entropy from various environmental sources into 32 independent SHA-256 pools.
    Reseeds the generator according to the standard 2^i pool schedule:
    - Pool 0 is included every reseed.
    - Pool 1 is included every 2nd reseed.
    - Pool i is included every 2^i-th reseed.
    """

    def __init__(self, generator: Optional[FortunaGenerator] = None) -> None:
        self.generator = generator or FortunaGenerator()
        self._pools: List[hashlib._Hash] = [hashlib.sha256() for _ in range(32)]
        self._reseed_count: int = 0
        self._lock = threading.Lock()

        # Seed immediately with OS entropy on initialization
        self._seed_from_system()

    def _seed_from_system(self) -> None:
        """Inject initial entropy from the OS CSPRNG into pool 0 and reseed."""
        os_entropy = get_random_bytes(64) + secrets.token_bytes(64)
        self.add_random_event(source_num=0, pool_num=0, data=os_entropy)
        self.reseed()

    def add_random_event(self, source_num: int, pool_num: int, data: bytes) -> None:
        """
        Add an entropy event to a specific pool.

        :param source_num: Identifier of the entropy source (0-255).
        :param pool_num: Target pool index (0-31).
        :param data: Arbitrary entropy payload bytes.
        """
        if not (0 <= pool_num < 32):
            raise ValueError(f"Pool index must be in 0..31, got {pool_num}")

        with self._lock:
            self._pools[pool_num].update(bytes([source_num, len(data)]) + data)

    def reseed(self) -> None:
        """
        Perform a scheduled reseed of the generator using active entropy pools.
        """
        with self._lock:
            self._reseed_count += 1
            combined_seed = []

            for i in range(32):
                if self._reseed_count % (1 << i) == 0:
                    combined_seed.append(self._pools[i].digest())
                    # Reset pool with fresh hash context
                    self._pools[i] = hashlib.sha256()

            seed_payload = b"".join(combined_seed)
            self.generator.reseed(seed_payload)

    def random_data(self, length: int) -> bytes:
        """
        Retrieve cryptographically secure random bytes from the accumulated generator.

        :param length: Number of bytes requested.
        :return: Random bytes.
        """
        # Periodic entropy ingestion from OS
        self.add_random_event(source_num=1, pool_num=0, data=get_random_bytes(32))
        if self._reseed_count == 0 or not self.generator.is_seeded():
            self.reseed()

        return self.generator.pseudo_random_data(length)


# Singleton Fortuna CSPRNG instance
_GLOBAL_FORTUNA = FortunaAccumulator()


def generate_key(length: int = 32, method: str = "fortuna") -> bytes:
    """
    Generate a cryptographically secure symmetric key of the specified byte length.

    :param length: Key size in bytes (e.g. 32 bytes = 256 bits for Kuznyechik).
    :param method: Key generation algorithm:
                   - 'fortuna': Ferguson & Schneier Fortuna CSPRNG (AES-256 CTR + 32 pools).
                   - 'system': OS CSPRNG (CryptGenRandom/BCryptGenRandom / os.urandom).
    :return: Cryptographically secure key as bytes.
    :raises ValueError: If method is unsupported.
    """
    if method == "fortuna":
        return _GLOBAL_FORTUNA.random_data(length)
    elif method == "system":
        return get_random_bytes(length)
    else:
        raise ValueError(f"Unknown key generation method: '{method}'. Supported: 'fortuna', 'system'.")
