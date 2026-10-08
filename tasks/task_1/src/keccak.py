"""
Keccak-p[1600, 24] Permutation (FIPS 202 Section 3.2).

This module implements the core permutation function underlying SHA-3 (Keccak-f[1600]).
It operates on an internal state of 1600 bits arranged as a 5x5 array of 64-bit words (lanes).

Cryptographic Security Details:
- 64-bit word masking (& 0xFFFF_FFFF_FFFF_FFFF) guarantees strictly 64-bit arithmetic
  in Python (which natively uses arbitrary-precision integers), preventing potential
  overflow deviations and sign-bit side effects.
"""

from typing import Union, Sequence, List
import struct

# Mask for 64-bit unsigned integer operations
MASK64: int = 0xFFFF_FFFF_FFFF_FFFF

# 24 round constants for Keccak-f[1600] per FIPS 202 Section 3.2.5 (Table 5)
ROUND_CONSTANTS: tuple[int, ...] = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)

# Rotation offsets r[x, y] for rho step per FIPS 202 Table 2
ROTATION_OFFSETS: tuple[tuple[int, ...], ...] = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def rol64(x: int, shift: int) -> int:
    """
    Circular left rotation of a 64-bit integer.

    [ИНФОРМАЦИОННАЯ БЕЗОПАСНОСТЬ: Целочисленное переполнение и битовая маска]
    Проблема:
        В языке Python целые числа обладают произвольной разрядностью (bignum).
        Без явного маскирования побитовые сдвиги приводят к неограниченному росту
        разрядности, утечке ресурсов и искажению криптографических вычислений.
    Защита:
        Используется нормализация сдвига (shift % 64) и жесткая побитовая маска MASK64
        (0xFFFFFFFFFFFFFFFF), гарантирующая строгую 64-битную модель платформы.
    """
    shift %= 64
    if shift == 0:
        return x & MASK64
    return (((x << shift) & MASK64) | ((x & MASK64) >> (64 - shift))) & MASK64


def bytes_to_state(data: Union[bytes, bytearray]) -> List[int]:
    """
    Convert a 200-byte sequence (1600 bits) into a 25-element list of 64-bit words (little-endian).
    FIPS 202 Section 3.1.2: Lane at (x, y) corresponds to index x + 5*y.
    """
    if len(data) != 200:
        raise ValueError(f"State byte length must be exactly 200 bytes, got {len(data)}")
    return list(struct.unpack("<25Q", data))


def state_to_bytes(state: Sequence[int]) -> bytearray:
    """
    Convert a 25-element list of 64-bit words into a 200-byte mutable bytearray (little-endian).
    """
    if len(state) != 25:
        raise ValueError(f"State must contain exactly 25 64-bit words, got {len(state)}")
    return bytearray(struct.pack("<25Q", *(w & MASK64 for w in state)))


def keccak_f1600(state_bytes: Union[bytes, bytearray]) -> bytearray:
    """
    Execute 24 rounds of Keccak-p[1600, 24] permutation on the given 200-byte state.
    
    Returns a new 200-byte bytearray containing the permuted state.
    
    The five step mappings for each round (FIPS 202 Section 3.2):
    1. Theta (θ): Column parity mixing - diffuses bits across columns.
    2. Rho (ρ): Lane-wise bit rotations by fixed offsets.
    3. Pi (π): Lane transposition (permutation of coordinates).
    4. Chi (χ): Non-linear layer providing confusion (algebraic degree 2).
    5. Iota (ι): Round constant XOR breaking symmetry.
    """
    words = bytes_to_state(state_bytes)
    
    # Represent state as 5x5 grid: A[x][y] = words[x + 5*y]
    A = [[words[x + 5 * y] for y in range(5)] for x in range(5)]
    
    for ir in range(24):
        # 1. Step Theta (θ)
        # Compute parity of each of the 5 columns
        C = [A[x][0] ^ A[x][1] ^ A[x][2] ^ A[x][3] ^ A[x][4] for x in range(5)]
        # Compute D[x] = C[x-1] ^ ROL(C[x+1], 1)
        D = [C[(x - 1) % 5] ^ rol64(C[(x + 1) % 5], 1) for x in range(5)]
        # Apply parity to each lane
        for x in range(5):
            d_x = D[x]
            for y in range(5):
                A[x][y] ^= d_x

        # 2. Step Rho (ρ) and Step Pi (π)
        # B[y, (2x + 3y) % 5] = ROL(A[x, y], r[x, y])
        B = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                B[y][(2 * x + 3 * y) % 5] = rol64(A[x][y], ROTATION_OFFSETS[x][y])

        # 3. Step Chi (χ)
        # Non-linear combination: A'[x, y] = B[x, y] ^ (~B[x+1, y] & B[x+2, y])
        # [БЕЗОПАСНОСТЬ]: XOR с MASK64 заменяет унарный тильда-оператор (~), исключая
        # появление отрицательных чисел в Python.
        for x in range(5):
            for y in range(5):
                not_b_next = B[(x + 1) % 5][y] ^ MASK64
                A[x][y] = (B[x][y] ^ (not_b_next & B[(x + 2) % 5][y])) & MASK64

        # 4. Step Iota (ι)
        # XOR round constant into lane (0, 0)
        A[0][0] ^= ROUND_CONSTANTS[ir]

    # Flatten 5x5 state back into 25 words
    flat_words = [A[x][y] for y in range(5) for x in range(5)]
    # Wait: words[x + 5*y] means outer loop y, inner loop x?
    # Notice: x + 5*y has index i:
    # i = 0: x=0, y=0
    # i = 1: x=1, y=0
    # i = 5: x=0, y=1
    # So index is x + 5*y, which means y is i // 5, x is i % 5.
    # Therefore, flat_words[i] = A[i % 5][i // 5].
    flat_state = [A[i % 5][i // 5] for i in range(25)]
    return state_to_bytes(flat_state)
