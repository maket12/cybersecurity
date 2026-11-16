"""
Kuznyechik Symmetric Block Cipher (ГОСТ Р 34.12-2015 / RFC 7801).

Implements 128-bit block size with a 256-bit key:
- Non-linear layer S (byte substitution pi)
- Linear layer L (16 iterations of shift register R over GF(2^8))
- Key expansion schedule using Feistel network and 32 round constants
- High-performance precomputed T-tables for fast streaming file encryption
"""

from typing import List, Tuple, Sequence
from tasks.task_2.src.security import secure_zero


# Non-linear substitution table pi (RFC 7801 Section 4.1)
PI: List[int] = [
    252, 238, 221,  17, 207, 110,  49,  22, 251, 196, 250, 218,  35, 197,   4,  77,
    233, 119, 240, 219, 147,  46, 153, 186,  23,  54, 241, 187,  20, 205,  95, 193,
    249,  24, 101,  90, 226,  92, 239,  33, 129,  28,  60,  66, 139,   1, 142,  79,
      5, 132,   2, 174, 227, 106, 143, 160,   6,  11, 237, 152, 127, 212, 211,  31,
    235,  52,  44,  81, 234, 200,  72, 171, 242,  42, 104, 162, 253,  58, 206, 204,
    181, 112,  14,  86,   8,  12, 118,  18, 191, 114,  19,  71, 156, 183,  93, 135,
     21, 161, 150,  41,  16, 123, 154, 199, 243, 145, 120, 111, 157, 158, 178, 177,
     50, 117,  25,  61, 255,  53, 138, 126, 109,  84, 198, 128, 195, 189,  13,  87,
    223, 245,  36, 169,  62, 168,  67, 201, 215, 121, 214, 246, 124,  34, 185,   3,
    224,  15, 236, 222, 122, 148, 176, 188, 220, 232,  40,  80,  78,  51,  10,  74,
    167, 151,  96, 115,  30,   0,  98,  68,  26, 184,  56, 130, 100, 159,  38,  65,
    173,  69,  70, 146,  39,  94,  85,  47, 140, 163, 165, 125, 105, 213, 149,  59,
      7,  88, 179,  64, 134, 172,  29, 247,  48,  55, 107, 228, 136, 217, 231, 137,
    225,  27, 131,  73,  76,  63, 248, 254, 141,  83, 170, 144, 202, 216, 133,  97,
     32, 113, 103, 164,  45,  43,   9,  91, 203, 155,  37, 208, 190, 229, 108,  82,
     89, 166, 116, 210, 230, 244, 180, 192, 209, 102, 175, 194,  57,  75,  99, 182,
]

# Inverse non-linear substitution table pi^-1
PI_INV: List[int] = [0] * 256
for _i, _v in enumerate(PI):
    PI_INV[_v] = _i

# Vector of coefficients c for linear transformation (RFC 7801 Section 4.2)
C_VEC: List[int] = [148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1]


def gf_mul(a: int, b: int) -> int:
    """
    Multiply two elements in Galois Field GF(2^8) modulo p(x) = x^8 + x^7 + x^6 + x + 1 (0x1C3).

    :param a: Field element (0..255).
    :param b: Field element (0..255).
    :return: Product in GF(2^8) (0..255).
    """
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi_bit = a & 0x80
        a = (a << 1) & 0xFF
        if hi_bit:
            a ^= 0xC3  # 0x1C3 mod x^8
        b >>= 1
    return p


def l_func(state: Sequence[int]) -> int:
    """
    Evaluate the linear functional l(a_15, ..., a_0) = sum(c_i * a_i) in GF(2^8).
    """
    val = 0
    for i in range(16):
        val ^= gf_mul(C_VEC[i], state[i])
    return val


def R(state: Sequence[int]) -> List[int]:
    """
    Shift register transformation R(a_15, ..., a_0) = l(a) || a_15 || ... || a_1.
    """
    return [l_func(state)] + list(state[:15])


def R_inv(state: Sequence[int]) -> List[int]:
    """
    Inverse shift register transformation R^-1(b_15, ..., b_0) = b_14 || ... || b_0 || l(b_14..b_0, b_15).
    """
    val = l_func(list(state[1:]) + [state[0]])
    return list(state[1:]) + [val]


def L(state: Sequence[int]) -> List[int]:
    """
    Linear transformation L(a) = R^16(a).
    """
    s = list(state)
    for _ in range(16):
        s = R(s)
    return s


def L_inv(state: Sequence[int]) -> List[int]:
    """
    Inverse linear transformation L^-1(a) = (R^-1)^16(a).
    """
    s = list(state)
    for _ in range(16):
        s = R_inv(s)
    return s


def S(state: Sequence[int]) -> List[int]:
    """
    Nonlinear transformation S(a) applying S-box pi to each byte.
    """
    return [PI[b] for b in state]


def S_inv(state: Sequence[int]) -> List[int]:
    """
    Inverse nonlinear transformation S^-1(a) applying inverse S-box pi^-1 to each byte.
    """
    return [PI_INV[b] for b in state]


def X(a: Sequence[int], b: Sequence[int]) -> List[int]:
    """
    Bitwise addition modulo 2: a ^ b.
    """
    return [x ^ y for x, y in zip(a, b)]


def F(c: Sequence[int], a: Sequence[int], b: Sequence[int]) -> Tuple[List[int], List[int]]:
    """
    Feistel round transformation F[C](A, B) = (L(S(A ^ C)) ^ B, A).
    """
    transformed = L(S(X(a, c)))
    return X(transformed, b), list(a)


def expand_keys(master_key: bytes) -> List[bytes]:
    """
    Derive 10 128-bit round keys from a 256-bit master key using 32 iteration constants.

    :param master_key: 32 bytes master key.
    :return: List of 10 16-byte round keys (K_1 ... K_10).
    """
    if len(master_key) != 32:
        raise ValueError(f"Master key must be exactly 32 bytes, got {len(master_key)}")

    k1 = list(master_key[:16])
    k2 = list(master_key[16:])
    round_keys: List[List[int]] = [k1, k2]

    # Precalculate 32 iteration constants C_i = L(Vec_128(i))
    consts: List[List[int]] = []
    for i in range(1, 33):
        v = [0] * 15 + [i]
        consts.append(L(v))

    a, b = k1, k2
    for j in range(4):
        for k in range(8):
            a, b = F(consts[8 * j + k], a, b)
        round_keys.append(a)
        round_keys.append(b)

    return [bytes(k) for k in round_keys]


# Precompute fast T-tables for high-speed streaming
# T_ENC[byte_index][byte_val] = L(0...pi[byte_val]...0) as (uint64_hi, uint64_lo)
T_ENC: List[List[Tuple[int, int]]] = []
for _pos in range(16):
    _tbl_pos = []
    for _b in range(256):
        _v = [0] * 16
        _v[_pos] = PI[_b]
        _res = bytes(L(_v))
        _hi = int.from_bytes(_res[:8], byteorder="big")
        _lo = int.from_bytes(_res[8:], byteorder="big")
        _tbl_pos.append((_hi, _lo))
    T_ENC.append(_tbl_pos)

# T_DEC[byte_index][byte_val] = L^-1(0...byte_val...0) as (uint64_hi, uint64_lo)
T_DEC: List[List[Tuple[int, int]]] = []
for _pos in range(16):
    _tbl_pos = []
    for _b in range(256):
        _v = [0] * 16
        _v[_pos] = _b
        _res = bytes(L_inv(_v))
        _hi = int.from_bytes(_res[:8], byteorder="big")
        _lo = int.from_bytes(_res[8:], byteorder="big")
        _tbl_pos.append((_hi, _lo))
    T_DEC.append(_tbl_pos)


class Kuznyechik:
    """
    Kuznyechik Block Cipher (ГОСТ Р 34.12-2015).
    Provides both reference mathematical transformations and high-speed T-table execution.
    """

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ValueError(f"Key must be exactly 32 bytes (256 bits), got {len(key)}")
        self._key = bytearray(key)
        self._round_keys: List[bytes] = expand_keys(bytes(self._key))

        # Precompute round keys as (uint64_hi, uint64_lo) tuples for fast operations
        self._fast_keys: List[Tuple[int, int]] = [
            (
                int.from_bytes(rk[:8], byteorder="big"),
                int.from_bytes(rk[8:], byteorder="big"),
            )
            for rk in self._round_keys
        ]

    def __del__(self) -> None:
        """Securely wipe key material upon destruction (CWE-226)."""
        if hasattr(self, "_key") and self._key is not None:
            secure_zero(self._key)

    @property
    def round_keys(self) -> List[bytes]:
        """Return copies of the 10 16-byte round keys."""
        return list(self._round_keys)

    def encrypt_block_naive(self, block: bytes) -> bytes:
        """
        Direct mathematical reference encryption of a single 16-byte block.
        E(a) = X[K_10] * L * S * X[K_9] * ... * L * S * X[K_1](a).
        """
        if len(block) != 16:
            raise ValueError(f"Block must be exactly 16 bytes, got {len(block)}")
        state = list(block)
        for i in range(9):
            state = L(S(X(state, self._round_keys[i])))
        return bytes(X(state, self._round_keys[9]))

    def decrypt_block_naive(self, block: bytes) -> bytes:
        """
        Direct mathematical reference decryption of a single 16-byte block.
        D(a) = X[K_1] * S^-1 * L^-1 * X[K_2] * ... * S^-1 * L^-1 * X[K_10](a).
        """
        if len(block) != 16:
            raise ValueError(f"Block must be exactly 16 bytes, got {len(block)}")
        state = list(block)
        state = X(state, self._round_keys[9])
        for i in range(8, -1, -1):
            state = X(S_inv(L_inv(state)), self._round_keys[i])
        return bytes(state)

    def encrypt_block(self, block: bytes) -> bytes:
        """
        Accelerated encryption of a 16-byte block using precomputed T-tables.
        """
        if len(block) != 16:
            raise ValueError(f"Block must be exactly 16 bytes, got {len(block)}")

        # Round 1..9
        curr = block
        for i in range(9):
            rk = self._round_keys[i]
            # S and L via T-table lookup
            h = 0
            l = 0
            for pos in range(16):
                th, tl = T_ENC[pos][curr[pos] ^ rk[pos]]
                h ^= th
                l ^= tl
            curr = h.to_bytes(8, byteorder="big") + l.to_bytes(8, byteorder="big")

        # Final key addition X[K_10]
        k10_h, k10_l = self._fast_keys[9]
        c_h = int.from_bytes(curr[:8], byteorder="big") ^ k10_h
        c_l = int.from_bytes(curr[8:], byteorder="big") ^ k10_l
        return c_h.to_bytes(8, byteorder="big") + c_l.to_bytes(8, byteorder="big")

    def decrypt_block(self, block: bytes) -> bytes:
        """
        Accelerated decryption of a 16-byte block using precomputed T-tables.
        """
        if len(block) != 16:
            raise ValueError(f"Block must be exactly 16 bytes, got {len(block)}")

        k10_h, k10_l = self._fast_keys[9]
        b_h = int.from_bytes(block[:8], byteorder="big") ^ k10_h
        b_l = int.from_bytes(block[8:], byteorder="big") ^ k10_l
        curr = b_h.to_bytes(8, byteorder="big") + b_l.to_bytes(8, byteorder="big")

        for i in range(8, -1, -1):
            # L^-1 via T_DEC lookup
            h = 0
            l = 0
            for pos in range(16):
                th, tl = T_DEC[pos][curr[pos]]
                h ^= th
                l ^= tl
            linv = h.to_bytes(8, byteorder="big") + l.to_bytes(8, byteorder="big")
            # S^-1
            s_inv_bytes = bytes(PI_INV[b] for b in linv)
            # XOR with K_i
            rk = self._round_keys[i]
            curr = bytes(x ^ y for x, y in zip(s_inv_bytes, rk))

        return curr
