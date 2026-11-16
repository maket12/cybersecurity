"""
Comprehensive unit tests and official RFC 7801 Known-Answer Tests (KAT)
for the Kuznyechik (ГОСТ Р 34.12-2015) symmetric block cipher.
"""

import pytest
from tasks.task_2.src.kuznyechik import (
    gf_mul,
    l_func,
    R,
    R_inv,
    L,
    L_inv,
    S,
    S_inv,
    Kuznyechik,
    PI,
    PI_INV,
)


# Official RFC 7801 Section 5 Known-Answer Test (KAT) Vectors
RFC_KEY = bytes.fromhex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
RFC_PT = bytes.fromhex("1122334455667700ffeeddccbbaa9988")
RFC_CT = bytes.fromhex("7f679d90bebc24305a468d42b9d4edcd")
RFC_C1 = bytes.fromhex("6ea276726c487ab85d27bd10dd849401")


def test_s_box_invertibility() -> None:
    for b in range(256):
        assert PI_INV[PI[b]] == b
    sample_state = list(range(16))
    assert S_inv(S(sample_state)) == sample_state


def test_r_register_invertibility() -> None:
    sample = list(range(1, 17))
    shifted = R(sample)
    recovered = R_inv(shifted)
    assert recovered == sample


def test_l_transformation_invertibility() -> None:
    sample = list(range(1, 17))
    transformed = L(sample)
    recovered = L_inv(transformed)
    assert recovered == sample


def test_round_constant_c1_rfc7801() -> None:
    v = [0] * 15 + [1]
    c1 = bytes(L(v))
    assert c1 == RFC_C1


def test_rfc7801_block_encrypt() -> None:
    cipher = Kuznyechik(RFC_KEY)
    ct = cipher.encrypt_block(RFC_PT)
    assert ct == RFC_CT


def test_rfc7801_block_decrypt() -> None:
    cipher = Kuznyechik(RFC_KEY)
    pt = cipher.decrypt_block(RFC_CT)
    assert pt == RFC_PT


def test_fast_and_naive_equivalence() -> None:
    cipher = Kuznyechik(RFC_KEY)
    test_block = b"KuznyechikTest16"
    
    # Naive vs Fast T-table encrypt
    naive_ct = cipher.encrypt_block_naive(test_block)
    fast_ct = cipher.encrypt_block(test_block)
    assert naive_ct == fast_ct

    # Naive vs Fast T-table decrypt
    naive_pt = cipher.decrypt_block_naive(fast_ct)
    fast_pt = cipher.decrypt_block(fast_ct)
    assert naive_pt == test_block
    assert fast_pt == test_block


def test_invalid_key_length() -> None:
    with pytest.raises(ValueError, match="Key must be exactly 32 bytes"):
        Kuznyechik(b"short_key")


def test_invalid_block_length() -> None:
    cipher = Kuznyechik(RFC_KEY)
    with pytest.raises(ValueError, match="Block must be exactly 16 bytes"):
        cipher.encrypt_block(b"invalid_length")
    with pytest.raises(ValueError, match="Block must be exactly 16 bytes"):
        cipher.decrypt_block(b"invalid_length")
