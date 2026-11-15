"""Unit tests for the Cryptographic Engine and Session Key Management."""

import secrets
import pytest
from tasks.task_3.src.crypto.crypto_engine import CryptoEngine
from tasks.task_3.src.crypto.session import ClientSession, SessionManager


def test_hmac_computation_and_verification():
    """Verify HMAC-SHA3-256 calculation and constant-time verification."""
    key = b"secret_master_key_32_bytes_long!"
    msg = b"Secure IoT Telemetry packet content"

    mac = CryptoEngine.compute_hmac(key, msg)
    assert len(mac) == 32
    assert isinstance(mac, bytes)

    # Verification passes
    assert CryptoEngine.verify_hmac(key, msg, mac) is True

    # Tampered message fails
    tampered_msg = b"Secure IoT Telemetry packet contens"
    assert CryptoEngine.verify_hmac(key, tampered_msg, mac) is False

    # Tampered key fails
    wrong_key = b"wrong_master_key_32_bytes_long!!"
    assert CryptoEngine.verify_hmac(wrong_key, msg, mac) is False

    # Tampered MAC fails
    tampered_mac = bytearray(mac)
    tampered_mac[0] ^= 0x01
    assert CryptoEngine.verify_hmac(key, msg, bytes(tampered_mac)) is False


def test_session_key_derivation():
    """Verify that different nonces derive unique 32-byte encryption and authentication keys."""
    psk = b"pre_shared_device_master_key_32"
    nonce_c = b"\x01" * 16
    nonce_s = b"\x02" * 16

    k_enc1, k_auth1 = CryptoEngine.derive_session_keys(psk, nonce_c, nonce_s)
    assert len(k_enc1) == 32
    assert len(k_auth1) == 32
    assert k_enc1 != k_auth1
    assert k_enc1 != psk

    # Determinism: same inputs yield same keys
    k_enc2, k_auth2 = CryptoEngine.derive_session_keys(psk, nonce_c, nonce_s)
    assert k_enc1 == k_enc2
    assert k_auth1 == k_auth2

    # Changing server nonce yields completely distinct session keys (forward secrecy)
    nonce_s2 = b"\x03" * 16
    k_enc3, k_auth3 = CryptoEngine.derive_session_keys(psk, nonce_c, nonce_s2)
    assert k_enc1 != k_enc3
    assert k_auth1 != k_auth3


def test_kuznyechik_ctr_encryption_decryption():
    """Verify ГОСТ «Кузнечик» CTR payload encryption and decryption."""
    key = secrets.token_bytes(32)
    plaintext = b"Temperature: 24.5C, Humidity: 50%, Status: OK - Virtual IoT"

    ciphertext = CryptoEngine.encrypt_payload(key, plaintext)
    # Ciphertext must contain 8 bytes nonce prefix + encrypted payload
    assert len(ciphertext) == 8 + len(plaintext)
    assert ciphertext != plaintext

    decrypted = CryptoEngine.decrypt_payload(key, ciphertext)
    assert decrypted == plaintext


def test_nonce_generation():
    """Verify Fortuna CSPRNG nonce generation."""
    nonce1 = CryptoEngine.generate_nonce(16)
    nonce2 = CryptoEngine.generate_nonce(16)
    assert len(nonce1) == 16
    assert len(nonce2) == 16
    assert nonce1 != nonce2


def test_client_session_lifecycle():
    """Verify ClientSession state transitions and key wiping."""
    device_id = b"\xaa" * 16
    psk = b"pre_shared_device_master_key_32"
    session = ClientSession(device_id=device_id, psk=psk)

    assert session.is_authenticated is False
    assert session.session_enc_key is None
    assert session.session_auth_key is None

    session.establish_keys(nonce_c=b"\x01" * 16, nonce_s=b"\x02" * 16)
    assert session.is_authenticated is True
    assert session.session_enc_key is not None
    assert session.session_auth_key is not None

    session.reset_auth()
    assert session.is_authenticated is False
    assert session.session_enc_key is None
    assert session.session_auth_key is None
