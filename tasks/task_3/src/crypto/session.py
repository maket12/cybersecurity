"""Session and cryptographic key lifecycle management for IoT clients."""

from dataclasses import dataclass, field
import time
from typing import Optional, Dict

from tasks.task_3.src.crypto.crypto_engine import CryptoEngine


@dataclass
class ClientSession:
    """Represents an active security association between a device and the server."""
    device_id: bytes                    # 16-byte UUID of the client device
    psk: bytes                          # 32-byte Pre-Shared Master Key
    session_enc_key: Optional[bytes] = None   # 32-byte ephemeral key for Kuznyechik CTR
    session_auth_key: Optional[bytes] = None  # 32-byte ephemeral key for HMAC-SHA3-256
    nonce_c: Optional[bytes] = None           # 16-byte Client nonce
    nonce_s: Optional[bytes] = None           # 16-byte Server nonce
    challenge: Optional[bytes] = None         # 32-byte Handshake challenge
    expected_seq: int = 1                     # Strictly monotonic sequence tracker
    is_authenticated: bool = False            # True once handshake is successfully completed
    created_at: float = field(default_factory=time.time)
    last_seen_at: float = field(default_factory=time.time)
    trust_score: float = 1.0                  # Trust rating in [0.0, 1.0]

    def establish_keys(self, nonce_c: bytes, nonce_s: bytes) -> None:
        """Derive ephemeral session keys and transition session to authenticated state."""
        self.nonce_c = nonce_c
        self.nonce_s = nonce_s
        k_enc, k_auth = CryptoEngine.derive_session_keys(self.psk, nonce_c, nonce_s)
        self.session_enc_key = k_enc
        self.session_auth_key = k_auth
        self.is_authenticated = True
        self.last_seen_at = time.time()
        self.expected_seq = 1

    def reset_auth(self) -> None:
        """Securely wipe ephemeral session keys and revoke authenticated state."""
        if self.session_enc_key:
            buf = bytearray(self.session_enc_key)
            CryptoEngine.secure_zero(buf)
            self.session_enc_key = None

        if self.session_auth_key:
            buf = bytearray(self.session_auth_key)
            CryptoEngine.secure_zero(buf)
            self.session_auth_key = None

        self.nonce_c = None
        self.nonce_s = None
        self.challenge = None
        self.is_authenticated = False
        self.expected_seq = 1


class SessionManager:
    """In-memory thread-safe registry of client security sessions."""

    def __init__(self):
        self._sessions: Dict[bytes, ClientSession] = {}

    def register(self, device_id: bytes, psk: bytes) -> ClientSession:
        """Register a known device with its Pre-Shared Key (PSK)."""
        if len(device_id) != 16:
            raise ValueError("device_id must be exactly 16 bytes")
        if len(psk) != 32:
            raise ValueError("psk must be exactly 32 bytes")

        session = ClientSession(device_id=device_id, psk=psk)
        self._sessions[device_id] = session
        return session

    def get(self, device_id: bytes) -> Optional[ClientSession]:
        """Look up an existing session by device ID."""
        return self._sessions.get(device_id)

    def remove(self, device_id: bytes) -> None:
        """Remove and wipe a session."""
        session = self._sessions.pop(device_id, None)
        if session:
            session.reset_auth()

    def clear(self) -> None:
        """Wipe all sessions."""
        for session in self._sessions.values():
            session.reset_auth()
        self._sessions.clear()
