"""Zero-Trust Reputation and Security Scoring Engine for IoT devices."""

from enum import Enum
from typing import Tuple

from tasks.task_3.src.crypto.session import ClientSession


class TrustLevel(Enum):
    """Categorical trust levels governing device privileges and quarantine."""
    TRUSTED = "TRUSTED"         # Normal operation: full telemetry accepted, commands sent
    SUSPICIOUS = "SUSPICIOUS"   # Minor anomalies: telemetry monitored, commands delayed
    UNTRUSTED = "UNTRUSTED"     # Severe violations: commands blocked, re-auth required
    BANNED = "BANNED"           # Critical compromise: connection terminated, isolated


# Security penalty values
PENALTY_AUTH_FAIL: float = 0.50
PENALTY_REPLAY: float = 0.40
PENALTY_TAMPER: float = 0.50
PENALTY_TIMESTAMP_DRIFT: float = 0.20
PENALTY_RATE_LIMIT: float = 0.25
PENALTY_SANITY_SPIKE: float = 0.30

# Gradual trust recovery per successful valid transaction
REWARD_VALID_PACKET: float = 0.02


class TrustEngine:
    """Manages dynamic trust scoring, lifecycle transitions, and access enforcement."""

    @staticmethod
    def get_level(score: float) -> TrustLevel:
        """Map continuous numeric score in [0.0, 1.0] to TrustLevel."""
        if score >= 0.80:
            return TrustLevel.TRUSTED
        elif score >= 0.50:
            return TrustLevel.SUSPICIOUS
        elif score >= 0.20:
            return TrustLevel.UNTRUSTED
        else:
            return TrustLevel.BANNED

    @classmethod
    def apply_penalty(
        cls, session: ClientSession, reason: str, amount: float
    ) -> Tuple[float, TrustLevel]:
        """Deduct trust score upon detection of anomalous or malicious action."""
        new_score = max(0.0, session.trust_score - amount)
        session.trust_score = round(new_score, 4)
        level = cls.get_level(session.trust_score)
        return session.trust_score, level

    @classmethod
    def record_success(cls, session: ClientSession) -> Tuple[float, TrustLevel]:
        """Reward trust score marginally upon receiving a valid, authenticated packet."""
        new_score = min(1.0, session.trust_score + REWARD_VALID_PACKET)
        session.trust_score = round(new_score, 4)
        level = cls.get_level(session.trust_score)
        return session.trust_score, level

    @classmethod
    def restore_trust_on_reauth(cls, session: ClientSession) -> Tuple[float, TrustLevel]:
        """Restore trust score to probationary state (0.85) after full challenge-response."""
        session.trust_score = 0.85
        return session.trust_score, TrustLevel.TRUSTED

    @classmethod
    def can_process_telemetry(cls, session: ClientSession) -> bool:
        """Allow telemetry processing only if device is TRUSTED or SUSPICIOUS."""
        return cls.get_level(session.trust_score) in (TrustLevel.TRUSTED, TrustLevel.SUSPICIOUS)

    @classmethod
    def can_dispatch_command(cls, session: ClientSession) -> bool:
        """Allow sending sensitive control commands only to fully TRUSTED devices."""
        return cls.get_level(session.trust_score) == TrustLevel.TRUSTED

    @classmethod
    def requires_reauth(cls, session: ClientSession) -> bool:
        """Check if device has fallen into UNTRUSTED state requiring challenge renewal."""
        return cls.get_level(session.trust_score) == TrustLevel.UNTRUSTED

    @classmethod
    def is_banned(cls, session: ClientSession) -> bool:
        """Check if device is irrevocably quarantined or banned."""
        return cls.get_level(session.trust_score) == TrustLevel.BANNED
