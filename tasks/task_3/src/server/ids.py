"""Intrusion Detection & Prevention System (IDS/IPS) for the SPTP IoT Server."""

import time
from typing import Dict, Optional

from tasks.task_3.src.crypto.session import ClientSession
from tasks.task_3.src.crypto.crypto_engine import CryptoEngine
from tasks.task_3.src.protocol.constants import (
    MAGIC_BYTES,
    PROTOCOL_VERSION,
    ErrorCode,
)
from tasks.task_3.src.protocol.packet import SPTPPacket
from tasks.task_3.src.protocol.messages import TelemetryPayload
from tasks.task_3.src.server.trust_engine import (
    PENALTY_REPLAY,
    PENALTY_TAMPER,
    PENALTY_TIMESTAMP_DRIFT,
    PENALTY_RATE_LIMIT,
    PENALTY_SANITY_SPIKE,
)


class SecurityViolation(Exception):
    """Raised when an incoming packet violates protocol integrity, anti-replay, or invariants."""
    def __init__(self, message: str, error_code: ErrorCode, penalty: float):
        super().__init__(message)
        self.message = message
        self.error_code = error_code
        self.penalty = penalty


class TokenBucket:
    """Token Bucket rate limiter for DoS / flood mitigation."""

    def __init__(self, rate: float, capacity: float):
        self.rate = rate          # Tokens added per second
        self.capacity = capacity  # Maximum burst capacity
        self.tokens = capacity
        self.last_update = time.monotonic()

    def consume(self, amount: float = 1.0) -> bool:
        now = time.monotonic()
        elapsed = now - self.last_update
        self.last_update = now

        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
        if self.tokens >= amount:
            self.tokens -= amount
            return True
        return False


class IntrusionDetector:
    """
    Multi-layered IDS / IPS defense engine:
    1. Anti-Replay: strictly monotonic sequence ID validation
    2. Cryptographic Integrity: constant-time HMAC-SHA3-256 verification (Anti-tamper)
    3. Temporal Validity: timestamp drift boundary verification
    4. DoS / Flood Mitigation: per-device token-bucket rate limiting
    5. Sensor Sanity: physical invariant checking and sudden anomaly spike detection
    """

    def __init__(
        self,
        max_drift_ms: int = 30000,
        rate_per_sec: float = 10.0,
        burst_capacity: float = 20.0,
    ):
        self.max_drift_ms = max_drift_ms
        self.rate_per_sec = rate_per_sec
        self.burst_capacity = burst_capacity
        self._buckets: Dict[bytes, TokenBucket] = {}

    def _get_bucket(self, device_id: bytes) -> TokenBucket:
        if device_id not in self._buckets:
            self._buckets[device_id] = TokenBucket(self.rate_per_sec, self.burst_capacity)
        return self._buckets[device_id]

    def inspect_packet(self, session: ClientSession, packet: SPTPPacket) -> None:
        """Run all security checks against the received packet."""
        hdr = packet.header

        # 1. Magic bytes and protocol version validation
        if hdr.magic != MAGIC_BYTES:
            raise SecurityViolation("Invalid magic bytes", ErrorCode.ERR_MAGIC, PENALTY_TAMPER)
        if hdr.version != PROTOCOL_VERSION:
            raise SecurityViolation("Unsupported protocol version", ErrorCode.ERR_VERSION, PENALTY_TAMPER)

        # 2. Rate limiting check (Token bucket per client)
        bucket = self._get_bucket(session.device_id)
        if not bucket.consume(1.0):
            raise SecurityViolation(
                f"Rate limit exceeded for device {session.device_id.hex()[:8]}",
                ErrorCode.ERR_RATE_LIMIT,
                PENALTY_RATE_LIMIT,
            )

        # 3. Anti-Replay / Sequence Counter validation
        if session.is_authenticated:
            if hdr.sequence_id < session.expected_seq:
                raise SecurityViolation(
                    f"Replay attack detected: sequence_id {hdr.sequence_id} < expected {session.expected_seq}",
                    ErrorCode.ERR_REPLAY,
                    PENALTY_REPLAY,
                )
            if hdr.sequence_id != session.expected_seq:
                raise SecurityViolation(
                    f"Replay attack detected: sequence gap/out-of-order {hdr.sequence_id} != expected {session.expected_seq}",
                    ErrorCode.ERR_REPLAY,
                    PENALTY_REPLAY,
                )

        # 4. Timestamp drift check
        now_ms = int(time.time() * 1000)
        drift = abs(now_ms - hdr.timestamp)
        if drift > self.max_drift_ms:
            raise SecurityViolation(
                f"Timestamp drift exceeded: {drift}ms > {self.max_drift_ms}ms",
                ErrorCode.ERR_REPLAY,
                PENALTY_TIMESTAMP_DRIFT,
            )

        # 5. Cryptographic Integrity / HMAC verification
        auth_key = session.session_auth_key if session.is_authenticated else session.psk
        signed_data = hdr.to_bytes() + packet.payload
        if not CryptoEngine.verify_hmac(auth_key, signed_data, packet.mac):
            raise SecurityViolation(
                "Integrity/HMAC check failed: packet modified in transit or invalid key",
                ErrorCode.ERR_TAMPERED,
                PENALTY_TAMPER,
            )

        # Success: increment monotonic expected sequence counter
        if session.is_authenticated:
            session.expected_seq += 1

    def check_telemetry_sanity(
        self, last: Optional[TelemetryPayload], current: TelemetryPayload
    ) -> None:
        """Validate physical bounds and detect impossible sudden reading jumps."""
        # Physical bounds invariant check
        if not (-40.0 <= current.temperature <= 85.0):
            raise SecurityViolation(
                f"Physical invariant violated: temperature {current.temperature:.1f}C out of bounds [-40, 85]",
                ErrorCode.ERR_SANITY_FAIL,
                PENALTY_SANITY_SPIKE,
            )
        if not (0.0 <= current.humidity <= 100.0):
            raise SecurityViolation(
                f"Physical invariant violated: humidity {current.humidity:.1f}% out of bounds [0, 100]",
                ErrorCode.ERR_SANITY_FAIL,
                PENALTY_SANITY_SPIKE,
            )
        if not (300.0 <= current.pressure <= 1100.0):
            raise SecurityViolation(
                f"Physical invariant violated: pressure {current.pressure:.1f} hPa out of bounds [300, 1100]",
                ErrorCode.ERR_SANITY_FAIL,
                PENALTY_SANITY_SPIKE,
            )
        if not (0.0 <= current.battery_pct <= 100.0):
            raise SecurityViolation(
                f"Physical invariant violated: battery {current.battery_pct:.1f}% out of bounds [0, 100]",
                ErrorCode.ERR_SANITY_FAIL,
                PENALTY_SANITY_SPIKE,
            )

        # Anomaly / Sudden spike check
        if last is not None:
            temp_delta = abs(current.temperature - last.temperature)
            if temp_delta > 30.0:
                raise SecurityViolation(
                    f"Abrupt sensor spike: temperature jumped by {temp_delta:.1f}C",
                    ErrorCode.ERR_SANITY_FAIL,
                    PENALTY_SANITY_SPIKE,
                )
            hum_delta = abs(current.humidity - last.humidity)
            if hum_delta > 50.0:
                raise SecurityViolation(
                    f"Abrupt sensor spike: humidity jumped by {hum_delta:.1f}%",
                    ErrorCode.ERR_SANITY_FAIL,
                    PENALTY_SANITY_SPIKE,
                )
