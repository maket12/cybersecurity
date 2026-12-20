"""Client-side IDS/IPS for verifying server authenticity, integrity, and commands."""

from __future__ import annotations

from dataclasses import dataclass
import time
from typing import Optional, Set

from tasks.task_3.src.crypto.crypto_engine import CryptoEngine
from tasks.task_3.src.protocol.constants import (
    DeviceMode,
    ErrorCode,
    MAGIC_BYTES,
    MAX_PAYLOAD_SIZE,
    MessageType,
    PROTOCOL_VERSION,
)
from tasks.task_3.src.protocol.messages import CommandPayload
from tasks.task_3.src.protocol.packet import SPTPPacket


MIN_POLLING_INTERVAL_MS = 100
MAX_POLLING_INTERVAL_MS = 60_000
DEFAULT_MAX_CLOCK_SKEW_MS = 30_000


@dataclass(frozen=True)
class ValidationResult:
    """Result of a client-side security check."""

    ok: bool
    error_code: ErrorCode = ErrorCode.SUCCESS
    reason: str = "OK"


class ClientIDS:
    """Protects the SPTP client from rogue servers, MITM tampering, replays, and unsafe commands."""

    def __init__(
        self,
        expected_device_id: bytes,
        max_clock_skew_ms: int = DEFAULT_MAX_CLOCK_SKEW_MS,
    ) -> None:
        if len(expected_device_id) != 16:
            raise ValueError("expected_device_id must be 16 bytes")
        self.expected_device_id = expected_device_id
        self.max_clock_skew_ms = max_clock_skew_ms
        self._last_server_seq: Optional[int] = None
        self._seen_command_ids: Set[int] = set()

    def reset_session(self) -> None:
        """Clear per-session anti-replay state after disconnect or re-authentication."""
        self._last_server_seq = None
        self._seen_command_ids.clear()

    def validate_header(self, packet: SPTPPacket) -> ValidationResult:
        """Check magic bytes, protocol version, device UUID, and payload size."""
        hdr = packet.header
        if hdr.magic != MAGIC_BYTES:
            return ValidationResult(False, ErrorCode.ERR_MAGIC, "Invalid magic bytes from server")
        if hdr.version != PROTOCOL_VERSION:
            return ValidationResult(False, ErrorCode.ERR_VERSION, f"Unsupported version: {hdr.version}")
        if hdr.device_id != self.expected_device_id:
            return ValidationResult(False, ErrorCode.ERR_UNKNOWN_DEVICE, "Server packet targets another device UUID")
        if len(packet.payload) > MAX_PAYLOAD_SIZE:
            return ValidationResult(False, ErrorCode.ERR_PAYLOAD_TOO_LARGE, "Payload exceeds MAX_PAYLOAD_SIZE")
        if hdr.payload_length != len(packet.payload):
            return ValidationResult(False, ErrorCode.ERR_TAMPERED, "Header payload_length mismatch")
        return ValidationResult(True)

    def verify_server_handshake_packet(
        self,
        packet: SPTPPacket,
        psk: bytes,
        expected_type: MessageType,
    ) -> ValidationResult:
        """Authenticate the server during handshake using HMAC-SHA3-256 with PSK."""
        hdr_check = self.validate_header(packet)
        if not hdr_check.ok:
            return hdr_check

        if packet.header.msg_type != expected_type:
            return ValidationResult(
                False,
                ErrorCode.ERR_AUTH_FAIL,
                f"Expected {expected_type.name}, got {packet.header.msg_type}",
            )

        data = packet.header.to_bytes() + packet.payload
        if not CryptoEngine.verify_hmac(psk, data, packet.mac):
            return ValidationResult(
                False,
                ErrorCode.ERR_AUTH_FAIL,
                "Server handshake HMAC-SHA3-256 verification failed (possible rogue server/MITM)",
            )

        return self._check_timestamp(packet.header.timestamp)

    def verify_session_packet(self, packet: SPTPPacket, session_auth_key: bytes) -> ValidationResult:
        """Verify HMAC, timestamp freshness, and anti-replay sequence ID for a session packet."""
        hdr_check = self.validate_header(packet)
        if not hdr_check.ok:
            return hdr_check

        data = packet.header.to_bytes() + packet.payload
        if not CryptoEngine.verify_hmac(session_auth_key, data, packet.mac):
            return ValidationResult(
                False,
                ErrorCode.ERR_TAMPERED,
                "Session packet HMAC-SHA3-256 mismatch (tampering detected)",
            )

        ts_check = self._check_timestamp(packet.header.timestamp)
        if not ts_check.ok:
            return ts_check

        seq = packet.header.sequence_id
        if self._last_server_seq is not None and seq <= self._last_server_seq:
            return ValidationResult(
                False,
                ErrorCode.ERR_REPLAY,
                f"Replayed or out-of-order server sequence_id={seq} (last={self._last_server_seq})",
            )
        self._last_server_seq = seq
        return ValidationResult(True)

    def validate_command(self, cmd: CommandPayload) -> ValidationResult:
        """Validate command parameters to prevent unsafe or replayed directives."""
        if cmd.command_id in self._seen_command_ids:
            return ValidationResult(
                False,
                ErrorCode.ERR_REPLAY,
                f"Duplicate command_id={cmd.command_id}",
            )
        try:
            DeviceMode(cmd.target_mode)
        except ValueError:
            return ValidationResult(
                False,
                ErrorCode.ERR_INVALID_COMMAND,
                f"Unknown target mode: {cmd.target_mode}",
            )
        if not (MIN_POLLING_INTERVAL_MS <= cmd.polling_interval_ms <= MAX_POLLING_INTERVAL_MS):
            return ValidationResult(
                False,
                ErrorCode.ERR_INVALID_COMMAND,
                f"Polling interval out of safe bounds: {cmd.polling_interval_ms} ms",
            )
        self._seen_command_ids.add(cmd.command_id)
        return ValidationResult(True)

    def _check_timestamp(self, timestamp_ms: int) -> ValidationResult:
        now_ms = int(time.time() * 1000)
        skew = abs(now_ms - timestamp_ms)
        if skew > self.max_clock_skew_ms:
            return ValidationResult(
                False,
                ErrorCode.ERR_REPLAY,
                f"Timestamp skew too large: {skew} ms (limit {self.max_clock_skew_ms} ms)",
            )
        return ValidationResult(True)
