"""Unit tests for the Intrusion Detection & Prevention System (IDS/IPS)."""

import time
import pytest
from tasks.task_3.src.crypto.session import ClientSession
from tasks.task_3.src.crypto.crypto_engine import CryptoEngine
from tasks.task_3.src.protocol.constants import (
    MAGIC_BYTES,
    PROTOCOL_VERSION,
    MessageType,
    PacketFlags,
    ErrorCode,
    MAC_SIZE,
)
from tasks.task_3.src.protocol.packet import SPTPHeader, SPTPPacket, create_packet
from tasks.task_3.src.protocol.messages import TelemetryPayload
from tasks.task_3.src.server.ids import IntrusionDetector, SecurityViolation


@pytest.fixture
def auth_session():
    """Create an authenticated session for testing."""
    dev_id = b"\x11" * 16
    psk = b"\x22" * 32
    session = ClientSession(device_id=dev_id, psk=psk)
    session.establish_keys(nonce_c=b"\x33" * 16, nonce_s=b"\x44" * 16)
    return session


def make_valid_packet(session: ClientSession, seq_id: int, payload: bytes = b"test") -> SPTPPacket:
    """Helper to create a fully valid signed packet."""
    now_ms = int(time.time() * 1000)
    hdr = SPTPHeader(
        magic=MAGIC_BYTES,
        version=PROTOCOL_VERSION,
        msg_type=MessageType.TELEMETRY,
        flags=PacketFlags.FLAG_ENCRYPTED,
        status=ErrorCode.SUCCESS,
        sequence_id=seq_id,
        timestamp=now_ms,
        device_id=session.device_id,
        payload_length=len(payload),
    )
    mac = CryptoEngine.compute_hmac(session.session_auth_key, hdr.to_bytes() + payload)
    return SPTPPacket(header=hdr, payload=payload, mac=mac)


def test_valid_packet_passes_inspection(auth_session):
    """Verify clean packet passes all IDS checks without violation."""
    detector = IntrusionDetector()
    pkt = make_valid_packet(auth_session, seq_id=1)

    # Should not raise any exception
    detector.inspect_packet(auth_session, pkt)
    assert auth_session.expected_seq == 2


def test_anti_replay_attack_detection(auth_session):
    """Verify duplicate and backward sequence numbers are detected as Replay Attacks."""
    detector = IntrusionDetector()
    pkt1 = make_valid_packet(auth_session, seq_id=1)
    detector.inspect_packet(auth_session, pkt1)
    assert auth_session.expected_seq == 2

    # Replay packet 1
    with pytest.raises(SecurityViolation, match="Replay attack detected"):
        detector.inspect_packet(auth_session, pkt1)

    # Backward sequence ID (e.g. 0)
    pkt_old = make_valid_packet(auth_session, seq_id=0)
    with pytest.raises(SecurityViolation, match="Replay attack detected"):
        detector.inspect_packet(auth_session, pkt_old)


def test_packet_tampering_detection(auth_session):
    """Verify bit-flip or corrupted payload / header is detected by HMAC failure."""
    detector = IntrusionDetector()
    pkt = make_valid_packet(auth_session, seq_id=1, payload=b"original")

    # Flip one byte in payload
    tampered_payload = b"originaL"
    tampered_pkt = SPTPPacket(header=pkt.header, payload=tampered_payload, mac=pkt.mac)

    with pytest.raises(SecurityViolation, match="Integrity/HMAC check failed"):
        detector.inspect_packet(auth_session, tampered_pkt)


def test_timestamp_drift_detection(auth_session):
    """Verify packets with excessive timestamp skew (e.g. 5 minutes in past/future) are flagged."""
    detector = IntrusionDetector(max_drift_ms=10000)
    old_time_ms = int((time.time() - 60) * 1000)  # 60s in the past

    hdr = SPTPHeader(
        magic=MAGIC_BYTES,
        version=PROTOCOL_VERSION,
        msg_type=MessageType.TELEMETRY,
        flags=PacketFlags.FLAG_NONE,
        status=ErrorCode.SUCCESS,
        sequence_id=1,
        timestamp=old_time_ms,
        device_id=auth_session.device_id,
        payload_length=4,
    )
    payload = b"data"
    mac = CryptoEngine.compute_hmac(auth_session.session_auth_key, hdr.to_bytes() + payload)
    stale_pkt = SPTPPacket(header=hdr, payload=payload, mac=mac)

    with pytest.raises(SecurityViolation, match="Timestamp drift exceeded"):
        detector.inspect_packet(auth_session, stale_pkt)


def test_rate_limiting_dos_protection(auth_session):
    """Verify rapid-fire spam exceeding burst capacity triggers Rate Limit violation."""
    detector = IntrusionDetector(rate_per_sec=5.0, burst_capacity=5.0)

    # Burst of 5 should succeed
    for i in range(1, 6):
        pkt = make_valid_packet(auth_session, seq_id=i)
        detector.inspect_packet(auth_session, pkt)

    # 6th packet in immediate succession should trigger rate limit
    pkt6 = make_valid_packet(auth_session, seq_id=6)
    with pytest.raises(SecurityViolation, match="Rate limit exceeded"):
        detector.inspect_packet(auth_session, pkt6)


def test_telemetry_sanity_validation():
    """Verify physical bounds and abrupt spike detection for sensors."""
    detector = IntrusionDetector()

    # Valid telemetry
    t1 = TelemetryPayload(22.0, 50.0, 1013.0, 95.0, 0.0, 0.0, 9.8, 1)
    detector.check_telemetry_sanity(None, t1)

    # Physically impossible temperature (120C)
    t_hot = TelemetryPayload(120.0, 50.0, 1013.0, 95.0, 0.0, 0.0, 9.8, 1)
    with pytest.raises(SecurityViolation, match="Physical invariant violated"):
        detector.check_telemetry_sanity(None, t_hot)

    # Abrupt jump (+50C from t1)
    t_spike = TelemetryPayload(75.0, 50.0, 1013.0, 95.0, 0.0, 0.0, 9.8, 1)
    with pytest.raises(SecurityViolation, match="Abrupt sensor spike"):
        detector.check_telemetry_sanity(t1, t_spike)
