"""Unit tests for the SPTP (Secure Protocol for Telemetry & Protection) binary framing."""

import uuid
import time
import pytest
from tasks.task_3.src.protocol.constants import (
    MAGIC_BYTES,
    PROTOCOL_VERSION,
    HEADER_SIZE,
    MAC_SIZE,
    MessageType,
    PacketFlags,
    ErrorCode,
)
from tasks.task_3.src.protocol.packet import (
    SPTPHeader,
    SPTPPacket,
    serialize_packet,
    parse_packet,
    create_packet,
    ProtocolError,
)
from tasks.task_3.src.protocol.messages import (
    TelemetryPayload,
    CommandPayload,
    CommandAckPayload,
    HandshakeInitPayload,
    HandshakeChallengePayload,
    HandshakeAuthPayload,
)


def test_constants_definitions():
    """Verify core protocol constants and alignment sizes."""
    assert MAGIC_BYTES == b"SECT"
    assert PROTOCOL_VERSION == 1
    assert HEADER_SIZE == 38
    assert MAC_SIZE == 32
    assert MessageType.HANDSHAKE_INIT == 0x01
    assert MessageType.TELEMETRY == 0x10
    assert MessageType.COMMAND == 0x20
    assert ErrorCode.SUCCESS == 0x00


def test_packet_serialization_roundtrip():
    """Verify that a packet can be serialized to binary and parsed back accurately."""
    device_id = uuid.uuid4().bytes
    now_ms = int(time.time() * 1000)
    payload_data = b"Hello, Secure IoT Protocol!"
    mac_data = b"\xaa" * 32

    packet = SPTPPacket(
        header=SPTPHeader(
            magic=MAGIC_BYTES,
            version=PROTOCOL_VERSION,
            msg_type=MessageType.TELEMETRY,
            flags=PacketFlags.FLAG_ENCRYPTED,
            status=ErrorCode.SUCCESS,
            sequence_id=42,
            timestamp=now_ms,
            device_id=device_id,
            payload_length=len(payload_data),
        ),
        payload=payload_data,
        mac=mac_data,
    )

    raw_bytes = serialize_packet(packet)
    assert len(raw_bytes) == HEADER_SIZE + len(payload_data) + MAC_SIZE
    assert raw_bytes.startswith(MAGIC_BYTES)
    assert raw_bytes.endswith(mac_data)

    parsed_packet = parse_packet(raw_bytes)
    assert parsed_packet.header.magic == MAGIC_BYTES
    assert parsed_packet.header.version == PROTOCOL_VERSION
    assert parsed_packet.header.msg_type == MessageType.TELEMETRY
    assert parsed_packet.header.flags == PacketFlags.FLAG_ENCRYPTED
    assert parsed_packet.header.status == ErrorCode.SUCCESS
    assert parsed_packet.header.sequence_id == 42
    assert parsed_packet.header.timestamp == now_ms
    assert parsed_packet.header.device_id == device_id
    assert parsed_packet.header.payload_length == len(payload_data)
    assert parsed_packet.payload == payload_data
    assert parsed_packet.mac == mac_data


def test_packet_parsing_errors():
    """Verify guardrails against corrupted magic, too short packets, or oversized payloads."""
    # Too short
    with pytest.raises(ProtocolError, match="Packet too short"):
        parse_packet(b"SHORT")

    # Invalid magic
    corrupted_magic = b"WRNG" + b"\x00" * (HEADER_SIZE - 4 + MAC_SIZE)
    with pytest.raises(ProtocolError, match="Invalid magic"):
        parse_packet(corrupted_magic)

    # Inconsistent payload length
    valid_hdr = SPTPHeader(
        magic=MAGIC_BYTES,
        version=PROTOCOL_VERSION,
        msg_type=MessageType.TELEMETRY,
        flags=PacketFlags.FLAG_NONE,
        status=ErrorCode.SUCCESS,
        sequence_id=1,
        timestamp=int(time.time() * 1000),
        device_id=uuid.uuid4().bytes,
        payload_length=50,  # Claims 50 bytes
    )
    raw_packet_short_payload = serialize_packet(SPTPPacket(header=valid_hdr, payload=b"short", mac=b"\x00" * 32))
    # Alter the raw bytes to actually be shorter than claimed
    truncated = raw_packet_short_payload[:HEADER_SIZE + 5 + MAC_SIZE]
    with pytest.raises(ProtocolError, match="Payload length mismatch"):
        parse_packet(truncated)


def test_telemetry_payload_serialization():
    """Verify binary packing of sensor readings."""
    telemetry = TelemetryPayload(
        temperature=23.75,
        humidity=48.2,
        pressure=1013.25,
        battery_pct=94.5,
        accel_x=0.02,
        accel_y=-0.15,
        accel_z=9.81,
        device_status=1,
    )
    raw = telemetry.to_bytes()
    restored = TelemetryPayload.from_bytes(raw)
    assert pytest.approx(restored.temperature, 0.01) == 23.75
    assert pytest.approx(restored.humidity, 0.01) == 48.2
    assert pytest.approx(restored.pressure, 0.01) == 1013.25
    assert pytest.approx(restored.battery_pct, 0.01) == 94.5
    assert pytest.approx(restored.accel_z, 0.01) == 9.81
    assert restored.device_status == 1


def test_command_payload_serialization():
    """Verify binary packing of server commands."""
    cmd = CommandPayload(
        command_id=101,
        target_mode=2,  # e.g., POWER_SAVING
        polling_interval_ms=5000,
        flags=0,
    )
    raw = cmd.to_bytes()
    restored = CommandPayload.from_bytes(raw)
    assert restored.command_id == 101
    assert restored.target_mode == 2
    assert restored.polling_interval_ms == 5000
    assert restored.flags == 0


def test_command_ack_serialization():
    """Verify command acknowledgement payload."""
    ack = CommandAckPayload(
        command_id=101,
        status_code=ErrorCode.SUCCESS,
        applied_mode=2,
        applied_interval_ms=5000,
    )
    raw = ack.to_bytes()
    restored = CommandAckPayload.from_bytes(raw)
    assert restored.command_id == 101
    assert restored.status_code == ErrorCode.SUCCESS
    assert restored.applied_mode == 2
    assert restored.applied_interval_ms == 5000


def test_handshake_payloads():
    """Verify handshake phase payloads (Client Nonce, Server Nonce/Challenge, Auth)."""
    nonce_c = b"\x01" * 16
    init_msg = HandshakeInitPayload(client_nonce=nonce_c, protocol_subversion=1)
    init_bytes = init_msg.to_bytes()
    restored_init = HandshakeInitPayload.from_bytes(init_bytes)
    assert restored_init.client_nonce == nonce_c
    assert restored_init.protocol_subversion == 1

    nonce_s = b"\x02" * 16
    challenge = b"\x03" * 32
    chal_msg = HandshakeChallengePayload(server_nonce=nonce_s, challenge=challenge)
    chal_bytes = chal_msg.to_bytes()
    restored_chal = HandshakeChallengePayload.from_bytes(chal_bytes)
    assert restored_chal.server_nonce == nonce_s
    assert restored_chal.challenge == challenge

    client_proof = b"\x04" * 32
    auth_msg = HandshakeAuthPayload(client_proof=client_proof)
    auth_bytes = auth_msg.to_bytes()
    restored_auth = HandshakeAuthPayload.from_bytes(auth_bytes)
    assert restored_auth.client_proof == client_proof
