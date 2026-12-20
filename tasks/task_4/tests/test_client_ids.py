"""Unit tests for ClientIDS server authentication, anti-replay, and command validation."""

import time

from tasks.task_3.src.crypto.crypto_engine import CryptoEngine
from tasks.task_3.src.protocol.constants import (
    DeviceMode,
    ErrorCode,
    MAGIC_BYTES,
    MessageType,
    PacketFlags,
    PROTOCOL_VERSION,
)
from tasks.task_3.src.protocol.messages import CommandPayload
from tasks.task_3.src.protocol.packet import SPTPHeader, SPTPPacket
from tasks.task_4.src.client_ids import ClientIDS

DEVICE_ID = bytes.fromhex("11223344556677889900aabbccddeeff")
PSK = bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
WRONG_PSK = b"\xaa" * 32


def _make_packet(
    msg_type: MessageType,
    payload: bytes,
    key: bytes,
    seq: int = 1,
    ts_offset_ms: int = 0,
    device_id: bytes = DEVICE_ID,
) -> SPTPPacket:
    hdr = SPTPHeader(
        magic=MAGIC_BYTES,
        version=PROTOCOL_VERSION,
        msg_type=msg_type,
        flags=PacketFlags.FLAG_ENCRYPTED,
        status=ErrorCode.SUCCESS,
        sequence_id=seq,
        timestamp=int(time.time() * 1000) + ts_offset_ms,
        device_id=device_id,
        payload_length=len(payload),
    )
    mac = CryptoEngine.compute_hmac(key, hdr.to_bytes() + payload)
    return SPTPPacket(header=hdr, payload=payload, mac=mac)


def test_server_handshake_auth_valid_and_invalid() -> None:
    ids = ClientIDS(DEVICE_ID)
    good = _make_packet(MessageType.HANDSHAKE_CHALLENGE, b"\x01" * 48, PSK, seq=0)
    assert ids.verify_server_handshake_packet(good, PSK, MessageType.HANDSHAKE_CHALLENGE).ok is True

    rogue = _make_packet(MessageType.HANDSHAKE_CHALLENGE, b"\x01" * 48, WRONG_PSK, seq=0)
    res = ids.verify_server_handshake_packet(rogue, PSK, MessageType.HANDSHAKE_CHALLENGE)
    assert res.ok is False
    assert res.error_code == ErrorCode.ERR_AUTH_FAIL


def test_session_packet_anti_replay_and_tamper() -> None:
    ids = ClientIDS(DEVICE_ID)
    pkt1 = _make_packet(MessageType.HEARTBEAT, b"", PSK, seq=1)
    assert ids.verify_session_packet(pkt1, PSK).ok is True

    # Replay same seq
    res_replay = ids.verify_session_packet(pkt1, PSK)
    assert res_replay.ok is False
    assert res_replay.error_code == ErrorCode.ERR_REPLAY

    # Tampered payload
    pkt2 = _make_packet(MessageType.HEARTBEAT, b"abc", PSK, seq=2)
    tampered = SPTPPacket(header=pkt2.header, payload=b"abd", mac=pkt2.mac)
    res_tamper = ids.verify_session_packet(tampered, PSK)
    assert res_tamper.ok is False
    assert res_tamper.error_code == ErrorCode.ERR_TAMPERED


def test_command_validation() -> None:
    ids = ClientIDS(DEVICE_ID)
    valid_cmd = CommandPayload(command_id=10, target_mode=int(DeviceMode.MODE_DIAGNOSTIC), polling_interval_ms=2000, flags=0)
    assert ids.validate_command(valid_cmd).ok is True

    # Duplicate command_id
    dup = ids.validate_command(valid_cmd)
    assert dup.ok is False
    assert dup.error_code == ErrorCode.ERR_REPLAY

    # Unsafe polling interval
    unsafe = CommandPayload(command_id=11, target_mode=int(DeviceMode.MODE_NORMAL), polling_interval_ms=5, flags=0)
    bad = ids.validate_command(unsafe)
    assert bad.ok is False
    assert bad.error_code == ErrorCode.ERR_INVALID_COMMAND
