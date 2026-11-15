"""End-to-End integration tests for SPTPServer and communication lifecycle."""

import asyncio
import time
import pytest
from tasks.task_3.src.protocol.constants import (
    MAGIC_BYTES,
    PROTOCOL_VERSION,
    MessageType,
    PacketFlags,
    ErrorCode,
    DeviceMode,
    HEADER_SIZE,
    MAC_SIZE,
)
from tasks.task_3.src.protocol.packet import SPTPHeader, SPTPPacket, parse_packet, serialize_packet
from tasks.task_3.src.protocol.messages import (
    HandshakeInitPayload,
    HandshakeChallengePayload,
    HandshakeAuthPayload,
    TelemetryPayload,
    CommandPayload,
    CommandAckPayload,
)
from tasks.task_3.src.crypto.crypto_engine import CryptoEngine
from tasks.task_3.src.server.tcp_server import SPTPServer


@pytest.mark.asyncio
async def test_server_handshake_telemetry_command_lifecycle():
    """Verify full end-to-end flow: Handshake -> Telemetry -> Command Dispatch -> ACK."""
    server = SPTPServer(host="127.0.0.1", port=0)  # OS-assigned free port
    dev_id = b"\x55" * 16
    psk = b"\x77" * 32
    server.client_manager.register_device(dev_id, "E2E Test Device", psk)

    await server.start()
    actual_port = server.port

    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", actual_port)

        # 1. Client -> Server: HANDSHAKE_INIT
        nonce_c = b"\x11" * 16
        init_payload = HandshakeInitPayload(client_nonce=nonce_c, protocol_subversion=1).to_bytes()
        hdr_init = SPTPHeader(
            magic=MAGIC_BYTES,
            version=PROTOCOL_VERSION,
            msg_type=MessageType.HANDSHAKE_INIT,
            flags=PacketFlags.FLAG_NONE,
            status=ErrorCode.SUCCESS,
            sequence_id=0,
            timestamp=int(time.time() * 1000),
            device_id=dev_id,
            payload_length=len(init_payload),
        )
        mac_init = CryptoEngine.compute_hmac(psk, hdr_init.to_bytes() + init_payload)
        pkt_init = SPTPPacket(header=hdr_init, payload=init_payload, mac=mac_init)
        writer.write(serialize_packet(pkt_init))
        await writer.drain()

        # 2. Server -> Client: HANDSHAKE_CHALLENGE
        resp_hdr_bytes = await reader.readexactly(HEADER_SIZE)
        resp_hdr = SPTPHeader.from_bytes(resp_hdr_bytes)
        assert resp_hdr.msg_type == MessageType.HANDSHAKE_CHALLENGE
        resp_rest = await reader.readexactly(resp_hdr.payload_length + MAC_SIZE)
        chal_payload_raw = resp_rest[:resp_hdr.payload_length]
        chal_payload = HandshakeChallengePayload.from_bytes(chal_payload_raw)
        nonce_s = chal_payload.server_nonce
        challenge = chal_payload.challenge

        # Derive session keys on client side
        k_enc, k_auth = CryptoEngine.derive_session_keys(psk, nonce_c, nonce_s)

        # 3. Client -> Server: HANDSHAKE_AUTH
        # Proof = HMAC(PSK, Nonce_C || Nonce_S || Challenge)
        client_proof = CryptoEngine.compute_hmac(psk, nonce_c + nonce_s + challenge)
        auth_payload = HandshakeAuthPayload(client_proof=client_proof).to_bytes()
        hdr_auth = SPTPHeader(
            magic=MAGIC_BYTES,
            version=PROTOCOL_VERSION,
            msg_type=MessageType.HANDSHAKE_AUTH,
            flags=PacketFlags.FLAG_NONE,
            status=ErrorCode.SUCCESS,
            sequence_id=0,
            timestamp=int(time.time() * 1000),
            device_id=dev_id,
            payload_length=len(auth_payload),
        )
        mac_auth = CryptoEngine.compute_hmac(psk, hdr_auth.to_bytes() + auth_payload)
        pkt_auth = SPTPPacket(header=hdr_auth, payload=auth_payload, mac=mac_auth)
        writer.write(serialize_packet(pkt_auth))
        await writer.drain()

        # 4. Server -> Client: HANDSHAKE_SUCCESS
        success_hdr_bytes = await reader.readexactly(HEADER_SIZE)
        success_hdr = SPTPHeader.from_bytes(success_hdr_bytes)
        assert success_hdr.msg_type == MessageType.HANDSHAKE_SUCCESS
        await reader.readexactly(success_hdr.payload_length + MAC_SIZE)

        # Queue a command on the server for this client
        cmd = CommandPayload(command_id=777, target_mode=DeviceMode.MODE_DIAGNOSTIC, polling_interval_ms=250, flags=0)
        server.client_manager.queue_command(dev_id, cmd)

        # 5. Client -> Server: TELEMETRY (encrypted with Kuznyechik CTR, signed with session_auth_key)
        telem = TelemetryPayload(24.5, 52.0, 1011.5, 88.0, 0.01, 0.02, 9.80, 1)
        telem_raw = telem.to_bytes()
        enc_telem = CryptoEngine.encrypt_payload(k_enc, telem_raw)

        hdr_telem = SPTPHeader(
            magic=MAGIC_BYTES,
            version=PROTOCOL_VERSION,
            msg_type=MessageType.TELEMETRY,
            flags=PacketFlags.FLAG_ENCRYPTED,
            status=ErrorCode.SUCCESS,
            sequence_id=1,
            timestamp=int(time.time() * 1000),
            device_id=dev_id,
            payload_length=len(enc_telem),
        )
        mac_telem = CryptoEngine.compute_hmac(k_auth, hdr_telem.to_bytes() + enc_telem)
        pkt_telem = SPTPPacket(header=hdr_telem, payload=enc_telem, mac=mac_telem)
        writer.write(serialize_packet(pkt_telem))
        await writer.drain()

        # 6. Server -> Client: COMMAND (dispatched in response to telemetry)
        cmd_hdr_bytes = await reader.readexactly(HEADER_SIZE)
        cmd_hdr = SPTPHeader.from_bytes(cmd_hdr_bytes)
        assert cmd_hdr.msg_type == MessageType.COMMAND
        cmd_rest = await reader.readexactly(cmd_hdr.payload_length + MAC_SIZE)
        enc_cmd = cmd_rest[:cmd_hdr.payload_length]
        dec_cmd = CryptoEngine.decrypt_payload(k_enc, enc_cmd)
        parsed_cmd = CommandPayload.from_bytes(dec_cmd)
        assert parsed_cmd.command_id == 777
        assert parsed_cmd.target_mode == DeviceMode.MODE_DIAGNOSTIC
        assert parsed_cmd.polling_interval_ms == 250

        # 7. Client -> Server: COMMAND_ACK
        ack = CommandAckPayload(
            command_id=777,
            status_code=ErrorCode.SUCCESS,
            applied_mode=DeviceMode.MODE_DIAGNOSTIC,
            applied_interval_ms=250,
        )
        ack_raw = ack.to_bytes()
        enc_ack = CryptoEngine.encrypt_payload(k_enc, ack_raw)
        hdr_ack = SPTPHeader(
            magic=MAGIC_BYTES,
            version=PROTOCOL_VERSION,
            msg_type=MessageType.COMMAND_ACK,
            flags=PacketFlags.FLAG_ENCRYPTED,
            status=ErrorCode.SUCCESS,
            sequence_id=2,
            timestamp=int(time.time() * 1000),
            device_id=dev_id,
            payload_length=len(enc_ack),
        )
        mac_ack = CryptoEngine.compute_hmac(k_auth, hdr_ack.to_bytes() + enc_ack)
        pkt_ack = SPTPPacket(header=hdr_ack, payload=enc_ack, mac=mac_ack)
        writer.write(serialize_packet(pkt_ack))
        await writer.drain()

        # Brief pause for server to process ACK
        await asyncio.sleep(0.1)

        # Verify server recorded telemetry and updated device mode
        client_prof = server.client_manager.get_client(dev_id)
        assert client_prof is not None
        assert client_prof.current_mode == DeviceMode.MODE_DIAGNOSTIC
        assert client_prof.polling_interval_ms == 250
        assert len(client_prof.telemetry_history) == 1
        assert pytest.approx(client_prof.last_telemetry.temperature, 0.01) == 24.5

        # Verify audit log recorded events with valid SHA3-256 chain
        is_valid, broken_idx, msg = server.audit.verify_integrity()
        assert is_valid is True

        writer.close()
        await writer.wait_closed()
    finally:
        await server.stop()
