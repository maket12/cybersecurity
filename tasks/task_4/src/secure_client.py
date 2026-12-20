"""Secure SPTP client with server authentication, client-side IDS, and tamper-evident audit log."""

from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass
import logging
import random
import time
from typing import Callable, Deque, Optional

from tasks.task_3.src.crypto.crypto_engine import CryptoEngine
from tasks.task_3.src.protocol.constants import (
    DeviceMode,
    ErrorCode,
    HEADER_SIZE,
    MAC_SIZE,
    MAGIC_BYTES,
    MessageType,
    PacketFlags,
    PROTOCOL_VERSION,
)
from tasks.task_3.src.protocol.messages import (
    CommandAckPayload,
    CommandPayload,
    HandshakeAuthPayload,
    HandshakeChallengePayload,
    HandshakeInitPayload,
    TelemetryPayload,
)
from tasks.task_3.src.protocol.packet import (
    ProtocolError,
    SPTPHeader,
    SPTPPacket,
    serialize_packet,
)
from tasks.task_4.src.client_audit import ClientAuditLog
from tasks.task_4.src.client_ids import ClientIDS

logger = logging.getLogger("SecureSPTPClient")


@dataclass(frozen=True)
class ClientEvent:
    """UI-friendly snapshot of a client log message or command event."""

    timestamp_ms: int
    category: str
    message: str


class ServerAuthenticationError(ProtocolError):
    """Raised when the server fails mutual cryptographic authentication."""


class SecureSPTPClient:
    """Hardened SPTP client designed for Android-like IoT telemetry and control."""

    def __init__(
        self,
        device_id: bytes,
        psk: bytes,
        server_host: str = "127.0.0.1",
        server_port: int = 8888,
        on_event: Optional[Callable[[ClientEvent], None]] = None,
    ) -> None:
        if len(device_id) != 16:
            raise ValueError("device_id must be exactly 16 bytes")
        if len(psk) != 32:
            raise ValueError("psk must be exactly 32 bytes")

        self.device_id = device_id
        self.psk = bytearray(psk)
        self.server_host = server_host
        self.server_port = server_port
        self.on_event = on_event

        self.current_mode = DeviceMode.MODE_NORMAL
        self.polling_interval_ms = 1000
        self.seq_id = 1
        self.connection_status = "DISCONNECTED"
        self.is_connected = False
        self.is_authenticated = False
        self.server_authenticated = False
        self.last_telemetry: Optional[TelemetryPayload] = None
        self.last_command: Optional[str] = None
        self.messages: Deque[ClientEvent] = deque(maxlen=100)

        self.session_enc_key: Optional[bytearray] = None
        self.session_auth_key: Optional[bytearray] = None

        self.ids = ClientIDS(expected_device_id=device_id)
        self.audit = ClientAuditLog()

        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None

        # Simulated sensor baseline
        self._temp = 22.5
        self._humidity = 50.0
        self._pressure = 1013.25
        self._battery = 99.8

    def _emit(self, category: str, message: str) -> None:
        event = ClientEvent(timestamp_ms=int(time.time() * 1000), category=category, message=message)
        self.messages.append(event)
        self.audit.append(category, message)
        if self.on_event is not None:
            self.on_event(event)

    def read_sensors(self) -> TelemetryPayload:
        """Generate realistic continuous IoT sensor readings."""
        self._temp = max(-20.0, min(60.0, self._temp + random.uniform(-0.3, 0.3)))
        self._humidity = max(10.0, min(95.0, self._humidity + random.uniform(-0.5, 0.5)))
        self._pressure += random.uniform(-0.1, 0.1)
        self._battery = max(0.0, self._battery - 0.02)
        return TelemetryPayload(
            temperature=round(self._temp, 2),
            humidity=round(self._humidity, 2),
            pressure=round(self._pressure, 2),
            battery_pct=round(self._battery, 2),
            accel_x=round(random.uniform(-0.05, 0.05), 3),
            accel_y=round(random.uniform(-0.05, 0.05), 3),
            accel_z=round(9.80 + random.uniform(-0.02, 0.02), 3),
            device_status=int(self.current_mode),
        )

    def _zeroize_session_keys(self) -> None:
        if self.session_enc_key is not None:
            for i in range(len(self.session_enc_key)):
                self.session_enc_key[i] = 0
            self.session_enc_key = None
        if self.session_auth_key is not None:
            for i in range(len(self.session_auth_key)):
                self.session_auth_key[i] = 0
            self.session_auth_key = None

    async def connect(self) -> None:
        """Open TCP connection to the SPTP server."""
        self.connection_status = "CONNECTING"
        self._emit("NET", f"Connecting to {self.server_host}:{self.server_port}")
        self._reader, self._writer = await asyncio.open_connection(self.server_host, self.server_port)
        self.is_connected = True
        self.connection_status = "CONNECTED (UNAUTHENTICATED)"
        self._emit("NET", "TCP socket established")

    async def disconnect(self) -> None:
        """Securely zeroize session keys and close the TCP socket."""
        self._zeroize_session_keys()
        self.ids.reset_session()
        self.is_connected = False
        self.is_authenticated = False
        self.server_authenticated = False
        self.connection_status = "DISCONNECTED"
        if self._writer is not None:
            self._writer.close()
            try:
                await self._writer.wait_closed()
            except Exception:
                pass
            self._writer = None
        self._reader = None
        self._emit("NET", "Disconnected; session keys zeroized")

    async def send_raw_packet(self, packet: SPTPPacket) -> None:
        if self._writer is None:
            raise ConnectionError("Not connected to server")
        self._writer.write(serialize_packet(packet))
        await self._writer.drain()

    async def read_packet(self) -> SPTPPacket:
        if self._reader is None:
            raise ConnectionError("Not connected to server")
        hdr_raw = await self._reader.readexactly(HEADER_SIZE)
        header = SPTPHeader.from_bytes(hdr_raw)
        rest_raw = await self._reader.readexactly(header.payload_length + MAC_SIZE)
        return SPTPPacket(
            header=header,
            payload=rest_raw[: header.payload_length],
            mac=rest_raw[header.payload_length :],
        )

    async def perform_handshake(self) -> None:
        """Perform 3-way mutual challenge-response handshake with strict server authentication."""
        psk_bytes = bytes(self.psk)
        nonce_c = CryptoEngine.generate_nonce(16)
        init_payload = HandshakeInitPayload(client_nonce=nonce_c, protocol_subversion=1).to_bytes()
        hdr_init = SPTPHeader(
            magic=MAGIC_BYTES,
            version=PROTOCOL_VERSION,
            msg_type=MessageType.HANDSHAKE_INIT,
            flags=PacketFlags.FLAG_NONE,
            status=ErrorCode.SUCCESS,
            sequence_id=0,
            timestamp=int(time.time() * 1000),
            device_id=self.device_id,
            payload_length=len(init_payload),
        )
        mac_init = CryptoEngine.compute_hmac(psk_bytes, hdr_init.to_bytes() + init_payload)
        await self.send_raw_packet(SPTPPacket(header=hdr_init, payload=init_payload, mac=mac_init))
        self._emit("AUTH", "Sent HANDSHAKE_INIT")

        # Receive and strictly authenticate HANDSHAKE_CHALLENGE from server
        chal_pkt = await self.read_packet()
        chal_check = self.ids.verify_server_handshake_packet(
            chal_pkt, psk_bytes, MessageType.HANDSHAKE_CHALLENGE
        )
        if not chal_check.ok:
            self._emit("IDS_ALERT", f"Server challenge rejected: {chal_check.reason}")
            raise ServerAuthenticationError(chal_check.reason)

        chal_payload = HandshakeChallengePayload.from_bytes(chal_pkt.payload)
        nonce_s = chal_payload.server_nonce
        challenge = chal_payload.challenge
        k_enc, k_auth = CryptoEngine.derive_session_keys(psk_bytes, nonce_c, nonce_s)

        # Send HANDSHAKE_AUTH
        client_proof = CryptoEngine.compute_hmac(psk_bytes, nonce_c + nonce_s + challenge)
        auth_payload = HandshakeAuthPayload(client_proof=client_proof).to_bytes()
        hdr_auth = SPTPHeader(
            magic=MAGIC_BYTES,
            version=PROTOCOL_VERSION,
            msg_type=MessageType.HANDSHAKE_AUTH,
            flags=PacketFlags.FLAG_NONE,
            status=ErrorCode.SUCCESS,
            sequence_id=0,
            timestamp=int(time.time() * 1000),
            device_id=self.device_id,
            payload_length=len(auth_payload),
        )
        mac_auth = CryptoEngine.compute_hmac(psk_bytes, hdr_auth.to_bytes() + auth_payload)
        await self.send_raw_packet(SPTPPacket(header=hdr_auth, payload=auth_payload, mac=mac_auth))
        self._emit("AUTH", "Sent HANDSHAKE_AUTH")

        # Receive and authenticate HANDSHAKE_SUCCESS (signed by server with derived k_auth)
        ok_pkt = await self.read_packet()
        ok_check = self.ids.verify_server_handshake_packet(
            ok_pkt, k_auth, MessageType.HANDSHAKE_SUCCESS
        )
        if not ok_check.ok:
            self._emit("IDS_ALERT", f"Server HANDSHAKE_SUCCESS rejected: {ok_check.reason}")
            raise ServerAuthenticationError(ok_check.reason)

        self.session_enc_key = bytearray(k_enc)
        self.session_auth_key = bytearray(k_auth)
        self.ids.reset_session()
        self.is_authenticated = True
        self.server_authenticated = True
        self.seq_id = 1
        self.connection_status = "AUTHENTICATED (TRUSTED)"
        self._emit("AUTH", "Mutual authentication succeeded; server verified")

    async def send_telemetry(
        self, custom_telemetry: Optional[TelemetryPayload] = None
    ) -> Optional[SPTPPacket]:
        """Encrypt and send a telemetry frame, then process any server response."""
        if not self.is_authenticated or self.session_enc_key is None or self.session_auth_key is None:
            raise RuntimeError("Client is not authenticated")

        telemetry = custom_telemetry or self.read_sensors()
        self.last_telemetry = telemetry
        enc_payload = CryptoEngine.encrypt_payload(bytes(self.session_enc_key), telemetry.to_bytes())
        hdr = SPTPHeader(
            magic=MAGIC_BYTES,
            version=PROTOCOL_VERSION,
            msg_type=MessageType.TELEMETRY,
            flags=PacketFlags.FLAG_ENCRYPTED | PacketFlags.FLAG_ACK_REQ,
            status=ErrorCode.SUCCESS,
            sequence_id=self.seq_id,
            timestamp=int(time.time() * 1000),
            device_id=self.device_id,
            payload_length=len(enc_payload),
        )
        mac = CryptoEngine.compute_hmac(bytes(self.session_auth_key), hdr.to_bytes() + enc_payload)
        self.seq_id += 1
        await self.send_raw_packet(SPTPPacket(header=hdr, payload=enc_payload, mac=mac))
        self._emit(
            "TX",
            f"Telemetry seq={hdr.sequence_id} T={telemetry.temperature:.1f}C H={telemetry.humidity:.1f}%",
        )

        try:
            resp = await asyncio.wait_for(self.read_packet(), timeout=0.25)
            await self.handle_incoming_packet(resp)
            return resp
        except asyncio.TimeoutError:
            return None

    async def handle_incoming_packet(self, packet: SPTPPacket) -> bool:
        """Verify incoming server packet through ClientIDS before executing any action."""
        if self.session_auth_key is None or self.session_enc_key is None:
            self._emit("IDS_ALERT", "Dropped packet: no active session keys")
            return False

        check = self.ids.verify_session_packet(packet, bytes(self.session_auth_key))
        if not check.ok:
            self._emit("IDS_ALERT", f"Dropped server packet: {check.reason}")
            return False

        msg_type = packet.header.msg_type
        if msg_type == MessageType.COMMAND:
            return await self._handle_command(packet)
        if msg_type == MessageType.FORCE_REAUTH:
            self._emit("AUTH", "Received FORCE_REAUTH from server; re-authenticating")
            self._zeroize_session_keys()
            self.is_authenticated = False
            await self.perform_handshake()
            return True
        if msg_type == MessageType.HEARTBEAT:
            self._emit("RX", f"Heartbeat seq={packet.header.sequence_id}")
            return True
        if msg_type == MessageType.ERROR_ALERT:
            self._emit("ALERT", f"Server ERROR_ALERT status={packet.header.status}")
            return True

        self._emit("RX", f"Received message type {msg_type}")
        return True

    async def _handle_command(self, cmd_pkt: SPTPPacket) -> bool:
        assert self.session_enc_key is not None and self.session_auth_key is not None
        payload = cmd_pkt.payload
        if cmd_pkt.header.flags & PacketFlags.FLAG_ENCRYPTED:
            payload = CryptoEngine.decrypt_payload(bytes(self.session_enc_key), payload)

        cmd = CommandPayload.from_bytes(payload)
        cmd_check = self.ids.validate_command(cmd)
        if not cmd_check.ok:
            self._emit("IDS_ALERT", f"Rejected unsafe command #{cmd.command_id}: {cmd_check.reason}")
            return False

        self.current_mode = DeviceMode(cmd.target_mode)
        self.polling_interval_ms = cmd.polling_interval_ms
        self.last_command = (
            f"CMD #{cmd.command_id}: mode={self.current_mode.name}, interval={self.polling_interval_ms}ms"
        )
        self._emit("CMD", f"Executed {self.last_command}")

        ack = CommandAckPayload(
            command_id=cmd.command_id,
            status_code=ErrorCode.SUCCESS,
            applied_mode=int(self.current_mode),
            applied_interval_ms=self.polling_interval_ms,
        )
        enc_ack = CryptoEngine.encrypt_payload(bytes(self.session_enc_key), ack.to_bytes())
        hdr_ack = SPTPHeader(
            magic=MAGIC_BYTES,
            version=PROTOCOL_VERSION,
            msg_type=MessageType.COMMAND_ACK,
            flags=PacketFlags.FLAG_ENCRYPTED,
            status=ErrorCode.SUCCESS,
            sequence_id=self.seq_id,
            timestamp=int(time.time() * 1000),
            device_id=self.device_id,
            payload_length=len(enc_ack),
        )
        mac_ack = CryptoEngine.compute_hmac(bytes(self.session_auth_key), hdr_ack.to_bytes() + enc_ack)
        self.seq_id += 1
        await self.send_raw_packet(SPTPPacket(header=hdr_ack, payload=enc_ack, mac=mac_ack))
        self._emit("TX", f"Sent COMMAND_ACK for CMD #{cmd.command_id}")
        return True
