"""Virtual IoT Device implementing sensors, command handling, and SPTP client networking."""

import asyncio
import logging
import random
import time
from typing import Optional, Tuple

from tasks.task_3.src.protocol.constants import (
    MAGIC_BYTES,
    PROTOCOL_VERSION,
    HEADER_SIZE,
    MAC_SIZE,
    MessageType,
    PacketFlags,
    ErrorCode,
    DeviceMode,
)
from tasks.task_3.src.protocol.packet import (
    SPTPHeader,
    SPTPPacket,
    serialize_packet,
    ProtocolError,
)
from tasks.task_3.src.protocol.messages import (
    HandshakeInitPayload,
    HandshakeChallengePayload,
    HandshakeAuthPayload,
    TelemetryPayload,
    CommandPayload,
    CommandAckPayload,
)
from tasks.task_3.src.crypto.crypto_engine import CryptoEngine

logger = logging.getLogger("VirtualIoTDevice")


class VirtualIoTDevice:
    """Emulates a real-world Android IoT device with physical sensors and crypto stack."""

    def __init__(
        self,
        device_id: bytes,
        psk: bytes,
        server_host: str = "127.0.0.1",
        server_port: int = 8888,
    ):
        if len(device_id) != 16:
            raise ValueError("device_id must be exactly 16 bytes")
        if len(psk) != 32:
            raise ValueError("psk must be exactly 32 bytes")

        self.device_id = device_id
        self.psk = psk
        self.server_host = server_host
        self.server_port = server_port

        self.current_mode = DeviceMode.MODE_NORMAL
        self.polling_interval_ms = 1000
        self.seq_id = 1

        self.session_enc_key: Optional[bytes] = None
        self.session_auth_key: Optional[bytes] = None
        self.is_connected = False
        self.is_authenticated = False

        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None

        # Simulated physical sensor internal state
        self._temp = 22.5
        self._humidity = 50.0
        self._pressure = 1013.25
        self._battery = 99.8

    def read_sensors(self) -> TelemetryPayload:
        """Simulate realistic IoT sensor readings with physical continuous jitter."""
        self._temp += random.uniform(-0.3, 0.3)
        self._temp = max(-20.0, min(60.0, self._temp))

        self._humidity += random.uniform(-0.5, 0.5)
        self._humidity = max(10.0, min(95.0, self._humidity))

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

    async def connect(self) -> None:
        """Establish underlying TCP socket connection with the SPTP server."""
        self._reader, self._writer = await asyncio.open_connection(
            self.server_host, self.server_port
        )
        self.is_connected = True
        logger.info("Connected to SPTP server at %s:%d", self.server_host, self.server_port)

    async def disconnect(self) -> None:
        """Disconnect TCP socket and reset session keys."""
        self.is_connected = False
        self.is_authenticated = False
        self.session_enc_key = None
        self.session_auth_key = None
        if self._writer:
            self._writer.close()
            try:
                await self._writer.wait_closed()
            except Exception:
                pass

    async def send_raw_packet(self, packet: SPTPPacket) -> None:
        """Send raw binary packet over the wire."""
        if not self._writer:
            raise ConnectionError("Not connected")
        raw = serialize_packet(packet)
        self._writer.write(raw)
        await self._writer.drain()

    async def read_packet(self) -> SPTPPacket:
        """Read and parse the next SPTP packet from the TCP stream."""
        if not self._reader:
            raise ConnectionError("Not connected")

        hdr_raw = await self._reader.readexactly(HEADER_SIZE)
        header = SPTPHeader.from_bytes(hdr_raw)
        rest_len = header.payload_length + MAC_SIZE
        rest_raw = await self._reader.readexactly(rest_len)

        payload = rest_raw[: header.payload_length]
        mac = rest_raw[header.payload_length :]
        return SPTPPacket(header=header, payload=payload, mac=mac)

    async def perform_handshake(self) -> None:
        """Execute full 3-way mutual challenge-response handshake with the server."""
        # 1. Send HANDSHAKE_INIT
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
        mac_init = CryptoEngine.compute_hmac(self.psk, hdr_init.to_bytes() + init_payload)
        await self.send_raw_packet(SPTPPacket(header=hdr_init, payload=init_payload, mac=mac_init))

        # 2. Receive HANDSHAKE_CHALLENGE
        chal_pkt = await self.read_packet()
        if chal_pkt.header.msg_type != MessageType.HANDSHAKE_CHALLENGE:
            raise ProtocolError(f"Expected HANDSHAKE_CHALLENGE, got {chal_pkt.header.msg_type}")

        chal_payload = HandshakeChallengePayload.from_bytes(chal_pkt.payload)
        nonce_s = chal_payload.server_nonce
        challenge = chal_payload.challenge

        # Derive session keys
        k_enc, k_auth = CryptoEngine.derive_session_keys(self.psk, nonce_c, nonce_s)

        # 3. Send HANDSHAKE_AUTH
        client_proof = CryptoEngine.compute_hmac(self.psk, nonce_c + nonce_s + challenge)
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
        mac_auth = CryptoEngine.compute_hmac(self.psk, hdr_auth.to_bytes() + auth_payload)
        await self.send_raw_packet(SPTPPacket(header=hdr_auth, payload=auth_payload, mac=mac_auth))

        # 4. Receive HANDSHAKE_SUCCESS
        success_pkt = await self.read_packet()
        if success_pkt.header.msg_type != MessageType.HANDSHAKE_SUCCESS:
            raise ProtocolError(f"Handshake failed with message type {success_pkt.header.msg_type}")

        self.session_enc_key = k_enc
        self.session_auth_key = k_auth
        self.is_authenticated = True
        self.seq_id = 1
        logger.info("Mutual authentication complete! Session established.")

    async def send_telemetry(
        self, custom_telemetry: Optional[TelemetryPayload] = None
    ) -> Optional[SPTPPacket]:
        """Read sensors, encrypt payload with Kuznyechik CTR, compute HMAC, and send."""
        if not self.is_authenticated or not self.session_enc_key or not self.session_auth_key:
            raise RuntimeError("Cannot send telemetry before completing handshake")

        telemetry = custom_telemetry or self.read_sensors()
        telem_raw = telemetry.to_bytes()
        enc_payload = CryptoEngine.encrypt_payload(self.session_enc_key, telem_raw)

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
        mac = CryptoEngine.compute_hmac(self.session_auth_key, hdr.to_bytes() + enc_payload)
        pkt = SPTPPacket(header=hdr, payload=enc_payload, mac=mac)

        self.seq_id += 1
        await self.send_raw_packet(pkt)

        # Non-blocking check for server response (e.g., COMMAND dispatch)
        try:
            resp_pkt = await asyncio.wait_for(self.read_packet(), timeout=0.2)
            if resp_pkt.header.msg_type == MessageType.COMMAND:
                await self._handle_server_command(resp_pkt)
            return resp_pkt
        except asyncio.TimeoutError:
            return None

    async def _handle_server_command(self, cmd_pkt: SPTPPacket) -> None:
        """Decrypt, execute server command, and return encrypted ACK."""
        payload = cmd_pkt.payload
        if cmd_pkt.header.flags & PacketFlags.FLAG_ENCRYPTED:
            payload = CryptoEngine.decrypt_payload(self.session_enc_key, payload)

        cmd = CommandPayload.from_bytes(payload)
        logger.info(
            "Executing server command #%d: switch to mode %d, interval %d ms",
            cmd.command_id,
            cmd.target_mode,
            cmd.polling_interval_ms,
        )

        self.current_mode = DeviceMode(cmd.target_mode)
        self.polling_interval_ms = cmd.polling_interval_ms

        ack = CommandAckPayload(
            command_id=cmd.command_id,
            status_code=ErrorCode.SUCCESS,
            applied_mode=int(self.current_mode),
            applied_interval_ms=self.polling_interval_ms,
        )
        ack_raw = ack.to_bytes()
        enc_ack = CryptoEngine.encrypt_payload(self.session_enc_key, ack_raw)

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
        mac_ack = CryptoEngine.compute_hmac(self.session_auth_key, hdr_ack.to_bytes() + enc_ack)
        self.seq_id += 1
        await self.send_raw_packet(SPTPPacket(header=hdr_ack, payload=enc_ack, mac=mac_ack))
