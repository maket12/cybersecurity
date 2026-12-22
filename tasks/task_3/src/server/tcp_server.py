"""Asynchronous TCP Server implementing the SPTP IoT Protocol."""

import asyncio
import logging
import os
import time
from typing import Optional, Dict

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
    ProtocolError,
)
from tasks.task_3.src.protocol.messages import (
    HandshakeInitPayload,
    HandshakeChallengePayload,
    HandshakeAuthPayload,
    TelemetryPayload,
    CommandPayload,
    CommandAckPayload,
    ErrorAlertPayload,
)
from tasks.task_3.src.crypto.crypto_engine import CryptoEngine
from tasks.task_3.src.server.client_manager import ClientManager, ClientProfile
from tasks.task_3.src.server.trust_engine import TrustEngine, TrustLevel, PENALTY_AUTH_FAIL
from tasks.task_3.src.server.ids import IntrusionDetector, SecurityViolation
from tasks.task_3.src.audit.hash_chain import AuditLogger

logger = logging.getLogger("SPTPServer")


class SPTPServer:
    """Core asynchronous TCP Server for SPTP protocol."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8888,
        storage_dir: Optional[str] = None,
        client_manager: Optional[ClientManager] = None,
        ids: Optional[IntrusionDetector] = None,
        audit: Optional[AuditLogger] = None,
    ):
        self.host = host
        self.port = port
        # Durable on-disk storage: append-only SHA3-256 hash-chained journals
        # (tamper-evident, verified on startup). None = in-memory only.
        if storage_dir is not None:
            os.makedirs(storage_dir, exist_ok=True)
            if client_manager is None:
                client_manager = ClientManager(
                    telemetry_storage_path=os.path.join(storage_dir, "telemetry.jsonl")
                )
            if audit is None:
                audit = AuditLogger(storage_path=os.path.join(storage_dir, "audit.jsonl"))
        self.client_manager = client_manager or ClientManager()
        self.ids = ids or IntrusionDetector()
        self.audit = audit or AuditLogger()
        self._server: Optional[asyncio.Server] = None
        self._server_seqs: Dict[bytes, int] = {}
        self._writers: Dict[bytes, asyncio.StreamWriter] = {}
        self._running = False

    async def start(self) -> None:
        """Start listening for incoming TCP client connections."""
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        # Update port in case port 0 (ephemeral) was requested
        sockets = self._server.sockets
        if sockets:
            self.port = sockets[0].getsockname()[1]
        self._running = True
        self.audit.log_event("SERVER_START", b"\x00" * 16, f"Server bound to {self.host}:{self.port}")
        logger.info("SPTP Server listening on %s:%d", self.host, self.port)

    async def stop(self) -> None:
        """Gracefully shut down the server."""
        self._running = False
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        self.audit.log_event("SERVER_STOP", b"\x00" * 16, "Server shut down")

    async def penalize_device(self, device_id: bytes, amount: float, reason: str) -> Optional[TrustLevel]:
        """Apply a TrustEngine penalty to a device session and enforce its privileges."""
        client = self.client_manager.get_client(device_id)
        if client is None:
            return None
        session = client.session
        score, level = TrustEngine.apply_penalty(session, reason, amount)
        self.audit.log_event(
            "TRUST_PENALTY",
            device_id,
            f"{reason}. Trust -{amount:.2f} -> {score:.2f} ({level.value})",
        )
        logger.warning(
            "TRUST %s -> score=%.2f level=%s (reason: %s)",
            device_id.hex()[:8], score, level.value, reason,
        )

        writer = self._writers.get(device_id)
        if level == TrustLevel.UNTRUSTED and writer is not None:
            # Revoke session keys immediately: further authenticated work is impossible
            # until the device passes a fresh challenge-response handshake.
            session.reset_auth()
            try:
                await self._send_packet(
                    writer, client, MessageType.FORCE_REAUTH,
                    ErrorAlertPayload(ErrorCode.ERR_UNTRUSTED, "UNTRUSTED: telemetry blocked, re-auth required").to_bytes(),
                    status=ErrorCode.ERR_UNTRUSTED,
                )
            except Exception:
                pass
            self.audit.log_event("FORCE_REAUTH", device_id, "Session revoked due to low trust score")
            logger.warning("Session REVOKED for %s — telemetry & commands blocked, FORCE_REAUTH sent", device_id.hex()[:8])
        elif level == TrustLevel.BANNED and writer is not None:
            try:
                await self._send_packet(
                    writer, client, MessageType.ERROR_ALERT,
                    ErrorAlertPayload(ErrorCode.ERR_UNTRUSTED, "BANNED: device quarantined").to_bytes(),
                    status=ErrorCode.ERR_UNTRUSTED,
                )
                await writer.drain()
            except Exception:
                pass
            writer.close()
            self._writers.pop(device_id, None)
            logger.error("Device %s BANNED (score < 0.20) — connection terminated and quarantined", device_id.hex()[:8])
        return level

    def _next_server_seq(self, device_id: bytes) -> int:
        seq = self._server_seqs.get(device_id, 1)
        self._server_seqs[device_id] = seq + 1
        return seq

    async def _send_packet(
        self,
        writer: asyncio.StreamWriter,
        client: ClientProfile,
        msg_type: MessageType,
        payload: bytes = b"",
        flags: int = PacketFlags.FLAG_NONE,
        status: int = ErrorCode.SUCCESS,
    ) -> None:
        """Helper to construct, sign, and transmit an SPTP packet to the client."""
        seq_id = self._next_server_seq(client.device_id)
        now_ms = int(time.time() * 1000)

        header = SPTPHeader(
            magic=MAGIC_BYTES,
            version=PROTOCOL_VERSION,
            msg_type=msg_type,
            flags=flags,
            status=status,
            sequence_id=seq_id,
            timestamp=now_ms,
            device_id=client.device_id,
            payload_length=len(payload),
        )

        auth_key = client.session.session_auth_key if client.session.is_authenticated else client.psk
        mac = CryptoEngine.compute_hmac(auth_key, header.to_bytes() + payload)
        pkt = SPTPPacket(header=header, payload=payload, mac=mac)
        writer.write(serialize_packet(pkt))
        await writer.drain()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Connection loop servicing a single TCP client."""
        client_addr = writer.get_extra_info("peername")
        logger.debug("New TCP connection from %s", client_addr)

        while self._running:
            try:
                # 1. Read fixed header
                try:
                    hdr_raw = await reader.readexactly(HEADER_SIZE)
                except (asyncio.IncompleteReadError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                    break

                header = SPTPHeader.from_bytes(hdr_raw)

                # 2. Read payload and MAC
                rest_len = header.payload_length + MAC_SIZE
                try:
                    rest_raw = await reader.readexactly(rest_len)
                except (asyncio.IncompleteReadError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                    break

                payload = rest_raw[: header.payload_length]
                mac = rest_raw[header.payload_length :]
                packet = SPTPPacket(header=header, payload=payload, mac=mac)

                # 3. Look up client profile
                client = self.client_manager.get_client(header.device_id)
                if not client:
                    self.audit.log_event("UNKNOWN_DEVICE", header.device_id, f"Connection rejected from {client_addr}")
                    logger.warning("Unregistered device connection attempted: %s", header.device_id.hex())
                    # Cannot sign response with known key, close connection
                    writer.close()
                    await writer.wait_closed()
                    return

                # 4. Check if client is banned
                if TrustEngine.is_banned(client.session):
                    self.audit.log_event("BANNED_DEVICE_BLOCKED", client.device_id, "Banned device dropped")
                    writer.close()
                    await writer.wait_closed()
                    return

                self._writers[header.device_id] = writer
                # 5. Route packet based on message type
                await self._process_packet(reader, writer, client, packet)

            except ProtocolError as pe:
                msg = str(pe)
                if "magic" in msg.lower():
                    logger.warning(
                        "Non-SPTP bytes from %s (%s) — closed. Usually an HTTP proxy "
                        "('CONNECT ...'), port health-check, or wrong client port.",
                        client_addr, msg,
                    )
                else:
                    logger.error("Protocol error from %s: %s", client_addr, pe)
                break
            except Exception as e:
                logger.exception("Unexpected error in client loop: %s", e)
                break

        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    async def _process_packet(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        client: ClientProfile,
        packet: SPTPPacket,
    ) -> None:
        """Process incoming SPTP packet according to state machine and security policies."""
        mtype = packet.header.msg_type
        session = client.session

        # Phase 1: HANDSHAKE_INIT
        if mtype == MessageType.HANDSHAKE_INIT:
            init_payload = HandshakeInitPayload.from_bytes(packet.payload)
            nonce_s = CryptoEngine.generate_nonce(16)
            challenge = CryptoEngine.generate_nonce(32)

            session.nonce_c = init_payload.client_nonce
            session.nonce_s = nonce_s
            session.challenge = challenge

            chal_payload = HandshakeChallengePayload(server_nonce=nonce_s, challenge=challenge).to_bytes()
            await self._send_packet(writer, client, MessageType.HANDSHAKE_CHALLENGE, chal_payload)
            self.audit.log_event("HANDSHAKE_INIT_RX", client.device_id, "Issued challenge to client")
            return

        # Phase 2: HANDSHAKE_AUTH
        if mtype == MessageType.HANDSHAKE_AUTH:
            auth_payload = HandshakeAuthPayload.from_bytes(packet.payload)

            if not session.nonce_c or not session.nonce_s or not session.challenge:
                await self._send_packet(
                    writer,
                    client,
                    MessageType.ERROR_ALERT,
                    ErrorAlertPayload(ErrorCode.ERR_AUTH_FAIL, "Handshake state missing").to_bytes(),
                    status=ErrorCode.ERR_AUTH_FAIL,
                )
                return

            expected_proof = CryptoEngine.compute_hmac(
                client.psk, session.nonce_c + session.nonce_s + session.challenge
            )

            if not CryptoEngine.verify_hmac(client.psk, session.nonce_c + session.nonce_s + session.challenge, auth_payload.client_proof):
                TrustEngine.apply_penalty(session, "auth_failure", PENALTY_AUTH_FAIL)
                self.audit.log_event("AUTH_FAILED", client.device_id, "Invalid challenge response proof")
                await self._send_packet(
                    writer,
                    client,
                    MessageType.ERROR_ALERT,
                    ErrorAlertPayload(ErrorCode.ERR_AUTH_FAIL, "Invalid challenge response").to_bytes(),
                    status=ErrorCode.ERR_AUTH_FAIL,
                )
                return

            # Establish session keys
            session.establish_keys(session.nonce_c, session.nonce_s)
            if TrustEngine.requires_reauth(session):
                TrustEngine.restore_trust_on_reauth(session)

            self.audit.log_event("AUTH_SUCCESS", client.device_id, "Mutual handshake complete, session keys active")
            await self._send_packet(writer, client, MessageType.HANDSHAKE_SUCCESS)
            return

        # Subsequent packets must pass through the IDS inspection engine
        try:
            self.ids.inspect_packet(session, packet)
        except SecurityViolation as sv:
            score, level = TrustEngine.apply_penalty(session, sv.message, sv.penalty)
            self.audit.log_event(
                "SECURITY_VIOLATION",
                client.device_id,
                f"Attack flagged: {sv.message}. Trust deducted: -{sv.penalty:.2f} -> {score:.2f} ({level.value})",
            )
            logger.warning("IDS flagged violation: %s (Device: %s)", sv.message, client.device_id.hex()[:8])

            if TrustEngine.requires_reauth(session):
                session.reset_auth()
                await self._send_packet(
                    writer,
                    client,
                    MessageType.FORCE_REAUTH,
                    ErrorAlertPayload(ErrorCode.ERR_UNTRUSTED, "Trust compromised, re-auth required").to_bytes(),
                    status=ErrorCode.ERR_UNTRUSTED,
                )
            else:
                await self._send_packet(
                    writer,
                    client,
                    MessageType.ERROR_ALERT,
                    ErrorAlertPayload(sv.error_code, sv.message).to_bytes(),
                    status=sv.error_code,
                )
            return

        # Phase 3: TELEMETRY
        if mtype == MessageType.TELEMETRY:
            if not TrustEngine.can_process_telemetry(session):
                await self._send_packet(
                    writer,
                    client,
                    MessageType.FORCE_REAUTH,
                    ErrorAlertPayload(ErrorCode.ERR_UNTRUSTED, "Device untrusted").to_bytes(),
                    status=ErrorCode.ERR_UNTRUSTED,
                )
                return

            raw_payload = packet.payload
            if packet.header.flags & PacketFlags.FLAG_ENCRYPTED:
                raw_payload = CryptoEngine.decrypt_payload(session.session_enc_key, raw_payload)

            telemetry = TelemetryPayload.from_bytes(raw_payload)

            # Check sensor physical sanity
            try:
                self.ids.check_telemetry_sanity(client.last_telemetry, telemetry)
            except SecurityViolation as sv:
                score, level = TrustEngine.apply_penalty(session, sv.message, sv.penalty)
                self.audit.log_event("SANITY_VIOLATION", client.device_id, sv.message)
                return

            # Store telemetry and reward trust
            self.client_manager.record_telemetry(client.device_id, telemetry)
            TrustEngine.record_success(session)
            self.audit.log_event(
                "TELEMETRY_ACCEPTED",
                client.device_id,
                f"T={telemetry.temperature:.1f}C, H={telemetry.humidity:.1f}%, P={telemetry.pressure:.1f}hPa, B={telemetry.battery_pct:.1f}%",
            )
            logger.info(
                "TELEMETRY_RX %s T=%.1fC H=%.1f%% P=%.1fhPa B=%.1f%% | saved to disk journal",
                client.device_id.hex(),
                telemetry.temperature, telemetry.humidity,
                telemetry.pressure, telemetry.battery_pct,
            )

            # Check if server has pending commands for this client
            if TrustEngine.can_dispatch_command(session):
                pending_cmd = self.client_manager.pop_next_command(client.device_id)
                if pending_cmd:
                    cmd_bytes = pending_cmd.to_bytes()
                    enc_cmd = CryptoEngine.encrypt_payload(session.session_enc_key, cmd_bytes)
                    await self._send_packet(
                        writer,
                        client,
                        MessageType.COMMAND,
                        enc_cmd,
                        flags=PacketFlags.FLAG_ENCRYPTED | PacketFlags.FLAG_ACK_REQ,
                    )
                    self.audit.log_event(
                        "COMMAND_DISPATCHED",
                        client.device_id,
                        f"CmdID={pending_cmd.command_id}, Mode={pending_cmd.target_mode}, Int={pending_cmd.polling_interval_ms}ms",
                    )
                    logger.info(
                        "COMMAND_TX %s CmdID=%d targetMode=%d interval=%dms (encrypted)",
                        client.device_id.hex(), pending_cmd.command_id,
                        pending_cmd.target_mode, pending_cmd.polling_interval_ms,
                    )
            return

        # Phase 4: COMMAND_ACK
        if mtype == MessageType.COMMAND_ACK:
            raw_payload = packet.payload
            if packet.header.flags & PacketFlags.FLAG_ENCRYPTED:
                raw_payload = CryptoEngine.decrypt_payload(session.session_enc_key, raw_payload)

            ack = CommandAckPayload.from_bytes(raw_payload)
            self.client_manager.ack_command(client.device_id, ack.command_id, ack.status_code)
            self.audit.log_event(
                "COMMAND_ACK_RX",
                client.device_id,
                f"CmdID={ack.command_id} acknowledged, status={ack.status_code}",
            )
            logger.info(
                "COMMAND_ACK_RX %s CmdID=%d status=%d appliedMode=%d interval=%dms",
                client.device_id.hex(), ack.command_id, ack.status_code,
                ack.applied_mode, ack.applied_interval_ms,
            )
            return

        # Phase 5: HEARTBEAT
        if mtype == MessageType.HEARTBEAT:
            await self._send_packet(writer, client, MessageType.HEARTBEAT)
            return
