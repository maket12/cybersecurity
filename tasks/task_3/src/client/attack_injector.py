"""Attack Injector for testing and evaluating SPTP server IDS and Trust defenses."""

from enum import Enum
import time
from typing import Optional, Tuple

from tasks.task_3.src.protocol.constants import (
    MAGIC_BYTES,
    PROTOCOL_VERSION,
    MessageType,
    PacketFlags,
    ErrorCode,
)
from tasks.task_3.src.protocol.packet import SPTPHeader, SPTPPacket
from tasks.task_3.src.protocol.messages import TelemetryPayload
from tasks.task_3.src.crypto.crypto_engine import CryptoEngine
from tasks.task_3.src.client.iot_device import VirtualIoTDevice


class AttackType(Enum):
    """Supported cybersecurity attack simulation modes."""
    REPLAY = "replay"                   # Re-sending past sequence number or duplicated packet
    TAMPER = "tamper"                   # Modifying ciphertext/header bits in transit
    RATE_LIMIT_FLOOD = "flood"          # Rapid transmission exceeding burst quota (DoS)
    TIMESTAMP_DRIFT = "drift"           # Injecting stale or futuristic timestamp
    SPOOF_DEVICE = "spoof"              # Sending packets impersonating an unregistered device UUID
    ANOMALY_SPIKE = "anomaly"           # Injecting physically impossible sensor readings


class AttackInjector:
    """Generates malicious packets and traffic patterns to probe server defenses."""

    @staticmethod
    def create_replay_packet(device: VirtualIoTDevice, past_seq: int = 1) -> SPTPPacket:
        """Create a packet carrying an old/stale sequence ID (Replay Attack)."""
        telem = device.read_sensors()
        telem_raw = telem.to_bytes()
        enc = CryptoEngine.encrypt_payload(device.session_enc_key, telem_raw)

        hdr = SPTPHeader(
            magic=MAGIC_BYTES,
            version=PROTOCOL_VERSION,
            msg_type=MessageType.TELEMETRY,
            flags=PacketFlags.FLAG_ENCRYPTED,
            status=ErrorCode.SUCCESS,
            sequence_id=past_seq,  # Stale sequence number
            timestamp=int(time.time() * 1000),
            device_id=device.device_id,
            payload_length=len(enc),
        )
        mac = CryptoEngine.compute_hmac(device.session_auth_key, hdr.to_bytes() + enc)
        return SPTPPacket(header=hdr, payload=enc, mac=mac)

    @staticmethod
    def create_tampered_packet(device: VirtualIoTDevice) -> Tuple[SPTPPacket, SPTPPacket]:
        """Create a legitimate packet and its maliciously altered counterpart (Tampering Attack)."""
        telem = device.read_sensors()
        telem_raw = telem.to_bytes()
        enc = CryptoEngine.encrypt_payload(device.session_enc_key, telem_raw)

        hdr = SPTPHeader(
            magic=MAGIC_BYTES,
            version=PROTOCOL_VERSION,
            msg_type=MessageType.TELEMETRY,
            flags=PacketFlags.FLAG_ENCRYPTED,
            status=ErrorCode.SUCCESS,
            sequence_id=device.seq_id,
            timestamp=int(time.time() * 1000),
            device_id=device.device_id,
            payload_length=len(enc),
        )
        mac = CryptoEngine.compute_hmac(device.session_auth_key, hdr.to_bytes() + enc)
        valid_pkt = SPTPPacket(header=hdr, payload=enc, mac=mac)

        # Invert the last byte of ciphertext without recalculating HMAC
        tampered_enc = bytearray(enc)
        tampered_enc[-1] ^= 0xFF
        tampered_pkt = SPTPPacket(header=hdr, payload=bytes(tampered_enc), mac=mac)

        return valid_pkt, tampered_pkt

    @staticmethod
    def create_drift_packet(device: VirtualIoTDevice, drift_seconds: int = 60) -> SPTPPacket:
        """Create a packet with timestamp severely skewed into past (Temporal Drift Attack)."""
        telem = device.read_sensors()
        telem_raw = telem.to_bytes()
        enc = CryptoEngine.encrypt_payload(device.session_enc_key, telem_raw)

        skewed_time = int((time.time() - drift_seconds) * 1000)
        hdr = SPTPHeader(
            magic=MAGIC_BYTES,
            version=PROTOCOL_VERSION,
            msg_type=MessageType.TELEMETRY,
            flags=PacketFlags.FLAG_ENCRYPTED,
            status=ErrorCode.SUCCESS,
            sequence_id=device.seq_id,
            timestamp=skewed_time,
            device_id=device.device_id,
            payload_length=len(enc),
        )
        mac = CryptoEngine.compute_hmac(device.session_auth_key, hdr.to_bytes() + enc)
        return SPTPPacket(header=hdr, payload=enc, mac=mac)

    @staticmethod
    def create_spoofed_packet(device: VirtualIoTDevice, spoofed_id: Optional[bytes] = None) -> SPTPPacket:
        """Create a packet masquerading under an unauthorized device ID (Spoofing Attack)."""
        if spoofed_id is None:
            spoofed_id = bytes.fromhex("ffffffffffffffffffffffffffffffff")

        telem = device.read_sensors()
        telem_raw = telem.to_bytes()
        enc = CryptoEngine.encrypt_payload(device.session_enc_key, telem_raw)

        hdr = SPTPHeader(
            magic=MAGIC_BYTES,
            version=PROTOCOL_VERSION,
            msg_type=MessageType.TELEMETRY,
            flags=PacketFlags.FLAG_ENCRYPTED,
            status=ErrorCode.SUCCESS,
            sequence_id=device.seq_id,
            timestamp=int(time.time() * 1000),
            device_id=spoofed_id,
            payload_length=len(enc),
        )
        mac = CryptoEngine.compute_hmac(device.session_auth_key, hdr.to_bytes() + enc)
        return SPTPPacket(header=hdr, payload=enc, mac=mac)

    @staticmethod
    def create_anomaly_packet(device: VirtualIoTDevice, spike_temp: float = 120.0) -> SPTPPacket:
        """Create a packet containing physically impossible sensor values (Sensor Spoofing/Anomaly)."""
        telem = TelemetryPayload(
            temperature=spike_temp,
            humidity=50.0,
            pressure=1013.25,
            battery_pct=90.0,
            accel_x=0.0,
            accel_y=0.0,
            accel_z=9.8,
            device_status=int(device.current_mode),
        )
        telem_raw = telem.to_bytes()
        enc = CryptoEngine.encrypt_payload(device.session_enc_key, telem_raw)

        hdr = SPTPHeader(
            magic=MAGIC_BYTES,
            version=PROTOCOL_VERSION,
            msg_type=MessageType.TELEMETRY,
            flags=PacketFlags.FLAG_ENCRYPTED,
            status=ErrorCode.SUCCESS,
            sequence_id=device.seq_id,
            timestamp=int(time.time() * 1000),
            device_id=device.device_id,
            payload_length=len(enc),
        )
        mac = CryptoEngine.compute_hmac(device.session_auth_key, hdr.to_bytes() + enc)
        return SPTPPacket(header=hdr, payload=enc, mac=mac)
