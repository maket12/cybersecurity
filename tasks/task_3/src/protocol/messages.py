"""Payload data structures and binary (de)serialization for SPTP messages."""

from dataclasses import dataclass
import struct
from typing import Self

from tasks.task_3.src.protocol.constants import ErrorCode, DeviceMode


@dataclass(slots=True)
class TelemetryPayload:
    """Telemetry readings emitted by the virtual IoT sensors."""
    temperature: float     # Celsius (-40.0 to +85.0)
    humidity: float        # Relative humidity % (0.0 to 100.0)
    pressure: float        # Atmospheric pressure in hPa (300.0 to 1100.0)
    battery_pct: float     # Battery level % (0.0 to 100.0)
    accel_x: float         # Acceleration X in m/s^2
    accel_y: float         # Acceleration Y in m/s^2
    accel_z: float         # Acceleration Z in m/s^2
    device_status: int     # Status bitmask / operational flags

    FORMAT = ">fffffffH"
    SIZE = struct.calcsize(FORMAT)  # 30 bytes

    def to_bytes(self) -> bytes:
        """Pack telemetry readings into compact 30-byte binary format."""
        return struct.pack(
            self.FORMAT,
            self.temperature,
            self.humidity,
            self.pressure,
            self.battery_pct,
            self.accel_x,
            self.accel_y,
            self.accel_z,
            self.device_status,
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> Self:
        """Parse 30-byte binary format into TelemetryPayload."""
        if len(data) < cls.SIZE:
            raise ValueError(f"Telemetry payload too short: {len(data)} < {cls.SIZE}")
        values = struct.unpack(cls.FORMAT, data[:cls.SIZE])
        return cls(
            temperature=values[0],
            humidity=values[1],
            pressure=values[2],
            battery_pct=values[3],
            accel_x=values[4],
            accel_y=values[5],
            accel_z=values[6],
            device_status=values[7],
        )


@dataclass(slots=True)
class CommandPayload:
    """Control command dispatched from server to client."""
    command_id: int          # Unique command ID for tracking and ACK
    target_mode: int         # Target DeviceMode (NORMAL, POWER_SAVING, DIAGNOSTIC, ALERT)
    polling_interval_ms: int # New reporting interval in milliseconds
    flags: int               # Command execution flags

    FORMAT = ">IBIH"
    SIZE = struct.calcsize(FORMAT)  # 11 bytes

    def to_bytes(self) -> bytes:
        """Pack command into 11-byte binary format."""
        return struct.pack(
            self.FORMAT,
            self.command_id,
            self.target_mode,
            self.polling_interval_ms,
            self.flags,
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> Self:
        """Parse binary data into CommandPayload."""
        if len(data) < cls.SIZE:
            raise ValueError(f"Command payload too short: {len(data)} < {cls.SIZE}")
        values = struct.unpack(cls.FORMAT, data[:cls.SIZE])
        return cls(
            command_id=values[0],
            target_mode=values[1],
            polling_interval_ms=values[2],
            flags=values[3],
        )


@dataclass(slots=True)
class CommandAckPayload:
    """Acknowledgement returned by client after executing command."""
    command_id: int          # ID of acknowledged command
    status_code: int         # Resulting status (ErrorCode.SUCCESS or failure code)
    applied_mode: int        # Active mode after applying
    applied_interval_ms: int # Active polling interval after applying

    FORMAT = ">IBBI"
    SIZE = struct.calcsize(FORMAT)  # 10 bytes

    def to_bytes(self) -> bytes:
        """Pack command acknowledgement into 10-byte binary format."""
        return struct.pack(
            self.FORMAT,
            self.command_id,
            self.status_code,
            self.applied_mode,
            self.applied_interval_ms,
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> Self:
        """Parse binary data into CommandAckPayload."""
        if len(data) < cls.SIZE:
            raise ValueError(f"CommandAck payload too short: {len(data)} < {cls.SIZE}")
        values = struct.unpack(cls.FORMAT, data[:cls.SIZE])
        return cls(
            command_id=values[0],
            status_code=values[1],
            applied_mode=values[2],
            applied_interval_ms=values[3],
        )


@dataclass(slots=True)
class HandshakeInitPayload:
    """Phase 1: Client sends 16-byte random Nonce_C and version info."""
    client_nonce: bytes      # 16 bytes random nonce
    protocol_subversion: int # Subversion / capabilities

    FORMAT = ">16sH"
    SIZE = struct.calcsize(FORMAT)  # 18 bytes

    def to_bytes(self) -> bytes:
        if len(self.client_nonce) != 16:
            raise ValueError("client_nonce must be exactly 16 bytes")
        return struct.pack(self.FORMAT, self.client_nonce, self.protocol_subversion)

    @classmethod
    def from_bytes(cls, data: bytes) -> Self:
        if len(data) < cls.SIZE:
            raise ValueError(f"HandshakeInit payload too short: {len(data)} < {cls.SIZE}")
        values = struct.unpack(cls.FORMAT, data[:cls.SIZE])
        return cls(client_nonce=values[0], protocol_subversion=values[1])


@dataclass(slots=True)
class HandshakeChallengePayload:
    """Phase 2: Server sends 16-byte random Nonce_S and 32-byte Challenge."""
    server_nonce: bytes  # 16 bytes random nonce
    challenge: bytes     # 32 bytes cryptographic challenge

    FORMAT = ">16s32s"
    SIZE = struct.calcsize(FORMAT)  # 48 bytes

    def to_bytes(self) -> bytes:
        if len(self.server_nonce) != 16 or len(self.challenge) != 32:
            raise ValueError("Invalid nonce or challenge size")
        return struct.pack(self.FORMAT, self.server_nonce, self.challenge)

    @classmethod
    def from_bytes(cls, data: bytes) -> Self:
        if len(data) < cls.SIZE:
            raise ValueError(f"HandshakeChallenge payload too short: {len(data)} < {cls.SIZE}")
        values = struct.unpack(cls.FORMAT, data[:cls.SIZE])
        return cls(server_nonce=values[0], challenge=values[1])


@dataclass(slots=True)
class HandshakeAuthPayload:
    """Phase 3: Client provides 32-byte cryptographic proof (HMAC of challenge with PSK)."""
    client_proof: bytes  # 32 bytes auth proof

    FORMAT = ">32s"
    SIZE = struct.calcsize(FORMAT)  # 32 bytes

    def to_bytes(self) -> bytes:
        if len(self.client_proof) != 32:
            raise ValueError("client_proof must be exactly 32 bytes")
        return struct.pack(self.FORMAT, self.client_proof)

    @classmethod
    def from_bytes(cls, data: bytes) -> Self:
        if len(data) < cls.SIZE:
            raise ValueError(f"HandshakeAuth payload too short: {len(data)} < {cls.SIZE}")
        values = struct.unpack(cls.FORMAT, data[:cls.SIZE])
        return cls(client_proof=values[0])


@dataclass(slots=True)
class ErrorAlertPayload:
    """Error alert payload with error code and description."""
    error_code: int
    message: str

    def to_bytes(self) -> bytes:
        msg_bytes = self.message.encode("utf-8")
        return struct.pack(f">BH{len(msg_bytes)}s", self.error_code, len(msg_bytes), msg_bytes)

    @classmethod
    def from_bytes(cls, data: bytes) -> Self:
        if len(data) < 3:
            raise ValueError("Error payload too short")
        err_code, msg_len = struct.unpack(">BH", data[:3])
        msg_bytes = data[3:3 + msg_len]
        return cls(error_code=err_code, message=msg_bytes.decode("utf-8", errors="replace"))
