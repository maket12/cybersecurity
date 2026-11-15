"""Packet framing, serialization, and deserialization for SPTP."""

from dataclasses import dataclass
import struct
import time
from typing import Self

from tasks.task_3.src.protocol.constants import (
    MAGIC_BYTES,
    PROTOCOL_VERSION,
    HEADER_FORMAT,
    HEADER_SIZE,
    MAC_SIZE,
    MIN_PACKET_SIZE,
    MAX_PAYLOAD_SIZE,
    MessageType,
    PacketFlags,
    ErrorCode,
)


class ProtocolError(Exception):
    """Raised when incoming packet violates SPTP specification or integrity."""
    def __init__(self, message: str, code: ErrorCode = ErrorCode.ERR_MAGIC):
        super().__init__(message)
        self.code = code


@dataclass(slots=True)
class SPTPHeader:
    """Fixed-size 38-byte binary header for SPTP packets."""
    magic: bytes           # 4 bytes: b"SECT"
    version: int           # 1 byte: uint8
    msg_type: int          # 1 byte: MessageType
    flags: int             # 1 byte: PacketFlags bitmask
    status: int            # 1 byte: ErrorCode
    sequence_id: int       # 4 bytes: uint32 sequence counter
    timestamp: int         # 8 bytes: uint64 epoch timestamp in ms
    device_id: bytes       # 16 bytes: device UUID raw bytes
    payload_length: int    # 2 bytes: uint16 length of following payload

    def to_bytes(self) -> bytes:
        """Serialize header into 38 bytes."""
        if len(self.device_id) != 16:
            raise ProtocolError("Device ID must be exactly 16 bytes", ErrorCode.ERR_UNKNOWN_DEVICE)
        return struct.pack(
            HEADER_FORMAT,
            self.magic,
            self.version,
            self.msg_type,
            self.flags,
            self.status,
            self.sequence_id,
            self.timestamp,
            self.device_id,
            self.payload_length,
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> Self:
        """Parse 38-byte slice into SPTPHeader."""
        if len(data) < HEADER_SIZE:
            raise ProtocolError(f"Header slice too short: {len(data)} < {HEADER_SIZE}", ErrorCode.ERR_MAGIC)
        magic, ver, mtype, flags, status, seq_id, ts, dev_id, plen = struct.unpack(
            HEADER_FORMAT, data[:HEADER_SIZE]
        )
        if magic != MAGIC_BYTES:
            raise ProtocolError(f"Invalid magic bytes: {magic!r}", ErrorCode.ERR_MAGIC)
        if ver != PROTOCOL_VERSION:
            raise ProtocolError(f"Unsupported protocol version: {ver}", ErrorCode.ERR_VERSION)
        if plen > MAX_PAYLOAD_SIZE:
            raise ProtocolError(f"Payload length exceeds maximum allowed: {plen}", ErrorCode.ERR_PAYLOAD_TOO_LARGE)
        return cls(
            magic=magic,
            version=ver,
            msg_type=mtype,
            flags=flags,
            status=status,
            sequence_id=seq_id,
            timestamp=ts,
            device_id=dev_id,
            payload_length=plen,
        )


@dataclass(slots=True)
class SPTPPacket:
    """Complete SPTP packet including header, variable payload, and 32-byte MAC."""
    header: SPTPHeader
    payload: bytes
    mac: bytes  # 32-byte authentication tag

    def to_bytes(self) -> bytes:
        """Serialize full packet."""
        return serialize_packet(self)


def serialize_packet(packet: SPTPPacket) -> bytes:
    """Serialize a complete SPTPPacket into contiguous binary byte stream."""
    if len(packet.mac) != MAC_SIZE:
        raise ProtocolError(f"MAC size must be exactly {MAC_SIZE} bytes (got {len(packet.mac)})")
    hdr_bytes = packet.header.to_bytes()
    return hdr_bytes + packet.payload + packet.mac


def parse_packet(data: bytes) -> SPTPPacket:
    """Parse raw binary data into an SPTPPacket with size and consistency validation."""
    if len(data) < MIN_PACKET_SIZE:
        raise ProtocolError(f"Packet too short: {len(data)} < {MIN_PACKET_SIZE}", ErrorCode.ERR_MAGIC)

    header = SPTPHeader.from_bytes(data[:HEADER_SIZE])
    expected_total_len = HEADER_SIZE + header.payload_length + MAC_SIZE
    if len(data) != expected_total_len:
        raise ProtocolError(
            f"Payload length mismatch: expected total {expected_total_len} bytes, got {len(data)}",
            ErrorCode.ERR_PAYLOAD_TOO_LARGE,
        )

    payload = data[HEADER_SIZE : HEADER_SIZE + header.payload_length]
    mac = data[HEADER_SIZE + header.payload_length :]
    return SPTPPacket(header=header, payload=payload, mac=mac)


def create_packet(
    msg_type: MessageType,
    device_id: bytes,
    sequence_id: int,
    payload: bytes = b"",
    flags: int = PacketFlags.FLAG_NONE,
    status: int = ErrorCode.SUCCESS,
    timestamp_ms: int | None = None,
    mac: bytes = b"\x00" * MAC_SIZE,
) -> SPTPPacket:
    """Helper factory for creating SPTPPacket with sensible defaults."""
    if timestamp_ms is None:
        timestamp_ms = int(time.time() * 1000)
    if len(device_id) != 16:
        raise ValueError("device_id must be exactly 16 bytes")

    header = SPTPHeader(
        magic=MAGIC_BYTES,
        version=PROTOCOL_VERSION,
        msg_type=msg_type,
        flags=flags,
        status=status,
        sequence_id=sequence_id,
        timestamp=timestamp_ms,
        device_id=device_id,
        payload_length=len(payload),
    )
    return SPTPPacket(header=header, payload=payload, mac=mac)
