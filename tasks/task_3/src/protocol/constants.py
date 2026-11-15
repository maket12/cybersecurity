"""Constants and enumerations for the SPTP (Secure Protocol for Telemetry & Protection)."""

from enum import IntEnum, IntFlag

MAGIC_BYTES: bytes = b"SECT"  # 0x53454354 ("Secure Telemetry")
PROTOCOL_VERSION: int = 1

# Binary header format:
# Magic (4s), Version (B), MsgType (B), Flags (B), Status (B),
# SequenceID (I), Timestamp (Q), DeviceID (16s), PayloadLength (H)
HEADER_FORMAT: str = ">4sBBBBIQ16sH"
HEADER_SIZE: int = 38
MAC_SIZE: int = 32  # SHA3-256 HMAC (32 bytes)
MIN_PACKET_SIZE: int = HEADER_SIZE + MAC_SIZE  # 70 bytes
MAX_PAYLOAD_SIZE: int = 4096  # 4 KB maximum payload to protect against memory DoS


class MessageType(IntEnum):
    """SPTP message types for connection lifecycle, data transfer, and control."""
    HANDSHAKE_INIT = 0x01        # Client -> Server: Initiates mutual handshake
    HANDSHAKE_CHALLENGE = 0x02   # Server -> Client: Challenge and server nonce
    HANDSHAKE_AUTH = 0x03        # Client -> Server: Challenge response (PSK proof)
    HANDSHAKE_SUCCESS = 0x04     # Server -> Client: Handshake complete, session established
    TELEMETRY = 0x10             # Client -> Server: Encrypted IoT sensor readings
    COMMAND = 0x20               # Server -> Client: Control command (frequency, mode)
    COMMAND_ACK = 0x21           # Client -> Server: Command execution acknowledgement
    HEARTBEAT = 0x30             # Bidirectional: Connection keep-alive ping/pong
    FORCE_REAUTH = 0xFE          # Server -> Client: Downgrade trust, enforce re-handshake
    ERROR_ALERT = 0xFF           # Bidirectional: Protocol error or attack alert


class PacketFlags(IntFlag):
    """Bitmask flags for SPTP packet header."""
    FLAG_NONE = 0x00
    FLAG_ENCRYPTED = 0x01        # Payload is encrypted (Kuznyechik CTR)
    FLAG_ACK_REQ = 0x02          # Receiver must send acknowledgement
    FLAG_EMERGENCY = 0x04        # High-priority telemetry/alert
    FLAG_REAUTH = 0x08           # Re-authentication flag


class ErrorCode(IntEnum):
    """Status and error codes across the protocol."""
    SUCCESS = 0x00
    ERR_MAGIC = 0x01             # Invalid magic bytes
    ERR_VERSION = 0x02           # Unsupported protocol version
    ERR_AUTH_FAIL = 0x03         # Challenge-response authentication failure
    ERR_REPLAY = 0x04            # Replay attack detected (duplicate or stale sequence)
    ERR_TAMPERED = 0x05          # HMAC/MAC validation failed (packet modified in transit)
    ERR_RATE_LIMIT = 0x06        # Request frequency exceeded client quota
    ERR_PAYLOAD_TOO_LARGE = 0x07 # Payload length exceeds MAX_PAYLOAD_SIZE
    ERR_UNKNOWN_DEVICE = 0x08    # Device ID not registered in database
    ERR_UNTRUSTED = 0x09         # Device trust score below threshold (isolated)
    ERR_INVALID_COMMAND = 0x0A   # Command ID or parameter out of bounds
    ERR_SANITY_FAIL = 0x0B       # Sensor readings violated physical invariants


class DeviceMode(IntEnum):
    """Operating modes of the virtual IoT device."""
    MODE_NORMAL = 0x01           # Standard telemetry reporting (e.g. every 1000ms)
    MODE_POWER_SAVING = 0x02     # Low-frequency reporting (e.g. every 5000ms)
    MODE_DIAGNOSTIC = 0x03       # High-frequency detailed telemetry (e.g. every 200ms)
    MODE_ALERT = 0x04            # Emergency state reporting
