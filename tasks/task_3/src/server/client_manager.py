"""Client profiles, telemetry repository, and command dispatch queues."""

from dataclasses import dataclass, field
import time
from typing import Dict, List, Optional

from tasks.task_3.src.crypto.session import ClientSession
from tasks.task_3.src.protocol.constants import DeviceMode, ErrorCode
from tasks.task_3.src.protocol.messages import TelemetryPayload, CommandPayload


@dataclass
class ClientProfile:
    """Persistent operational profile and history of a registered IoT client device."""
    device_id: bytes
    name: str
    psk: bytes
    session: ClientSession
    registered_at: float = field(default_factory=time.time)
    current_mode: DeviceMode = DeviceMode.MODE_NORMAL
    polling_interval_ms: int = 1000
    telemetry_history: List[TelemetryPayload] = field(default_factory=list)
    last_telemetry: Optional[TelemetryPayload] = None
    command_queue: List[CommandPayload] = field(default_factory=list)
    pending_commands: Dict[int, CommandPayload] = field(default_factory=dict)
    max_history_entries: int = 100


class ClientManager:
    """Manages registered IoT client devices, command queues, and sensor records."""

    def __init__(self):
        self._clients: Dict[bytes, ClientProfile] = {}

    def register_device(self, device_id: bytes, name: str, psk: bytes) -> ClientProfile:
        """Register a new device with known PSK and create associated security session."""
        if len(device_id) != 16:
            raise ValueError("device_id must be exactly 16 bytes")
        if len(psk) != 32:
            raise ValueError("psk must be exactly 32 bytes")

        session = ClientSession(device_id=device_id, psk=psk)
        profile = ClientProfile(
            device_id=device_id,
            name=name,
            psk=psk,
            session=session,
        )
        self._clients[device_id] = profile
        return profile

    def get_client(self, device_id: bytes) -> Optional[ClientProfile]:
        """Look up client profile by device ID."""
        return self._clients.get(device_id)

    def all_clients(self) -> List[ClientProfile]:
        """Return list of all registered clients."""
        return list(self._clients.values())

    def record_telemetry(self, device_id: bytes, telemetry: TelemetryPayload) -> None:
        """Store accepted telemetry packet in client history buffer."""
        client = self._clients.get(device_id)
        if not client:
            return

        client.last_telemetry = telemetry
        client.telemetry_history.append(telemetry)
        if len(client.telemetry_history) > client.max_history_entries:
            client.telemetry_history.pop(0)

    def queue_command(self, device_id: bytes, command: CommandPayload) -> None:
        """Queue a command to be transmitted to the client."""
        client = self._clients.get(device_id)
        if not client:
            raise ValueError(f"Unknown device: {device_id.hex()}")

        client.command_queue.append(command)

    def pop_next_command(self, device_id: bytes) -> Optional[CommandPayload]:
        """Retrieve and mark next command in queue as pending acknowledgement."""
        client = self._clients.get(device_id)
        if not client or not client.command_queue:
            return None

        cmd = client.command_queue.pop(0)
        client.pending_commands[cmd.command_id] = cmd
        return cmd

    def ack_command(self, device_id: bytes, command_id: int, status_code: int) -> Optional[CommandPayload]:
        """Handle command acknowledgement from client, updating device operational state."""
        client = self._clients.get(device_id)
        if not client:
            return None

        cmd = client.pending_commands.pop(command_id, None)
        if cmd and status_code == ErrorCode.SUCCESS:
            client.current_mode = DeviceMode(cmd.target_mode)
            client.polling_interval_ms = cmd.polling_interval_ms
        return cmd
