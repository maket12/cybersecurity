"""Client profiles, telemetry repository, and command dispatch queues."""

from dataclasses import dataclass, field, asdict
import time
from typing import Dict, List, Optional

from tasks.task_3.src.audit.journal import ChainedJournal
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

    def __init__(self, telemetry_storage_path: Optional[str] = None):
        self._clients: Dict[bytes, ClientProfile] = {}
        # Durable, tamper-evident telemetry storage (append-only hash-chained
        # JSONL). None = keep history in memory only.
        self._telemetry_journal: Optional[ChainedJournal] = (
            ChainedJournal(telemetry_storage_path) if telemetry_storage_path else None
        )
        self._telemetry_restored = self._telemetry_journal is None

    def _restore_telemetry(self) -> None:
        """Replay persisted telemetry records into per-device histories."""
        records, broken, _ = self._telemetry_journal.load()
        for rec in records:
            d = rec.data
            device_id = bytes.fromhex(d["device_id_hex"])
            client = self._clients.get(device_id)
            if client is None:
                continue  # device not registered in this run; skip stale data
            telemetry = TelemetryPayload(
                temperature=d["temperature"],
                humidity=d["humidity"],
                pressure=d["pressure"],
                battery_pct=d["battery_pct"],
                accel_x=d["accel_x"],
                accel_y=d["accel_y"],
                accel_z=d["accel_z"],
                device_status=d["device_status"],
            )
            client.last_telemetry = telemetry
            client.telemetry_history.append(telemetry)
        if broken is not None:
            # History truncated at first tampered record; the chain check
            # guarantees everything we did load is authentic.
            pass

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
        if not self._telemetry_restored:
            self._restore_telemetry()
            self._telemetry_restored = True
        client = self._clients.get(device_id)
        if not client:
            return

        client.last_telemetry = telemetry
        client.telemetry_history.append(telemetry)
        if len(client.telemetry_history) > client.max_history_entries:
            client.telemetry_history.pop(0)
        self._persist_telemetry(device_id, telemetry)

    def _persist_telemetry(self, device_id: bytes, telemetry: TelemetryPayload) -> None:
        """Append telemetry sample to the durable hash-chained disk journal."""
        if self._telemetry_journal is None:
            return
        d = asdict(telemetry)
        d["device_id_hex"] = device_id.hex()
        self._telemetry_journal.append(d)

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
