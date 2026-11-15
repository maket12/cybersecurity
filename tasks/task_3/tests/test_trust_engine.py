"""Unit tests for the Zero-Trust Engine and Client Manager."""

import time
import pytest
from tasks.task_3.src.crypto.session import ClientSession
from tasks.task_3.src.protocol.constants import DeviceMode, ErrorCode
from tasks.task_3.src.protocol.messages import TelemetryPayload, CommandPayload
from tasks.task_3.src.server.trust_engine import (
    TrustEngine,
    TrustLevel,
    PENALTY_REPLAY,
    PENALTY_TAMPER,
    PENALTY_RATE_LIMIT,
)
from tasks.task_3.src.server.client_manager import ClientManager, ClientProfile


def test_initial_trust_score():
    """Verify newly authenticated session starts with 1.0 trust score."""
    session = ClientSession(device_id=b"\x01" * 16, psk=b"\x02" * 32)
    session.establish_keys(nonce_c=b"\x03" * 16, nonce_s=b"\x04" * 16)

    assert session.trust_score == 1.0
    assert TrustEngine.get_level(session.trust_score) == TrustLevel.TRUSTED
    assert TrustEngine.can_process_telemetry(session) is True
    assert TrustEngine.can_dispatch_command(session) is True


def test_trust_degradation_transitions():
    """Verify step-by-step downgrade: TRUSTED -> SUSPICIOUS -> UNTRUSTED -> BANNED."""
    session = ClientSession(device_id=b"\x01" * 16, psk=b"\x02" * 32)
    session.establish_keys(nonce_c=b"\x03" * 16, nonce_s=b"\x04" * 16)

    # 1. Rate limit penalty (-0.25) -> 0.75 (SUSPICIOUS)
    score, level = TrustEngine.apply_penalty(session, "rate_limit", PENALTY_RATE_LIMIT)
    assert score == pytest.approx(0.75, 0.01)
    assert level == TrustLevel.SUSPICIOUS
    assert TrustEngine.can_process_telemetry(session) is True
    assert TrustEngine.can_dispatch_command(session) is False  # Commands withheld under suspicion

    # 2. Replay attack penalty (-0.4) -> 0.35 (UNTRUSTED)
    score, level = TrustEngine.apply_penalty(session, "replay", PENALTY_REPLAY)
    assert score == pytest.approx(0.35, 0.01)
    assert level == TrustLevel.UNTRUSTED
    assert TrustEngine.can_process_telemetry(session) is False
    assert TrustEngine.requires_reauth(session) is True

    # 3. Tampering penalty (-0.5) -> 0.0 (BANNED)
    score, level = TrustEngine.apply_penalty(session, "tamper", PENALTY_TAMPER)
    assert score == 0.0
    assert level == TrustLevel.BANNED
    assert TrustEngine.is_banned(session) is True


def test_trust_recovery_via_reauth():
    """Verify trust restoration to probation state upon successful re-authentication."""
    session = ClientSession(device_id=b"\x01" * 16, psk=b"\x02" * 32)
    session.establish_keys(nonce_c=b"\x03" * 16, nonce_s=b"\x04" * 16)
    session.trust_score = 0.35  # UNTRUSTED

    TrustEngine.restore_trust_on_reauth(session)
    assert session.trust_score == pytest.approx(0.85, 0.01)
    assert TrustEngine.get_level(session.trust_score) == TrustLevel.TRUSTED


def test_client_manager_profiles_and_queues():
    """Verify client profile registration, telemetry recording, and command queuing."""
    mgr = ClientManager()
    dev_id = b"\x10" * 16
    psk = b"\x20" * 32

    client = mgr.register_device(dev_id, "Soil Moisture Sensor #4", psk)
    assert client.name == "Soil Moisture Sensor #4"
    assert client.current_mode == DeviceMode.MODE_NORMAL
    assert client.polling_interval_ms == 1000

    # Record telemetry
    telem = TelemetryPayload(21.0, 45.0, 1012.0, 99.0, 0.0, 0.0, 9.8, 1)
    mgr.record_telemetry(dev_id, telem)
    assert len(client.telemetry_history) == 1
    assert client.last_telemetry == telem

    # Queue command
    cmd = CommandPayload(command_id=500, target_mode=DeviceMode.MODE_POWER_SAVING, polling_interval_ms=5000, flags=0)
    mgr.queue_command(dev_id, cmd)
    assert len(client.command_queue) == 1

    # Pop and ACK command
    pending = mgr.pop_next_command(dev_id)
    assert pending == cmd
    assert client.pending_commands[500] == cmd

    mgr.ack_command(dev_id, command_id=500, status_code=ErrorCode.SUCCESS)
    assert 500 not in client.pending_commands
    assert client.current_mode == DeviceMode.MODE_POWER_SAVING
    assert client.polling_interval_ms == 5000
