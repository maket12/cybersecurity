"""Tests for durable on-disk hash-chained journal storage (audit + telemetry)."""

import os

from tasks.task_3.src.audit.hash_chain import AuditLogger
from tasks.task_3.src.audit.journal import ChainedJournal
from tasks.task_3.src.server.client_manager import ClientManager
from tasks.task_3.src.protocol.messages import TelemetryPayload


DEV_ID = bytes.fromhex("11223344556677889900aabbccddeeff")


def _sample_telemetry() -> TelemetryPayload:
    return TelemetryPayload(
        temperature=23.5, humidity=45.0, pressure=1013.25, battery_pct=99.0,
        accel_x=0.01, accel_y=-0.01, accel_z=9.81, device_status=1,
    )


def test_journal_survives_reload(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    a1 = AuditLogger(storage_path=path)
    a1.log_event("AUTH_SUCCESS", DEV_ID, "handshake complete")
    a1.log_event("TELEMETRY_RX", DEV_ID, "seq=1")

    # New instance over the same file: records restored, chain verifies
    a2 = AuditLogger(storage_path=path)
    assert [r.event_type for r in a2.records] == ["GENESIS", "AUTH_SUCCESS", "TELEMETRY_RX"]
    valid, broken, _ = a2.verify_integrity()
    assert valid and broken is None


def test_journal_detects_tampering(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    a1 = AuditLogger(storage_path=path)
    a1.log_event("AUTH_SUCCESS", DEV_ID, "original")

    # Attacker edits a line on disk
    with open(path, "r", encoding="utf-8") as f:
        lines = f.readlines()
    lines[1] = lines[1].replace("original", "forged")
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(lines)

    journal = ChainedJournal(path)
    _, broken, msg = journal.load()
    assert broken is not None
    assert "tampering" in msg or "mismatch" in msg


def test_journal_detects_deleted_line(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    a1 = AuditLogger(storage_path=path)
    a1.log_event("A", DEV_ID, "1")
    a1.log_event("B", DEV_ID, "2")
    a1.log_event("C", DEV_ID, "3")

    # Attacker removes a middle record (e.g. to hide an incident)
    with open(path, "r", encoding="utf-8") as f:
        lines = f.readlines()
    os.unlink(path)
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(lines[:2] + lines[3:])

    journal = ChainedJournal(path)
    _, broken, msg = journal.load()
    assert broken is not None
    # The surviving record now either has a wrong index or a broken prev_hash
    assert "gap" in msg or "linkage" in msg


def test_telemetry_persisted_and_restored(tmp_path):
    path = str(tmp_path / "telemetry.jsonl")
    cm1 = ClientManager(telemetry_storage_path=path)
    cm1.register_device(DEV_ID, "Device A", b"k" * 32)
    cm1.record_telemetry(DEV_ID, _sample_telemetry())

    # New manager over same file, same device re-registered
    cm2 = ClientManager(telemetry_storage_path=path)
    cm2.register_device(DEV_ID, "Device A", b"k" * 32)
    cm2.record_telemetry(DEV_ID, _sample_telemetry())  # triggers lazy restore

    client = cm2.get_client(DEV_ID)
    assert len(client.telemetry_history) == 2
    assert client.last_telemetry.temperature == 23.5


def test_in_memory_mode_unchanged(tmp_path):
    a = AuditLogger()
    a.log_event("X", DEV_ID, "y")
    assert len(a.records) == 2  # genesis + event, no disk involved
    cm = ClientManager()
    cm.register_device(DEV_ID, "D", b"k" * 32)
    cm.record_telemetry(DEV_ID, _sample_telemetry())
    assert len(cm.get_client(DEV_ID).telemetry_history) == 1
