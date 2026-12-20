"""Unit tests for the local tamper-evident SHA3-256 audit log."""

from dataclasses import replace

from tasks.task_4.src.client_audit import ClientAuditLog


def test_audit_chain_valid() -> None:
    log = ClientAuditLog()
    log.append("AUTH", "Handshake started")
    log.append("TX", "Telemetry seq=1")
    log.append("CMD", "Switched to MODE_ECO")
    ok, broken_idx, msg = log.verify_integrity()
    assert ok is True
    assert broken_idx is None
    assert "3 records" in msg


def test_audit_detects_tampering() -> None:
    log = ClientAuditLog()
    log.append("AUTH", "Handshake ok")
    log.append("CMD", "Original command")
    log.append("TX", "Telemetry seq=2")

    # Tamper with record #1
    log._records[1] = replace(log._records[1], details="Injected fake command")
    ok, broken_idx, _ = log.verify_integrity()
    assert ok is False
    assert broken_idx == 1


def test_audit_detects_deletion() -> None:
    log = ClientAuditLog()
    log.append("AUTH", "Event 0")
    log.append("TX", "Event 1")
    log.append("TX", "Event 2")
    del log._records[1]
    ok, broken_idx, _ = log.verify_integrity()
    assert ok is False
    assert broken_idx == 1
