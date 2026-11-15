"""Unit tests for the Tamper-Evident Hash Chain Audit Logger."""

import pytest
from tasks.task_3.src.audit.hash_chain import AuditLogger, AuditRecord


def test_audit_logger_genesis_and_chaining():
    """Verify genesis block creation and SHA3-256 link chaining."""
    logger = AuditLogger()
    assert len(logger.records) == 1
    genesis = logger.records[0]
    assert genesis.index == 0
    assert genesis.event_type == "GENESIS"
    assert genesis.prev_hash == "0" * 64
    assert len(genesis.record_hash) == 64

    # Log 3 events
    r1 = logger.log_event("AUTH_SUCCESS", b"\x11" * 16, "Mutual handshake complete")
    r2 = logger.log_event("TELEMETRY_RX", b"\x11" * 16, "Temp: 24.2C, Battery: 98%")
    r3 = logger.log_event("COMMAND_SENT", b"\x11" * 16, "Set interval: 5000ms")

    assert len(logger.records) == 4
    assert r1.prev_hash == genesis.record_hash
    assert r2.prev_hash == r1.record_hash
    assert r3.prev_hash == r2.record_hash

    # Integrity verification passes
    is_valid, broken_idx, msg = logger.verify_integrity()
    assert is_valid is True
    assert broken_idx is None


def test_audit_logger_tamper_detection():
    """Verify that modifying any past log entry breaks the hash chain (unforgeable history)."""
    logger = AuditLogger()
    logger.log_event("AUTH_SUCCESS", b"\x11" * 16, "Mutual handshake complete")
    logger.log_event("ATTACK_DETECTED", b"\x11" * 16, "Replay attack detected, penalty applied")
    logger.log_event("TELEMETRY_RX", b"\x11" * 16, "Temp: 25.0C")

    # Attacker attempts to modify record 2 to hide the attack
    logger.tamper_record(index=2, new_details="Normal telemetry received")

    # Verification must catch the tampering immediately
    is_valid, broken_idx, msg = logger.verify_integrity()
    assert is_valid is False
    assert broken_idx == 2
    assert "Hash mismatch" in msg or "Chain broken" in msg


def test_audit_logger_deletion_detection():
    """Verify that deleting a record breaks the previous hash linkage."""
    logger = AuditLogger()
    logger.log_event("E1", b"\x01" * 16, "Event 1")
    logger.log_event("E2", b"\x01" * 16, "Event 2")
    logger.log_event("E3", b"\x01" * 16, "Event 3")

    # Attacker deletes event 2
    del logger.records[2]

    # Verification must detect broken prev_hash link
    is_valid, broken_idx, msg = logger.verify_integrity()
    assert is_valid is False
    assert "Chain linkage broken" in msg
