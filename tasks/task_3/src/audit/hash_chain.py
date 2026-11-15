"""Tamper-evident cryptographically chained audit logger using SHA3-256."""

from dataclasses import dataclass
import time
from typing import List, Optional, Tuple

from tasks.task_3.src.crypto.crypto_engine import CryptoEngine


@dataclass
class AuditRecord:
    """A single immutable block in the audit hash chain."""
    index: int
    timestamp_ms: int
    event_type: str
    device_id_hex: str
    details: str
    prev_hash: str
    record_hash: str


class AuditLogger:
    """
    Cryptographic audit logger preventing covert tampering:
    Each event record is cryptographically bound to the preceding record's SHA3-256 hash.
    Any attempt to modify, reorder, or delete past records catastrophically breaks the chain.
    """

    def __init__(self):
        self.records: List[AuditRecord] = []
        self._create_genesis_block()

    @staticmethod
    def _compute_hash(
        index: int,
        timestamp_ms: int,
        event_type: str,
        device_id_hex: str,
        details: str,
        prev_hash: str,
    ) -> str:
        """Compute SHA3-256 hash for a block's content."""
        payload = f"{index}|{timestamp_ms}|{event_type}|{device_id_hex}|{details}|{prev_hash}".encode("utf-8")
        return CryptoEngine.sha3_256(payload).hex()

    def _create_genesis_block(self) -> None:
        """Initialize the root Genesis record (index 0)."""
        ts = int(time.time() * 1000)
        prev = "0" * 64
        h = self._compute_hash(0, ts, "GENESIS", "0" * 32, "Server Audit Initialized", prev)
        genesis = AuditRecord(
            index=0,
            timestamp_ms=ts,
            event_type="GENESIS",
            device_id_hex="0" * 32,
            details="Server Audit Initialized",
            prev_hash=prev,
            record_hash=h,
        )
        self.records.append(genesis)

    def log_event(self, event_type: str, device_id: bytes, details: str) -> AuditRecord:
        """Append a new event block cryptographically linked to the latest record."""
        prev_record = self.records[-1]
        idx = len(self.records)
        ts = int(time.time() * 1000)
        dev_hex = device_id.hex()
        rec_hash = self._compute_hash(idx, ts, event_type, dev_hex, details, prev_record.record_hash)

        record = AuditRecord(
            index=idx,
            timestamp_ms=ts,
            event_type=event_type,
            device_id_hex=dev_hex,
            details=details,
            prev_hash=prev_record.record_hash,
            record_hash=rec_hash,
        )
        self.records.append(record)
        return record

    def verify_integrity(self) -> Tuple[bool, Optional[int], str]:
        """
        Verify mathematical integrity across the entire audit chain.
        Returns: (is_valid, broken_index, description)
        """
        if not self.records:
            return False, 0, "Audit log is empty, missing genesis block"

        # Check genesis
        genesis = self.records[0]
        if genesis.index != 0 or genesis.prev_hash != "0" * 64:
            return False, 0, "Genesis block corrupted"

        expected_genesis_hash = self._compute_hash(
            0,
            genesis.timestamp_ms,
            genesis.event_type,
            genesis.device_id_hex,
            genesis.details,
            genesis.prev_hash,
        )
        if genesis.record_hash != expected_genesis_hash:
            return False, 0, "Genesis record hash mismatch: content modified"

        # Check subsequent chained links
        for i in range(1, len(self.records)):
            curr = self.records[i]
            prev = self.records[i - 1]

            if curr.prev_hash != prev.record_hash:
                return (
                    False,
                    i,
                    f"Chain linkage broken at index {i}: prev_hash does not match record {i - 1} hash",
                )

            recomputed_hash = self._compute_hash(
                curr.index,
                curr.timestamp_ms,
                curr.event_type,
                curr.device_id_hex,
                curr.details,
                curr.prev_hash,
            )
            if curr.record_hash != recomputed_hash:
                return (
                    False,
                    i,
                    f"Hash mismatch at index {i}: record content modified (tampering detected)",
                )

        return True, None, "Hash chain is fully valid and untampered"

    def tamper_record(self, index: int, new_details: str) -> None:
        """Simulate an attacker covertly modifying history without recalculating cryptographic hashes."""
        if 0 <= index < len(self.records):
            self.records[index].details = new_details
