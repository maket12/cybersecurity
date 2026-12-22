"""Tamper-evident cryptographically chained audit logger using SHA3-256."""

from dataclasses import dataclass
import time
from typing import List, Optional, Tuple

from tasks.task_3.src.audit.journal import ChainedJournal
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

    def __init__(self, storage_path: Optional[str] = None):
        self.records: List[AuditRecord] = []
        # Optional durable backing: append-only disk journal with the same
        # SHA3-256 chaining, verified on startup. None = in-memory only.
        self._journal: Optional[ChainedJournal] = ChainedJournal(storage_path) if storage_path else None
        if self._journal is not None:
            self._restore_from_disk()
        self._create_genesis_block()

    def _restore_from_disk(self) -> None:
        """Load persisted records from disk journal, verifying the chain.

        The journal has already cryptographically verified every record's
        content and ordering; here we simply rebuild the in-memory chain,
        recomputing linkage hashes with this logger's own scheme.
        """
        stored, broken, _ = self._journal.load()
        if broken is not None:
            # Tampered/corrupt history: keep only records before the break
            # rather than silently trusting broken data.
            stored = stored[:broken]
        prev_hash = "0" * 64
        for i, rec in enumerate(stored):
            ts = rec.data["timestamp_ms"]
            event_type = rec.data["event_type"]
            dev_hex = rec.data["device_id_hex"]
            details = rec.data["details"]
            record_hash = self._compute_hash(i, ts, event_type, dev_hex, details, prev_hash)
            self.records.append(AuditRecord(
                index=i,
                timestamp_ms=ts,
                event_type=event_type,
                device_id_hex=dev_hex,
                details=details,
                prev_hash=prev_hash,
                record_hash=record_hash,
            ))
            prev_hash = record_hash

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
        if self.records:
            return  # restored from disk, genesis already exists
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
        self._persist(genesis)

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
        self._persist(record)
        return record

    def _persist(self, record: AuditRecord) -> None:
        """Write the record to the durable disk journal (fsync + hash chain)."""
        if self._journal is None:
            return
        self._journal.append({
            "timestamp_ms": record.timestamp_ms,
            "event_type": record.event_type,
            "device_id_hex": record.device_id_hex,
            "details": record.details,
        })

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
