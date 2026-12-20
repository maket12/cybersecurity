"""Tamper-evident local audit log with SHA3-256 hash chaining for the SPTP client."""

from __future__ import annotations

from dataclasses import dataclass
import time
from typing import List, Optional, Tuple

from tasks.task_3.src.crypto.crypto_engine import CryptoEngine


@dataclass(frozen=True)
class AuditRecord:
    """Single immutable audit entry linked to the previous record via SHA3-256."""

    index: int
    timestamp_ms: int
    event_type: str
    details: str
    prev_hash: str
    record_hash: str


def _compute_record_hash(
    index: int,
    timestamp_ms: int,
    event_type: str,
    details: str,
    prev_hash: str,
) -> str:
    payload = f"{index}|{timestamp_ms}|{event_type}|{details}|{prev_hash}".encode("utf-8")
    return CryptoEngine.sha3_256(payload).hex()


class ClientAuditLog:
    """Append-only local hash chain proving the client runtime was not silently tampered with."""

    GENESIS_HASH = "0" * 64

    def __init__(self) -> None:
        self._records: List[AuditRecord] = []

    @property
    def records(self) -> List[AuditRecord]:
        return list(self._records)

    def append(self, event_type: str, details: str) -> AuditRecord:
        """Append a new cryptographically chained event to the local audit log."""
        index = len(self._records)
        timestamp_ms = int(time.time() * 1000)
        prev_hash = self._records[-1].record_hash if self._records else self.GENESIS_HASH
        record_hash = _compute_record_hash(index, timestamp_ms, event_type, details, prev_hash)
        record = AuditRecord(
            index=index,
            timestamp_ms=timestamp_ms,
            event_type=event_type,
            details=details,
            prev_hash=prev_hash,
            record_hash=record_hash,
        )
        self._records.append(record)
        return record

    def verify_integrity(self) -> Tuple[bool, Optional[int], str]:
        """Verify every link in the SHA3-256 hash chain from genesis to head."""
        expected_prev = self.GENESIS_HASH
        for i, rec in enumerate(self._records):
            if rec.index != i:
                return False, i, f"Index mismatch at record {i}: got {rec.index}"
            if rec.prev_hash != expected_prev:
                return False, i, f"Broken prev_hash link at record {i}"
            recomputed = _compute_record_hash(
                rec.index,
                rec.timestamp_ms,
                rec.event_type,
                rec.details,
                rec.prev_hash,
            )
            if rec.record_hash != recomputed:
                return False, i, f"Tampered record hash at index {i}"
            expected_prev = rec.record_hash
        return True, None, f"OK ({len(self._records)} records verified)"

    def latest_hash(self) -> str:
        """Return the head hash of the chain (or genesis hash if empty)."""
        return self._records[-1].record_hash if self._records else self.GENESIS_HASH
