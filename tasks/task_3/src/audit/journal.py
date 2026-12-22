"""Append-only disk journal with SHA3-256 hash chaining.

Every record is written as a single JSON line followed by fsync, and each
record carries a SHA3-256 hash covering its content plus the previous record's
hash. Any modification, deletion, or reordering of lines breaks the chain and
is detected on load. This gives durable, tamper-evident server-side storage
without requiring a database or key management.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from tasks.task_3.src.crypto.crypto_engine import CryptoEngine


@dataclass
class JournalRecord:
    """A single chained record as stored on disk."""
    index: int
    prev_hash: str
    record_hash: str
    data: Dict[str, Any]


class ChainedJournal:
    """
    Append-only JSONL journal protected by a SHA3-256 hash chain.

    Usage:
        journal = ChainedJournal("/path/to/audit.jsonl")
        journal.append({"event": "AUTH_SUCCESS", ...})   # writes + fsyncs
        records = journal.load()                          # verifies chain
    """

    GENESIS_PREV = "0" * 64

    def __init__(self, path: str):
        self.path = path
        self._records: Optional[List[JournalRecord]] = None

    @staticmethod
    def _compute_hash(index: int, prev_hash: str, data: Dict[str, Any]) -> str:
        """SHA3-256 over canonical (sorted-key) JSON + chain linkage."""
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
        payload = f"{index}|{prev_hash}|{canonical}".encode("utf-8")
        return CryptoEngine.sha3_256(payload).hex()

    def append(self, data: Dict[str, Any]) -> JournalRecord:
        """Append a record, persist to disk atomically, and return it."""
        records = self._load_if_needed()
        index = len(records)
        prev_hash = records[-1].record_hash if records else self.GENESIS_PREV
        record_hash = self._compute_hash(index, prev_hash, data)
        record = JournalRecord(index=index, prev_hash=prev_hash, record_hash=record_hash, data=data)
        records.append(record)

        # Atomic durable write: write to temp file in the same directory,
        # fsync, then os.replace() so a crash never leaves a torn journal.
        directory = os.path.dirname(os.path.abspath(self.path)) or "."
        fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".journal_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                for rec in records:
                    f.write(json.dumps({
                        "index": rec.index,
                        "prev_hash": rec.prev_hash,
                        "record_hash": rec.record_hash,
                        "data": rec.data,
                    }, sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self.path)
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        return record

    def _load_if_needed(self) -> List[JournalRecord]:
        if self._records is None:
            self._records, _, _ = self.load()
        return self._records

    def load(self) -> Tuple[List[JournalRecord], Optional[int], str]:
        """
        Read the journal from disk and verify the full hash chain.
        Returns: (records, broken_index_or_None, status_message)
        """
        records: List[JournalRecord] = []
        if not os.path.exists(self.path):
            self._records = records
            return records, None, "Journal does not exist yet (empty)"

        with open(self.path, "r", encoding="utf-8") as f:
            for line_no, line in enumerate(f):
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    record = JournalRecord(
                        index=entry["index"],
                        prev_hash=entry["prev_hash"],
                        record_hash=entry["record_hash"],
                        data=entry["data"],
                    )
                except (KeyError, json.JSONDecodeError):
                    self._records = records
                    return records, line_no, f"Corrupt journal line {line_no}: not valid JSON/structure"
                records.append(record)

        # Verify chain integrity
        prev_hash = self.GENESIS_PREV
        for i, rec in enumerate(records):
            if rec.index != i:
                self._records = records
                return records, i, f"Record index gap at position {i} (deletion detected)"
            if rec.prev_hash != prev_hash:
                self._records = records
                return records, i, f"Chain linkage broken at index {i}: prev_hash mismatch (reordering/tampering)"
            if rec.record_hash != self._compute_hash(rec.index, rec.prev_hash, rec.data):
                self._records = records
                return records, i, f"Hash mismatch at index {i}: record content modified (tampering detected)"
            prev_hash = rec.record_hash

        self._records = records
        return records, None, f"Journal valid: {len(records)} records, chain intact"

    def invalidate_cache(self) -> None:
        """Force re-read from disk on next access (e.g. after external rotation)."""
        self._records = None
