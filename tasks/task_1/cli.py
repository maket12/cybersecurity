#!/usr/bin/env python3
"""
SHA-3 (256) File Hashing CLI Tool.

Usage:
    python cli.py <path_to_file> [options]

Options:
    --verify <expected_hash>   Verify file digest against expected hash (constant-time).
    --compare-reference        Compare custom SHA3-256 output with Python's hashlib.sha3_256.
    --benchmark                Display computation time and processing throughput (MB/s).
    --chunk-size <bytes>       Set buffer chunk size in bytes (default: 65536).

Security Features:
    - Path Traversal & Windows DOS Device Blocking (CWE-22 / CWE-400)
    - Side-Channel Timing Attack Prevention in verification (CWE-208)
    - Streaming File Processing with constant memory footprint (CWE-770)
"""

import argparse
import hashlib
import sys
import time
from pathlib import Path

# Add project root to sys.path to enable imports whether run from root or task directory
_current_dir = Path(__file__).resolve().parent
_repo_root = _current_dir.parent.parent
if str(_repo_root) not in sys.path:
    sys.path.insert(0, str(_repo_root))

from tasks.task_1.src.sha3_256 import hash_file
from tasks.task_1.src.security import (
    constant_time_compare,
    validate_safe_file_path,
    SecurityError,
)


def format_size(num_bytes: int) -> str:
    """Format byte count into human-readable representation."""
    for unit in ["B", "KB", "MB", "GB"]:
        if num_bytes < 1024.0:
            return f"{num_bytes:.2f} {unit}"
        num_bytes /= 1024.0
    return f"{num_bytes:.2f} TB"


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="sha3_256",
        description="Secure SHA-3 (256) File Hashing Tool (NIST FIPS 202 Compliance)",
        epilog="Cybersecurity laboratory work: SHA-3 (256) implementation.",
    )
    parser.add_argument(
        "file",
        help="Path to the file to hash (input file required).",
    )
    parser.add_argument(
        "--verify",
        type=str,
        metavar="HEX_DIGEST",
        help="Verify computed hash against expected 64-char hex digest (constant-time).",
    )
    parser.add_argument(
        "--compare-reference",
        action="store_true",
        help="Compare computed hash directly against standard library hashlib.sha3_256.",
    )
    parser.add_argument(
        "--benchmark",
        action="store_true",
        help="Benchmark hashing execution time and throughput speed.",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=65536,
        help="Streaming chunk size in bytes (default: 65536).",
    )

    args = parser.parse_args()

    try:
        # 1. Security Check: Validate path and detect reserved devices / traversal
        safe_path = validate_safe_file_path(args.file)
        file_size = safe_path.stat().st_size

        print(f"[*] Target File:    {safe_path.name}")
        print(f"[*] File Path:      {safe_path}")
        print(f"[*] File Size:      {file_size} bytes ({format_size(file_size)})")
        print(f"[*] Chunk Buffer:   {args.chunk_size} bytes")

        # 2. Compute SHA-3 (256) digest
        start_time = time.perf_counter()
        computed_hash = hash_file(safe_path, chunk_size=args.chunk_size)
        elapsed_time = time.perf_counter() - start_time

        print(f"\n[+] SHA3-256 Digest: {computed_hash}")

        # Benchmark reporting
        if args.benchmark:
            throughput_mb_s = (file_size / (1024 * 1024)) / elapsed_time if elapsed_time > 0 else 0
            print(f"[*] Time Taken:     {elapsed_time:.4f} seconds")
            print(f"[*] Throughput:     {throughput_mb_s:.2f} MB/s")

        # 3. Compare with hashlib reference
        if args.compare_reference:
            hasher_ref = hashlib.sha3_256()
            with open(safe_path, "rb") as f:
                while True:
                    c = f.read(args.chunk_size)
                    if not c:
                        break
                    hasher_ref.update(c)
            ref_hash = hasher_ref.hexdigest()
            print(f"[+] Reference Hash:  {ref_hash}")
            if constant_time_compare(computed_hash.encode("ascii"), ref_hash.encode("ascii")):
                print("[SUCCESS] Hashes MATCH EXACTLY with NIST/hashlib standard! (100% Equal)")
            else:
                print("[ERROR] Mismatch with reference standard!")
                return 1

        # 4. Verify against expected hash provided by user
        if args.verify:
            expected = args.verify.strip().lower()
            # [ИНФОРМАЦИОННАЯ БЕЗОПАСНОСТЬ: CWE-208 - Сравнение в константном времени]
            # Защита от тайминг-атак при проверке контрольной суммы
            matches = constant_time_compare(
                computed_hash.encode("ascii"),
                expected.encode("ascii"),
            )
            print(f"\n[*] Expected Hash:  {expected}")
            if matches:
                print("[SUCCESS] Integrity Check: PASSED (Digest verified securely).")
            else:
                print("[FAIL] Integrity Check: FAILED (Digest mismatch!).")
                return 1

        return 0

    except SecurityError as sec_err:
        print(f"[SECURITY ALERT] {sec_err}", file=sys.stderr)
        return 2
    except FileNotFoundError as fnf_err:
        print(f"[ERROR] {fnf_err}", file=sys.stderr)
        return 3
    except PermissionError as perm_err:
        print(f"[ERROR] Permission denied: {perm_err}", file=sys.stderr)
        return 4
    except Exception as exc:
        print(f"[UNEXPECTED ERROR] {exc}", file=sys.stderr)
        return 5


if __name__ == "__main__":
    sys.exit(main())
