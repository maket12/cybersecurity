#!/usr/bin/env python3
"""
Command-Line Interface (CLI) for Kuznyechik Block Cipher (ГОСТ Р 34.12-2015).

Provides commands:
- keygen: Generate cryptographically secure 256-bit key via Fortuna CSPRNG.
- encrypt: Encrypt files in GOST CBC or CTR modes.
- decrypt: Decrypt files in GOST CBC or CTR modes.
- hash: Compute SHA3-256 checksum of a file.
- verify: Check cryptographic integrity between original and decrypted files.
"""

import argparse
import hashlib
import sys
from pathlib import Path

# Add project root to sys.path
_current_dir = Path(__file__).resolve().parent
_repo_root = _current_dir.parent.parent
if str(_repo_root) not in sys.path:
    sys.path.insert(0, str(_repo_root))

if sys.stdout.encoding.lower() != "utf-8":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

from tasks.task_2.src.kuznyechik import Kuznyechik
from tasks.task_2.src.fortuna import generate_key
from tasks.task_2.src.cipher_modes import (
    encrypt_file_cbc,
    decrypt_file_cbc,
    encrypt_file_ctr,
    decrypt_file_ctr,
)
from tasks.task_2.src.security import validate_safe_file_path, constant_time_compare

try:
    from tasks.task_1.src.sha3_256 import hash_file as sha3_256_hash_file
except Exception:
    def sha3_256_hash_file(p: Path) -> str:
        h = hashlib.sha3_256()
        with open(p, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()


def load_key_bytes(key_arg: str) -> bytes:
    """Load key either from hexadecimal string or from a keyfile path."""
    p = Path(key_arg)
    if p.exists() and p.is_file():
        content = p.read_bytes()
        # If it's a 64-char hex string in file
        if len(content.strip()) == 64:
            try:
                return bytes.fromhex(content.strip().decode("ascii"))
            except ValueError:
                pass
        if len(content) == 32:
            return content
        raise ValueError(f"Keyfile '{key_arg}' must contain 32 raw bytes or 64 hex characters.")
    
    # Try parsing as hex string
    clean_hex = key_arg.replace(" ", "").replace("-", "")
    if len(clean_hex) == 64:
        try:
            return bytes.fromhex(clean_hex)
        except ValueError as exc:
            raise ValueError(f"Invalid hex string for key: {exc}") from exc

    raise ValueError("Key must be 64 hexadecimal characters or path to a valid 32-byte keyfile.")


def cmd_keygen(args: argparse.Namespace) -> None:
    key = generate_key(length=32, method=args.method)
    key_hex = key.hex()

    if args.output:
        out_p = validate_safe_file_path(args.output, must_exist=False)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        if args.raw:
            out_p.write_bytes(key)
        else:
            out_p.write_text(key_hex + "\n", encoding="utf-8")
        print(f"[+] Key successfully saved to: {out_p}")
    else:
        print(f"[+] Generated 256-bit Key ({args.method.upper()} CSPRNG):")
        print(f"    {key_hex}")


def cmd_encrypt(args: argparse.Namespace) -> None:
    key = load_key_bytes(args.key)
    cipher = Kuznyechik(key)

    in_file = validate_safe_file_path(args.input, must_exist=True)
    out_file = validate_safe_file_path(args.output, must_exist=False)

    print(f"[*] Encrypting: {in_file.name} ({in_file.stat().st_size:,} bytes)")
    print(f"[*] Mode:       {args.mode.upper()}")

    if args.mode.lower() == "cbc":
        encrypt_file_cbc(in_file, out_file, cipher)
    elif args.mode.lower() == "ctr":
        encrypt_file_ctr(in_file, out_file, cipher)
    else:
        raise ValueError(f"Unsupported mode: {args.mode}")

    print(f"[+] Encrypted file saved to: {out_file} ({out_file.stat().st_size:,} bytes)")


def cmd_decrypt(args: argparse.Namespace) -> None:
    key = load_key_bytes(args.key)
    cipher = Kuznyechik(key)

    in_file = validate_safe_file_path(args.input, must_exist=True)
    out_file = validate_safe_file_path(args.output, must_exist=False)

    print(f"[*] Decrypting: {in_file.name} ({in_file.stat().st_size:,} bytes)")
    print(f"[*] Mode:       {args.mode.upper()}")

    if args.mode.lower() == "cbc":
        decrypt_file_cbc(in_file, out_file, cipher)
    elif args.mode.lower() == "ctr":
        decrypt_file_ctr(in_file, out_file, cipher)
    else:
        raise ValueError(f"Unsupported mode: {args.mode}")

    print(f"[+] Decrypted file saved to: {out_file} ({out_file.stat().st_size:,} bytes)")


def cmd_hash(args: argparse.Namespace) -> None:
    target = validate_safe_file_path(args.file, must_exist=True)
    digest = sha3_256_hash_file(target)
    print(f"[*] File:     {target.name}")
    print(f"[*] SHA3-256: {digest}")


def cmd_verify(args: argparse.Namespace) -> None:
    f1 = validate_safe_file_path(args.file1, must_exist=True)
    f2 = validate_safe_file_path(args.file2, must_exist=True)

    h1 = sha3_256_hash_file(f1)
    h2 = sha3_256_hash_file(f2)

    match = constant_time_compare(h1.encode("ascii"), h2.encode("ascii"))
    print(f"[*] File 1:   {f1.name} -> {h1}")
    print(f"[*] File 2:   {f2.name} -> {h2}")
    if match:
        print("[SUCCESS] Hashes MATCH EXACTLY! Cryptographic integrity confirmed (100%).")
    else:
        print("[FAILURE] Digest MISMATCH! Files are not identical.")
        sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Kuznyechik Block Cipher CLI (ГОСТ Р 34.12-2015 / RFC 7801)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Subcommand: keygen
    p_keygen = subparsers.add_parser("keygen", help="Generate a secure 256-bit encryption key")
    p_keygen.add_argument("-o", "--output", help="Destination path to save key")
    p_keygen.add_argument("-m", "--method", default="fortuna", choices=["fortuna", "system"], help="CSPRNG engine")
    p_keygen.add_argument("--raw", action="store_true", help="Save as raw 32 binary bytes instead of hex string")
    p_keygen.set_defaults(func=cmd_keygen)

    # Subcommand: encrypt
    p_enc = subparsers.add_parser("encrypt", help="Encrypt a file")
    p_enc.add_argument("-i", "--input", required=True, help="Path to input plaintext file")
    p_enc.add_argument("-o", "--output", required=True, help="Path to destination ciphertext file")
    p_enc.add_argument("-k", "--key", required=True, help="64 hex chars or path to keyfile")
    p_enc.add_argument("-m", "--mode", default="cbc", choices=["cbc", "ctr"], help="Cipher mode (cbc/ctr)")
    p_enc.set_defaults(func=cmd_encrypt)

    # Subcommand: decrypt
    p_dec = subparsers.add_parser("decrypt", help="Decrypt a file")
    p_dec.add_argument("-i", "--input", required=True, help="Path to input ciphertext file")
    p_dec.add_argument("-o", "--output", required=True, help="Path to destination decrypted file")
    p_dec.add_argument("-k", "--key", required=True, help="64 hex chars or path to keyfile")
    p_dec.add_argument("-m", "--mode", default="cbc", choices=["cbc", "ctr"], help="Cipher mode (cbc/ctr)")
    p_dec.set_defaults(func=cmd_decrypt)

    # Subcommand: hash
    p_hash = subparsers.add_parser("hash", help="Compute SHA3-256 hash of a file")
    p_hash.add_argument("file", help="Target file path")
    p_hash.set_defaults(func=cmd_hash)

    # Subcommand: verify
    p_ver = subparsers.add_parser("verify", help="Verify cryptographic integrity between two files")
    p_ver.add_argument("file1", help="First file")
    p_ver.add_argument("file2", help="Second file")
    p_ver.set_defaults(func=cmd_verify)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
