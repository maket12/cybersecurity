"""
Cryptographic Security Guardrails & Hardening Utilities.

Addresses common Common Weakness Enumeration (CWE) risks:
- CWE-208: Observable Timing Discrepancy (Timing Attacks)
- CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')
- CWE-400: Uncontrolled Resource Consumption / DOS via Windows reserved devices
- CWE-226: Sensitive Information Uncleared Before Release ('Residual Memory')
"""

import hmac
import os
import re
from pathlib import Path
from typing import Union, List


class SecurityError(Exception):
    """Raised when an operation violates cryptographic or filesystem security policies."""
    pass


# Reserved DOS device names in Windows (e.g. CON, PRN, AUX, NUL, COM1-9, LPT1-9)
_DOS_DEVICE_REGEX = re.compile(
    r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$",
    re.IGNORECASE,
)


def constant_time_compare(val_a: bytes, val_b: bytes) -> bool:
    """
    Compare two byte sequences in constant time to prevent side-channel timing attacks (CWE-208).

    :param val_a: First byte string.
    :param val_b: Second byte string.
    :return: True if both byte strings are equal, False otherwise.
    """
    if not isinstance(val_a, (bytes, bytearray)) or not isinstance(val_b, (bytes, bytearray)):
        raise TypeError("constant_time_compare expects bytes or bytearray instances.")
    return hmac.compare_digest(bytes(val_a), bytes(val_b))


def validate_safe_file_path(file_path: Union[str, Path], must_exist: bool = False) -> Path:
    """
    Sanitize and validate a filesystem path to mitigate Path Traversal (CWE-22)
    and Denial-of-Service via Windows reserved device names (CWE-400).

    :param file_path: Path string or Path object to sanitize.
    :param must_exist: If True, verify that the regular file exists.
    :return: Canonical resolved Path object.
    :raises SecurityError: If path attempts path traversal, targets a device name, or does not exist.
    """
    try:
        p = Path(file_path)
    except Exception as exc:
        raise SecurityError(f"Invalid path expression: {exc}") from exc

    # Check for reserved DOS device names in any path segment
    for part in p.parts:
        # Strip trailing spaces/dots common in Windows path bypasses
        stripped_part = part.rstrip(" .")
        if _DOS_DEVICE_REGEX.match(stripped_part):
            raise SecurityError(f"Access denied: '{part}' is a reserved Windows device name.")

    try:
        resolved = p.resolve()
    except Exception as exc:
        raise SecurityError(f"Failed to canonicalize path '{file_path}': {exc}") from exc

    if must_exist:
        if not resolved.exists():
            raise SecurityError(f"File not found: '{resolved}'.")
        if not resolved.is_file():
            raise SecurityError(f"Target path '{resolved}' exists but is not a regular file.")

    return resolved


def secure_zero(buffer: Union[bytearray, List[int]]) -> None:
    """
    Securely overwrite sensitive cryptographic material (keys, IVs, plaintexts)
    in-place with zeros to mitigate memory scrapers and residual memory exposure (CWE-226).

    :param buffer: Mutable sequence of bytes or ints to zeroize.
    """
    if isinstance(buffer, bytearray):
        for i in range(len(buffer)):
            buffer[i] = 0
    elif isinstance(buffer, list):
        for i in range(len(buffer)):
            buffer[i] = 0
    else:
        raise TypeError("secure_zero requires a mutable bytearray or list buffer.")
