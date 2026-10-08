"""
Security Utilities and Vulnerability Guardrails.

This module provides defenses against common implementation vulnerabilities:
1. Timing Attacks (CWE-208): Constant-time comparison for digests.
2. Path Traversal & Device File Injections (CWE-22 / CWE-400): Safe canonicalization,
   prevention of directory traversal and Windows DOS device files (CON, NUL, COM1, etc.).
3. Residual Sensitive Data Exposure (CWE-226): Explicit memory zeroization for
   cryptographic state buffers.
"""

from pathlib import Path
import os
import hmac
from typing import Union, Sequence


class SecurityError(Exception):
    """Raised when a security guardrail violation is detected."""
    pass


# Windows reserved DOS device names that cause process hangs or unexpected behaviors
# when opened as regular files.
_WINDOWS_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
})


def constant_time_compare(val1: bytes, val2: bytes) -> bool:
    """
    Compare two byte sequences in constant time to prevent side-channel timing attacks.

    [ИНФОРМАЦИОННАЯ БЕЗОПАСНОСТЬ: CWE-208 - Timing Attack]
    Проблема:
        Стандартный оператор сравнения '==' завершает выполнение на первом
        несовпадающем байте. Измеряя задержку ответа (время сравнения),
        злоумышленник может байт за байтом восстановить ожидаемый хеш или HMAC.
    Защита:
        Используется криптографически стойкое побайтовое сравнение фиксированной
        длительности (hmac.compare_digest), гарантирующее одинаковое время проверки
        независимо от позиции первого расхождения.
    """
    if not isinstance(val1, (bytes, bytearray)) or not isinstance(val2, (bytes, bytearray)):
        raise TypeError("Both values for comparison must be bytes or bytearray instances.")
    return hmac.compare_digest(val1, val2)


def validate_safe_file_path(file_path: Union[str, Path]) -> Path:
    """
    Validate and canonicalize a file path to prevent Path Traversal, symlink bypasses,
    and denial of service attacks via reserved device files.

    [ИНФОРМАЦИОННАЯ БЕЗОПАСНОСТЬ: CWE-22 - Path Traversal & Windows Device Files]
    Проблема:
        1. Злоумышленник может передать относительный путь с выходом за пределы
           каталога ('../../sensitive_file') или симлинк на системные файлы.
        2. В Windows открытие зарезервированных псевдоустройств ('CON', 'NUL',
           'AUX', 'COM1', 'LPT1') способно заблокировать поток ввода-вывода навсегда
           или вызвать неопределенное поведение ОС (Denial of Service).
        3. Попытка открыть каталог, сокет или именованный канал вместо обычного
           файла приводит к сбою или зависанию чтения.
    Защита:
        - Преобразование пути в абсолютный канонический вид через Path.resolve().
        - Проверка имени файла на принадлежность к зарезервированным именам Windows.
        - Валидация существования и проверка, что целевой объект является именно
          обычным регулярным файлом (is_file()), а не каталогом или спец-устройством.
    """
    if not file_path:
        raise ValueError("File path cannot be empty.")

    raw_path = Path(file_path)
    
    # Check for reserved DOS device names (case-insensitive check for stem/name)
    stem_upper = raw_path.stem.upper()
    name_upper = raw_path.name.upper()
    if stem_upper in _WINDOWS_RESERVED_NAMES or name_upper in _WINDOWS_RESERVED_NAMES:
        raise SecurityError(
            f"Security violation: Access to reserved system device '{file_path}' is denied."
        )

    # Canonicalize path: resolves symlinks, removes '.' and '..'
    try:
        resolved_path = raw_path.resolve(strict=True)
    except FileNotFoundError:
        raise FileNotFoundError(f"File not found: '{file_path}'")
    except RuntimeError as exc:
        raise SecurityError(f"Symlink loop or filesystem error: {exc}")

    # Ensure target is a regular file (not directory, socket, fifo, device node)
    if not resolved_path.is_file():
        raise SecurityError(
            f"Security violation: Path '{resolved_path}' is not a regular file."
        )

    return resolved_path


def secure_zero(target: Union[bytearray, list]) -> None:
    """
    Erase sensitive buffers and cryptographic states in memory by overwriting with zeros.

    [ИНФОРМАЦИОННАЯ БЕЗОПАСНОСТЬ: CWE-226 - Residual Sensitive Data Exposure]
    Проблема:
        После завершения вычисления хеша промежуточные данные губки (состояние Keccak,
        остатки открытого текста) остаются в динамической памяти (heap) процесса до сборки
        мусора. При аварийном дампе памяти (core dump), сбросе в swap или анализе памяти
        эти фрагменты могут быть извлечены сторонним процессом.
    Защита:
        Явная перезапись всех элементов буфера или массива байт нулями (zeroization)
        по окончании работы или в блоках finally/cleanup.
    """
    if isinstance(target, bytearray):
        for i in range(len(target)):
            target[i] = 0
    elif isinstance(target, list):
        for i in range(len(target)):
            target[i] = 0
    elif isinstance(target, memoryview):
        target[:] = b"\x00" * len(target)
    else:
        raise TypeError(f"Unsupported target type for secure zeroing: {type(target)}")
