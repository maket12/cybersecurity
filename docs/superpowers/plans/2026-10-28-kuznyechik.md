# Kuznyechik (ГОСТ Р 34.12-2015) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement a secure, robust, fully documented, and cryptographically verified implementation of the Russian symmetric block cipher **«Кузнечик» (Kuznyechik / ГОСТ Р 34.12-2015 / RFC 7801)** in Python 3.12+. The system supports file encryption/decryption in GOST CBC (with PKCS#7) and CTR modes, strong key generation via Fortuna CSPRNG (using `pycryptodome` AES-256 CTR + 32 entropy pools), small/large (>1MB) test runner with byte-level dumps and SHA3-256 integrity checks, CLI utility, and packaging.

**Architecture:**
- `src/security.py`: Guardrails against path traversal, Windows DOS devices, sensitive key residual memory exposure (zeroization), and constant-time comparisons.
- `src/fortuna.py`: Fortuna CSPRNG (Niels Ferguson & Bruce Schneier) engine with AES-256 CTR generator, rekeying for forward secrecy, and 32 entropy pools, plus system CSPRNG key generator interface.
- `src/kuznyechik.py`: Core block cipher: Galois Field $GF(2^8)$ multiplication modulo $x^8+x^7+x^6+x+1$, linear transformation $L = R^{16}$, non-linear substitution $\pi$, Feistel key expansion, encryption/decryption, and accelerated precomputed T-tables for fast streaming.
- `src/cipher_modes.py`: GOST Р 34.13-2015 modes (CBC with PKCS#7 padding, CTR stream mode) with $O(1)$ streaming file I/O in 64KB chunks.
- `cli.py`: Command-line tool for key generation, file encryption, decryption, and verification.
- `run_tests.py`: Comprehensive test runner covering RFC 7801 KAT, small file byte inspection, large file (>1MB) SHA3-256 integrity verification, and formatted terminal output for easy screenshot capture.
- `README.md` & `package.py`: Complete theoretical and operational documentation, screenshot instructions, and submission zip bundler.

**Tech Stack:** Python 3.12.2, `pycryptodome` (for AES in Fortuna engine), pytest, hashlib/task_1 SHA3-256.

---

### Task 1: Security Utilities & File Guard
**Files:**
- Create: `tasks/task_2/src/security.py`
- Test: `tasks/task_2/tests/test_security.py`

- [ ] **Step 1: Write unit tests in `test_security.py`**
  - Test `constant_time_compare(a, b)` for equality and timing resilience.
  - Test `validate_safe_file_path(path)` against directory traversal and reserved Windows DOS devices (`CON`, `NUL`, `COM1`).
  - Test `secure_zero(buf)` for overwriting sensitive key/state bytearrays in memory.

- [ ] **Step 2: Implement `src/security.py`**
  - Implement `constant_time_compare`, `validate_safe_file_path`, and `secure_zero`.
  - Add docstrings explaining CWE-208, CWE-22, CWE-400, CWE-226 mitigations.

- [ ] **Step 3: Run pytest on security tests**
  - Run `pytest tasks/task_2/tests/test_security.py` and ensure 100% pass.

---

### Task 2: Fortuna CSPRNG & Key Generation
**Files:**
- Create: `tasks/task_2/src/fortuna.py`
- Test: `tasks/task_2/tests/test_fortuna.py`

- [ ] **Step 1: Write unit tests in `test_fortuna.py`**
  - Test `FortunaGenerator` counter increment, AES-256 encryption, and forward-secrecy rekeying.
  - Test `FortunaAccumulator` pool scheduling and reseed mechanism.
  - Test `generate_key(length=32, method="fortuna")` produces 32 high-entropy random bytes.

- [ ] **Step 2: Implement `src/fortuna.py`**
  - Implement `FortunaGenerator` using `Crypto.Cipher.AES`.
  - Implement `FortunaAccumulator` with 32 SHA-256 entropy pools fed from `os.urandom`.
  - Implement high-level `generate_key(length=32, method="fortuna")`.

- [ ] **Step 3: Run pytest on fortuna tests**
  - Run `pytest tasks/task_2/tests/test_fortuna.py` and ensure all tests pass.

---

### Task 3: Core Kuznyechik Cipher (ГОСТ Р 34.12-2015)
**Files:**
- Create: `tasks/task_2/src/kuznyechik.py`
- Test: `tasks/task_2/tests/test_kuznyechik.py`

- [ ] **Step 1: Write unit tests in `test_kuznyechik.py`**
  - Test $GF(2^8)$ multiplication and $l$-function.
  - Test $R$ and $R^{-1}$ invertible shift registers.
  - Test $L$ and $L^{-1}$ linear transformations.
  - Test $S$ and $S^{-1}$ non-linear substitutions with $\pi$.
  - Test round constants $C_1, \dots, C_{32}$ against RFC 7801 (e.g. $C_1 = \text{6ea276726c487ab85d27bd10dd849401}$).
  - Test key schedule with RFC 7801 test vector.
  - Test block encryption and decryption against RFC 7801 Known-Answer Test:
    - Master key: `8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef`
    - Plaintext: `1122334455667700ffeeddccbbaa9988`
    - Ciphertext: `7f679d90bebc24305a468d42b9d4edcd`
  - Test equivalence of fast T-table implementation and naive algorithmic implementation.

- [ ] **Step 2: Implement `src/kuznyechik.py`**
  - Implement algebraic primitives: `gf_mul`, `l_func`, `R`, `R_inv`, `L`, `L_inv`, `S`, `S_inv`, `X`.
  - Implement key expansion: `expand_keys(master_key)` with Feistel $F$-transformation.
  - Implement `encrypt_block(block, round_keys)` and `decrypt_block(block, round_keys)`.
  - Precompute 16 T-tables $T^{enc}$ and $T^{dec}$ for fast streaming execution.
  - Encapsulate in `Kuznyechik` class with typed interface.

- [ ] **Step 3: Run pytest on Kuznyechik tests**
  - Run `pytest tasks/task_2/tests/test_kuznyechik.py` and verify all KAT vectors pass.

---

### Task 4: Modes of Operation & Streaming File Processing
**Files:**
- Create: `tasks/task_2/src/cipher_modes.py`
- Test: `tasks/task_2/tests/test_cipher_modes.py`

- [ ] **Step 1: Write unit tests in `test_cipher_modes.py`**
  - Test PKCS#7 padding and constant-time unpadding, including error on invalid padding.
  - Test CBC mode file encryption and decryption round-trip.
  - Test CTR mode file encryption and decryption round-trip.
  - Test file streaming with arbitrary lengths (empty, 1 byte, 15 bytes, 16 bytes, 17 bytes, 100 KB).

- [ ] **Step 2: Implement `src/cipher_modes.py`**
  - Implement `pkcs7_pad` and `pkcs7_unpad`.
  - Implement `encrypt_file_cbc` and `decrypt_file_cbc` with 16-byte random IV header.
  - Implement `encrypt_file_ctr` and `decrypt_file_ctr` with 8-byte random nonce header.
  - Ensure $O(1)$ constant memory usage by buffering in 64 KB chunks.

- [ ] **Step 3: Run pytest on cipher modes**
  - Run `pytest tasks/task_2/tests/test_cipher_modes.py` and confirm pass.

---

### Task 5: Comprehensive Test Runner, Benchmark & Large File SHA3-256 Check
**Files:**
- Create: `tasks/task_2/run_tests.py`

- [ ] **Step 1: Implement `run_tests.py`**
  - Formatted header with environment details (Windows, Python 3.12.2, ГОСТ Р 34.12-2015).
  - **RFC 7801 Standard Test Vectors:** single-block encryption/decryption validation.
  - **Small Dataset Verification:**
    - Test string payload.
    - Print original message bytes in hex (`Plaintext (Bytes)`).
    - Print encrypted message bytes in hex (`Ciphertext (Bytes)`).
    - Print decrypted output message bytes in hex (`Decrypted (Bytes)`).
    - Verify 100% byte match.
  - **Large Dataset Verification (>1MB, 1.5MB = 1,572,864 bytes):**
    - Generate `test_data/large_test.bin`.
    - Encrypt to `test_data/large_test.bin.enc`, measure encryption time and MB/s throughput.
    - Decrypt to `test_data/large_test.bin.dec`, measure decryption time and MB/s throughput.
    - Compute **SHA3-256** hash of original file and decrypted file using `tasks.task_1.src.sha3_256` (and cross-verify with `hashlib.sha3_256`).
    - Verify SHA3-256 digest match.
  - Support flags `--small-only` and `--large-only` so the user can easily display and capture each required screen cleanly.

- [ ] **Step 2: Execute `run_tests.py` and verify all tests and benchmarks succeed**

---

### Task 6: CLI Tool, Documentation & Packaging
**Files:**
- Create: `tasks/task_2/cli.py`
- Create: `tasks/task_2/package.py`
- Create: `tasks/task_2/README.md`

- [ ] **Step 1: Implement `cli.py`**
  - Subcommands / options:
    - `keygen`: generate 256-bit key via Fortuna CSPRNG and save to file or stdout.
    - `encrypt`: encrypt a file in CBC or CTR mode.
    - `decrypt`: decrypt a file in CBC or CTR mode.
    - `verify`: compare SHA3-256 of original and decrypted file.
    - `benchmark`: performance benchmark on generated data.

- [ ] **Step 2: Implement `package.py`**
  - Package `task_2` into `ziabkin_task_2.zip` (matching student naming pattern from task_0 / task_1).

- [ ] **Step 3: Write comprehensive `README.md`**
  - Theory and mathematical description of ГОСТ Р 34.12-2015 «Кузнечик».
  - Key schedule, S-box, L-transformation, CBC and CTR modes.
  - Description of Fortuna CSPRNG key generation.
  - Detailed CWE security mitigations (CWE-208, CWE-22, CWE-400, CWE-226, CWE-326).
  - Complete CLI usage instructions.
  - **Step-by-step instructions for the user to take and attach screenshots** of the small test (bytes dump) and large test (SHA3-256 hash match).

- [ ] **Step 4: Execute end-to-end verification (Pytest + run_tests.py + CLI demo)**
