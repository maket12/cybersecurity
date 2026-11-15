# SPTP IoT Server & Protocol Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Создать защищенный асинхронный TCP-сервер и собственный бинарный протокол SPTP для приема телеметрии виртуального IoT-устройства, управления им, обеспечения динамического доверия (Zero-Trust) и отражения кибератак с невозможностью скрытной компрометации.

**Architecture:** Бинарный протокол прикладного уровня SPTP с фиксированным 36-байтным заголовком поверх TCP. Криптографическое ядро на базе ГОСТ «Кузнечик» CTR (из `task_2`) для шифрования, Fortuna CSPRNG для nonce, и SHA3-256 (из `task_1`) для HMAC и KDF. Модель доверия Zero-Trust с градациями состояний и процедурой восстановления. Немодифицируемый журнал аудита с хеш-цепочкой (Tamper-evident hash chain). Эмулятор IoT-клиента с инжектором атак.

**Tech Stack:** Python 3.12+, `asyncio`, `struct`, `hashlib`, интеграция модулей из `tasks/task_1` и `tasks/task_2`, `pytest`.

**Spec:** `docs/superpowers/specs/2026-11-16-iot-server-protocol-design.md`

## Global Constraints
- Никакого REST API, HTTP, JSON в сетевом протоколе связи сервер-клиент.
- Чистый бинарный протокол с выравниванием big-endian (`>`), проверкой magic bytes `SECT` (`0x53454354`).
- Полная типизация (Type Hints), docstrings и комментарии ко всем ключевым шагам.
- Все пути и модули размещаются в `tasks/task_3/`.

---

### Task 1: Scaffolding and Protocol Foundation (Packet, Messages, Constants)

**Files:**
- Create: `tasks/task_3/src/__init__.py`
- Create: `tasks/task_3/src/protocol/__init__.py`
- Create: `tasks/task_3/src/protocol/constants.py`
- Create: `tasks/task_3/src/protocol/messages.py`
- Create: `tasks/task_3/src/protocol/packet.py`
- Create: `tasks/task_3/tests/__init__.py`
- Create: `tasks/task_3/tests/test_protocol.py`

**Interfaces:**
- Produces: `SPTPPacket`, `MessageType`, `PacketFlags`, `ErrorCode`, `serialize_packet()`, `parse_packet()`, `create_packet()`.

- [ ] **Step 1: Write test for packet serialization and deserialization**
- [ ] **Step 2: Run test and observe failure**
- [ ] **Step 3: Implement `constants.py`, `messages.py`, and `packet.py`**
- [ ] **Step 4: Run test and verify all pass**
- [ ] **Step 5: Commit changes**

---

### Task 2: Cryptographic Engine & Session Key Management

**Files:**
- Create: `tasks/task_3/src/crypto/__init__.py`
- Create: `tasks/task_3/src/crypto/crypto_engine.py`
- Create: `tasks/task_3/src/crypto/session.py`
- Create: `tasks/task_3/tests/test_crypto.py`

**Interfaces:**
- Consumes: SHA3-256 logic (from `tasks/task_1/src/sha3_256.py`), Kuznyechik + Fortuna logic (from `tasks/task_2/src/`).
- Produces: `CryptoEngine.compute_hmac()`, `CryptoEngine.derive_session_keys()`, `CryptoEngine.encrypt_payload()`, `CryptoEngine.decrypt_payload()`, `CryptoEngine.generate_nonce()`, `SessionKeyManager`.

- [ ] **Step 1: Write tests for HMAC, KDF, encryption/decryption, and nonce generation**
- [ ] **Step 2: Run test and observe failure**
- [ ] **Step 3: Implement `crypto_engine.py` and `session.py` with fallback to native hashlib/secrets if needed**
- [ ] **Step 4: Run test and verify all pass**
- [ ] **Step 5: Commit changes**

---

### Task 3: Zero-Trust Engine & Client Profile Management

**Files:**
- Create: `tasks/task_3/src/server/__init__.py`
- Create: `tasks/task_3/src/server/client_manager.py`
- Create: `tasks/task_3/src/server/trust_engine.py`
- Create: `tasks/task_3/tests/test_trust_engine.py`

**Interfaces:**
- Produces: `TrustLevel` (TRUSTED, SUSPICIOUS, UNTRUSTED, BANNED), `TrustEngine.update_trust()`, `TrustEngine.check_allowed()`, `ClientManager.register_device()`, `ClientManager.get_device()`.

- [ ] **Step 1: Write tests for trust score transitions, penalties, and recovery**
- [ ] **Step 2: Run test and observe failure**
- [ ] **Step 3: Implement `trust_engine.py` and `client_manager.py`**
- [ ] **Step 4: Run test and verify all pass**
- [ ] **Step 5: Commit changes**

---

### Task 4: Intrusion Detection & Prevention System (IDS/IPS)

**Files:**
- Create: `tasks/task_3/src/server/ids.py`
- Create: `tasks/task_3/tests/test_ids_attacks.py`

**Interfaces:**
- Produces: `IntrusionDetector.inspect_packet()`, checking:
  - Anti-replay (Sequence window + duplicate detection)
  - Timestamp drift ($\Delta t > \text{threshold}$)
  - Rate limiting (Token Bucket)
  - Telemetry Sanity (abrupt spikes, physical limits)
  - MAC/Auth tag integrity check

- [ ] **Step 1: Write tests simulating Replay, Tamper, DoS/Rate-Limit, and Anomaly attacks**
- [ ] **Step 2: Run test and observe failure**
- [ ] **Step 3: Implement `ids.py`**
- [ ] **Step 4: Run test and verify all pass**
- [ ] **Step 5: Commit changes**

---

### Task 5: Tamper-Evident Hash Chain Audit Log

**Files:**
- Create: `tasks/task_3/src/audit/__init__.py`
- Create: `tasks/task_3/src/audit/hash_chain.py`
- Create: `tasks/task_3/tests/test_hash_chain.py`

**Interfaces:**
- Produces: `AuditLogger.log_event()`, `AuditLogger.verify_integrity()`, `AuditLogger.tamper_record()`.

- [ ] **Step 1: Write tests for hash chain generation, verification, and tampering detection**
- [ ] **Step 2: Run test and observe failure**
- [ ] **Step 3: Implement `hash_chain.py` with SHA3-256 chain links**
- [ ] **Step 4: Run test and verify all pass**
- [ ] **Step 5: Commit changes**

---

### Task 6: Asynchronous TCP Server Core

**Files:**
- Create: `tasks/task_3/src/server/tcp_server.py`
- Create: `tasks/task_3/server.py`
- Create: `tasks/task_3/tests/test_server_e2e.py`

**Interfaces:**
- Produces: `SPTPServer.start()`, `SPTPServer.stop()`, client session loop, command dispatching, signal handling.

- [ ] **Step 1: Write end-to-end integration test (handshake -> telemetry -> command dispatch -> ack)**
- [ ] **Step 2: Run test and observe failure**
- [ ] **Step 3: Implement `tcp_server.py` and `server.py` CLI**
- [ ] **Step 4: Run test and verify all pass**
- [ ] **Step 5: Commit changes**

---

### Task 7: Virtual IoT Client Emulator & Attack Injector

**Files:**
- Create: `tasks/task_3/src/client/__init__.py`
- Create: `tasks/task_3/src/client/iot_device.py`
- Create: `tasks/task_3/src/client/attack_injector.py`
- Create: `tasks/task_3/client_emulator.py`
- Create: `tasks/task_3/tests/test_client_emulator.py`

**Interfaces:**
- Produces: `VirtualIoTDevice`, `AttackInjector`, `client_emulator.py` with rich CLI flags (`--attack replay|tamper|dos|spoof|anomaly`).

- [ ] **Step 1: Write tests for virtual device telemetry generation, mode changes, and attack generation**
- [ ] **Step 2: Run test and observe failure**
- [ ] **Step 3: Implement `iot_device.py`, `attack_injector.py`, and `client_emulator.py`**
- [ ] **Step 4: Run test and verify all pass**
- [ ] **Step 5: Commit changes**

---

### Task 8: Documentation, Guardrails, Test Runner & Deliverable Packaging

**Files:**
- Create: `tasks/task_3/TASK.md`
- Create: `tasks/task_3/PROTOCOL.md`
- Create: `tasks/task_3/DEFENSE.md`
- Create: `tasks/task_3/PROMPTS.md`
- Create: `tasks/task_3/README.md`
- Create: `tasks/task_3/run_tests.py`
- Create: `tasks/task_3/package.py`

**Interfaces:**
- Produces: Full comprehensive documentation, test suite runner across all modules, and packaging script for archive creation.

- [ ] **Step 1: Write `TASK.md`, `PROTOCOL.md`, `DEFENSE.md`, `PROMPTS.md`, `README.md`**
- [ ] **Step 2: Create `run_tests.py` and `package.py`**
- [ ] **Step 3: Execute all tests and ensure 100% pass rate**
- [ ] **Step 4: Build submission archive and verify its contents**
- [ ] **Step 5: Commit final changes**
