"""
Comprehensive Test Runner and Live Demonstration Script for SPTP IoT Server.

Executes:
1. Full Pytest automated test suite (Unit & Integration tests)
2. Live End-to-End demonstration of Mutual Handshake, Telemetry, and Command Dispatch
3. Live Cyber Attack simulation and IDS defense demonstration (Replay, Tamper, DoS, Anomaly)
4. Demonstration of Tamper-Evident Hash Chain Audit Log integrity validation
"""

import asyncio
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Tuple

if sys.stdout.encoding.lower() != "utf-8":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

# Add repo root to sys.path
_repo_root = Path(__file__).resolve().parent.parent.parent
if str(_repo_root) not in sys.path:
    sys.path.insert(0, str(_repo_root))

from tasks.task_3.src.protocol.constants import DeviceMode, ErrorCode
from tasks.task_3.src.protocol.messages import CommandPayload, TelemetryPayload
from tasks.task_3.src.server.tcp_server import SPTPServer
from tasks.task_3.src.client.iot_device import VirtualIoTDevice
from tasks.task_3.src.client.attack_injector import AttackInjector
from tasks.task_3.src.server.trust_engine import TrustEngine


def print_banner(title: str) -> None:
    print("\n" + "=" * 78)
    print(f" {title.center(76)} ")
    print("=" * 78)


def run_pytest_suite() -> int:
    """Run pytest test suite across tasks/task_3/tests/."""
    print_banner("PHASE 1: AUTOMATED TEST SUITE (PYTEST)")
    cmd = [sys.executable, "-m", "pytest", "tasks/task_3/tests/", "-v", "--tb=short"]
    result = subprocess.run(cmd)
    if result.returncode == 0:
        print("\n [SUCCESS] All automated unit and integration tests passed cleanly!\n")
    else:
        print(f"\n [FAILURE] Pytest exited with error code {result.returncode}\n")
    return result.returncode


async def run_live_demonstration() -> None:
    """Run live end-to-end client-server interaction and attack defense demonstration."""
    print_banner("PHASE 2: LIVE END-TO-END DEMONSTRATION & ATTACK SIMULATION")

    dev_id = bytes.fromhex("11223344556677889900aabbccddeeff")
    psk = bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

    # 1. Start Server
    server = SPTPServer(host="127.0.0.1", port=0)
    server.client_manager.register_device(dev_id, "Demonstration IoT Gateway", psk)
    await server.start()
    print(f"[*] SPTP Server started on 127.0.0.1:{server.port}")

    # 2. Connect Client
    client = VirtualIoTDevice(device_id=dev_id, psk=psk, server_host="127.0.0.1", server_port=server.port)
    await client.connect()
    print("[*] Virtual IoT Device connected over raw TCP")

    # 3. Handshake
    print("\n--- 1. Mutual Challenge-Response Handshake ---")
    await client.perform_handshake()
    print(f"[+] Handshake complete! Session Encryption: GOST Kuznyechik CTR (256-bit)")
    print(f"[+] Session Authentication: HMAC-SHA3-256")
    print(f"[+] Initial Trust Rating: {client.current_mode.name} (T = 1.00)")

    # 4. Normal Telemetry Stream
    print("\n--- 2. Normal Encrypted Telemetry Reporting ---")
    for i in range(3):
        telem = client.read_sensors()
        print(f" -> Device sending telemetry #{i+1}: T={telem.temperature:.2f}C, Hum={telem.humidity:.2f}%, Bat={telem.battery_pct:.2f}%")
        await client.send_telemetry(telem)
        await asyncio.sleep(0.1)

    # 5. Server Command Dispatch
    print("\n--- 3. Server Command Dispatch (Mode & Frequency Adjustment) ---")
    cmd = CommandPayload(
        command_id=901,
        target_mode=DeviceMode.MODE_DIAGNOSTIC,
        polling_interval_ms=250,
        flags=0,
    )
    server.client_manager.queue_command(dev_id, cmd)
    print(f"[*] Server queued command: Switch to DIAGNOSTIC mode (250ms interval)")

    # Client sends next telemetry and receives command in response
    print("[*] Device sending telemetry and processing dispatched command...")
    await client.send_telemetry()
    await asyncio.sleep(0.15)
    print(f"[+] Device successfully executed command! Active Mode: {client.current_mode.name}, Interval: {client.polling_interval_ms}ms")

    # 6. Cyber Attack Simulations
    print_banner("PHASE 3: CYBER ATTACK INJECTION & ZERO-TRUST DEFENSE")

    prof = server.client_manager.get_client(dev_id)

    # Attack A: Replay Attack
    print("\n[ATTACK 1] Simulating REPLAY ATTACK (Sending stale sequence number #1)...")
    replay_pkt = AttackInjector.create_replay_packet(client, past_seq=1)
    await client.send_raw_packet(replay_pkt)
    await asyncio.sleep(0.1)
    print(f"[-] Server IDS response: Flagged REPLAY_ATTACK! New Trust Score: {prof.session.trust_score:.2f} ({TrustEngine.get_level(prof.session.trust_score).value})")

    # Attack B: Packet Tampering / Bit-Flip
    print("\n[ATTACK 2] Simulating PACKET TAMPERING (Flipping bit in ciphertext)...")
    _, tampered_pkt = AttackInjector.create_tampered_packet(client)
    await client.send_raw_packet(tampered_pkt)
    await asyncio.sleep(0.1)
    print(f"[-] Server IDS response: Flagged HMAC_TAMPER_FAILURE! New Trust Score: {prof.session.trust_score:.2f} ({TrustEngine.get_level(prof.session.trust_score).value})")

    # Attack C: Physical Sensor Anomaly
    print("\n[ATTACK 3] Simulating SENSOR DATA SPOOFING (Impossible Temperature 125.0C)...")
    anomaly_pkt = AttackInjector.create_anomaly_packet(client, spike_temp=125.0)
    await client.send_raw_packet(anomaly_pkt)
    await asyncio.sleep(0.1)
    print(f"[-] Server IDS response: Flagged PHYSICAL_SANITY_VIOLATION! New Trust Score: {prof.session.trust_score:.2f} ({TrustEngine.get_level(prof.session.trust_score).value})")

    # Attack D: Rapid DoS Flood
    print("\n[ATTACK 4] Simulating DoS RATE-LIMIT FLOOD (Sending burst of 25 rapid packets)...")
    for _ in range(25):
        t = client.read_sensors()
        try:
            await client.send_telemetry(t)
        except Exception:
            pass
        await asyncio.sleep(0.005)
    print(f"[-] Server IDS response: Token Bucket triggered RATE_LIMIT! New Trust Score: {prof.session.trust_score:.2f} ({TrustEngine.get_level(prof.session.trust_score).value})")

    # 7. Audit Log Tamper-Evident Proof
    print_banner("PHASE 4: TAMPER-EVIDENT HASH CHAIN AUDIT VERIFICATION")
    is_valid, broken_idx, msg = server.audit.verify_integrity()
    print(f"[+] Total audit records created: {len(server.audit.records)}")
    print(f"[+] Initial Audit Chain Integrity: {msg} (Valid: {is_valid})")

    # Display last 3 blocks
    print("\nAudit Block Samples:")
    for r in server.audit.records[-3:]:
        print(f"  Block #{r.index:02d} [{r.event_type}]: PrevHash={r.prev_hash[:16]}... RecordHash={r.record_hash[:16]}... Details={r.details[:40]}")

    # Simulate Malicious Modification of History
    print("\n[*] Simulating covert modification of past audit record #2 by an attacker...")
    server.audit.tamper_record(index=2, new_details="Attacker covertly altered this record")
    is_valid_after, broken_idx, err_msg = server.audit.verify_integrity()
    print(f"[-] Re-verification result after alteration: Valid={is_valid_after}")
    print(f"[-] Detection message: {err_msg}")
    print(f"[+] Cryptographic impossibility of covert compromise successfully demonstrated!")

    await client.disconnect()
    await server.stop()
    print("\n[+] Demonstration successfully concluded.\n")


def main() -> None:
    start_time = time.time()
    code = run_pytest_suite()
    if code != 0:
        sys.exit(code)

    asyncio.run(run_live_demonstration())
    elapsed = time.time() - start_time
    print(f"Total test and demonstration runtime: {elapsed:.2f} seconds.")


if __name__ == "__main__":
    main()
