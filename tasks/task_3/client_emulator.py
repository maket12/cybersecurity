"""CLI entrypoint for running the Virtual IoT Android Client Emulator and Attack Injector."""

import argparse
import asyncio
import logging
from pathlib import Path
import sys
import time

# Add repo root to sys.path
_repo_root = Path(__file__).resolve().parent.parent.parent
if str(_repo_root) not in sys.path:
    sys.path.insert(0, str(_repo_root))

from tasks.task_3.src.client.iot_device import VirtualIoTDevice
from tasks.task_3.src.client.attack_injector import AttackInjector, AttackType
from tasks.task_3.src.protocol.constants import MessageType, ErrorCode

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("ClientEmulator")

DEFAULT_DEVICE_ID = bytes.fromhex("11223344556677889900aabbccddeeff")
DEFAULT_PSK = bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")


async def run_client_async(args: argparse.Namespace) -> None:
    dev_id = bytes.fromhex(args.device_id) if args.device_id else DEFAULT_DEVICE_ID
    psk = bytes.fromhex(args.psk) if args.psk else DEFAULT_PSK

    device = VirtualIoTDevice(
        device_id=dev_id,
        psk=psk,
        server_host=args.host,
        server_port=args.port,
    )

    print("\n" + "=" * 70)
    print("      SPTP VIRTUAL IOT CLIENT EMULATOR (ANDROID MOCK)         ")
    print("=" * 70)
    print(f" Target Server: {args.host}:{args.port}")
    print(f" Device UUID: {dev_id.hex()}")
    print(f" PSK (hex): {psk.hex()[:16]}... (32 bytes)")
    if args.attack:
        print(f" ATTACK SIMULATION MODE: [{args.attack.upper()}]")
    else:
        print(" NORMAL TELEMETRY STREAMING MODE")
    print("=" * 70 + "\n")

    logger.info("Connecting to SPTP Server...")
    try:
        await device.connect()
    except Exception as e:
        logger.error("Failed to connect to %s:%d: %s", args.host, args.port, e)
        return

    # Perform handshake
    try:
        logger.info("Starting mutual challenge-response handshake...")
        await device.perform_handshake()
    except Exception as e:
        logger.error("Handshake failed: %s", e)
        await device.disconnect()
        return

    # Normal streaming or attack execution
    sent_count = 0
    try:
        while args.count == 0 or sent_count < args.count:
            if args.attack:
                logger.warning("Executing attack probe: %s", args.attack)

                if args.attack == AttackType.REPLAY.value:
                    pkt = AttackInjector.create_replay_packet(device, past_seq=1)
                    await device.send_raw_packet(pkt)
                    resp = await device.read_packet()
                    logger.info("Server response to Replay: MsgType=%d, Status=%d", resp.header.msg_type, resp.header.status)

                elif args.attack == AttackType.TAMPER.value:
                    _, tampered_pkt = AttackInjector.create_tampered_packet(device)
                    await device.send_raw_packet(tampered_pkt)
                    resp = await device.read_packet()
                    logger.info("Server response to Tamper: MsgType=%d, Status=%d", resp.header.msg_type, resp.header.status)

                elif args.attack == AttackType.RATE_LIMIT_FLOOD.value:
                    logger.info("Sending burst of 25 rapid packets...")
                    for i in range(25):
                        t = device.read_sensors()
                        await device.send_telemetry(t)
                        await asyncio.sleep(0.01)

                elif args.attack == AttackType.TIMESTAMP_DRIFT.value:
                    pkt = AttackInjector.create_drift_packet(device, drift_seconds=60)
                    await device.send_raw_packet(pkt)
                    resp = await device.read_packet()
                    logger.info("Server response to Drift: MsgType=%d, Status=%d", resp.header.msg_type, resp.header.status)

                elif args.attack == AttackType.ANOMALY_SPIKE.value:
                    pkt = AttackInjector.create_anomaly_packet(device, spike_temp=125.0)
                    await device.send_raw_packet(pkt)
                    logger.info("Injected impossible temperature reading (125.0C)")

                elif args.attack == AttackType.SPOOF_DEVICE.value:
                    pkt = AttackInjector.create_spoofed_packet(device)
                    await device.send_raw_packet(pkt)
                    logger.info("Injected spoofed Device ID")

                sent_count += 1
                break

            # Normal telemetry
            telem = device.read_sensors()
            logger.info(
                "[#%d] Telemetry: Temp=%.2fC, Hum=%.2f%%, Press=%.2fhPa, Bat=%.2f%% (Mode=%s, Interval=%dms)",
                sent_count + 1,
                telem.temperature,
                telem.humidity,
                telem.pressure,
                telem.battery_pct,
                device.current_mode.name,
                device.polling_interval_ms,
            )
            await device.send_telemetry(telem)
            sent_count += 1

            interval_sec = max(0.1, device.polling_interval_ms / 1000.0)
            await asyncio.sleep(interval_sec)

    except KeyboardInterrupt:
        logger.info("Stopped by user.")
    except Exception as e:
        logger.warning("Session ended or disconnected: %s", e)
    finally:
        await device.disconnect()
        logger.info("Client disconnected.")


def main() -> None:
    parser = argparse.ArgumentParser(description="SPTP Virtual IoT Android Client Emulator")
    parser.add_argument("--host", default="127.0.0.1", help="Server host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8888, help="Server port (default: 8888)")
    parser.add_argument("--device-id", help="Device UUID in hex (16 bytes)")
    parser.add_argument("--psk", help="Device Pre-Shared Key in hex (32 bytes)")
    parser.add_argument("--count", type=int, default=5, help="Number of telemetry cycles (default: 5, 0=continuous)")
    parser.add_argument(
        "--attack",
        choices=[a.value for a in AttackType],
        help="Simulate specific cybersecurity attack (replay, tamper, flood, drift, spoof, anomaly)",
    )
    args = parser.parse_args()

    asyncio.run(run_client_async(args))


if __name__ == "__main__":
    main()
