"""CLI entrypoint for running the SPTP IoT Server."""

import argparse
import asyncio
import logging
from pathlib import Path
import signal
import sys
import uuid
from typing import Optional

# Add repo root to sys.path
_repo_root = Path(__file__).resolve().parent.parent.parent
if str(_repo_root) not in sys.path:
    sys.path.insert(0, str(_repo_root))

from tasks.task_3.src.server.tcp_server import SPTPServer
from tasks.task_3.src.protocol.constants import DeviceMode
from tasks.task_3.src.protocol.messages import CommandPayload

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("ServerCLI")

# Default demo test device credentials
DEFAULT_DEVICE_ID = bytes.fromhex("11223344556677889900aabbccddeeff")
DEFAULT_PSK = bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")


async def main_async(args: argparse.Namespace) -> None:
    server = SPTPServer(host=args.host, port=args.port, storage_dir=args.storage_dir)

    # Register default virtual device for testing and demo
    server.client_manager.register_device(
        device_id=DEFAULT_DEVICE_ID,
        name="Virtual IoT Gateway #1",
        psk=DEFAULT_PSK,
    )

    if args.device_id and args.psk:
        dev_bytes = bytes.fromhex(args.device_id)
        psk_bytes = bytes.fromhex(args.psk)
        server.client_manager.register_device(dev_bytes, args.device_name or "Custom Device", psk_bytes)

    if args.queue_command:
        cmd = CommandPayload(
            command_id=1,
            target_mode=DeviceMode.MODE_DIAGNOSTIC,
            polling_interval_ms=500,
            flags=0,
        )
        server.client_manager.queue_command(DEFAULT_DEVICE_ID, cmd)
        logger.info("Queued initial demo command for default device: Set DIAGNOSTIC mode (500ms)")

    await server.start()

    print("\n" + "=" * 70)
    print("      SPTP SECURE IOT SERVER (GOST KUZNYECHIK + SHA3-256)      ")
    print("=" * 70)
    print(f" Listening Address: {server.host}:{server.port}")
    print(f" Default Device ID: {DEFAULT_DEVICE_ID.hex()}")
    print(f" Default PSK (hex): {DEFAULT_PSK.hex()[:16]}... (32 bytes)")
    print(" Zero-Trust Engine: ACTIVE (Dynamic Trust Scoring 0.0 - 1.0)")
    print(" Intrusion Detection: ACTIVE (Anti-Replay, Tampering, DoS, Sanity)")
    print(" Tamper-Evident Audit: ACTIVE (SHA3-256 Hash Chain)")
    print(" Press Ctrl+C to shut down.")
    print("=" * 70 + "\n")

    stop_event = asyncio.Event()

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            # On Windows signal handler in asyncio loop may not be implemented
            pass

    try:
        await stop_event.wait()
    except (asyncio.CancelledError, KeyboardInterrupt):
        pass
    finally:
        logger.info("Shutting down SPTP Server...")
        await server.stop()
        # Verify and report audit integrity
        is_valid, broken_idx, msg = server.audit.verify_integrity()
        logger.info("Audit log validation: %s (Total records: %d)", msg, len(server.audit.records))


def main() -> None:
    parser = argparse.ArgumentParser(description="SPTP Secure IoT Server")
    parser.add_argument("--host", default="127.0.0.1", help="Host interface to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8888, help="Port to listen on (default: 8888)")
    parser.add_argument("--storage-dir", default="tasks/task_3/data",
                        help="Directory for durable hash-chained journals (audit.jsonl, telemetry.jsonl)")
    parser.add_argument("--device-id", help="Hex string of 16-byte Device UUID")
    parser.add_argument("--device-name", help="Human-readable device name")
    parser.add_argument("--psk", help="Hex string of 32-byte Pre-Shared Key")
    parser.add_argument("--queue-command", action="store_true", help="Queue an initial command for the test device")
    args = parser.parse_args()

    try:
        asyncio.run(main_async(args))
    except KeyboardInterrupt:
        print("\nServer stopped.")


if __name__ == "__main__":
    main()
