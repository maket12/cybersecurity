"""Entrypoint for the Secure SPTP Client (GUI or CLI mode)."""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path
import sys

_repo_root = Path(__file__).resolve().parent.parent.parent
if str(_repo_root) not in sys.path:
    sys.path.insert(0, str(_repo_root))

from tasks.task_4.src.secure_client import SecureSPTPClient
from tasks.task_4.src.ui_app import ClientUIApp

DEFAULT_DEVICE_ID = bytes.fromhex("11223344556677889900aabbccddeeff")
DEFAULT_PSK = bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")


async def run_cli(host: str, port: int, device_id: bytes, psk: bytes, count: int) -> None:
    """Run headless CLI session for automated demos and testing."""
    client = SecureSPTPClient(
        device_id=device_id,
        psk=psk,
        server_host=host,
        server_port=port,
        on_event=lambda ev: print(f"[{ev.category}] {ev.message}"),
    )
    try:
        await client.connect()
        await client.perform_handshake()
        for _ in range(count):
            await client.send_telemetry()
            await asyncio.sleep(max(0.1, client.polling_interval_ms / 1000.0))
        ok, _, msg = client.audit.verify_integrity()
        print(f"[AUDIT] Integrity: {ok} ({msg})")
    finally:
        await client.disconnect()


def main() -> None:
    parser = argparse.ArgumentParser(description="Secure SPTP Android-like Client (Lab 4 Part 2)")
    parser.add_argument("--host", default="127.0.0.1", help="SPTP server host")
    parser.add_argument("--port", type=int, default=8888, help="SPTP server port")
    parser.add_argument("--device-id", default=DEFAULT_DEVICE_ID.hex(), help="16-byte device UUID (hex)")
    parser.add_argument("--psk", default=DEFAULT_PSK.hex(), help="32-byte PSK (hex)")
    parser.add_argument("--cli", action="store_true", help="Run in headless CLI mode instead of Tkinter UI")
    parser.add_argument("--count", type=int, default=5, help="Number of telemetry frames in CLI mode")
    args = parser.parse_args()

    device_id = bytes.fromhex(args.device_id)
    psk = bytes.fromhex(args.psk)

    if args.cli:
        asyncio.run(run_cli(args.host, args.port, device_id, psk, args.count))
    else:
        app = ClientUIApp(host=args.host, port=args.port, device_id=device_id, psk=psk)
        app.run()


if __name__ == "__main__":
    main()
