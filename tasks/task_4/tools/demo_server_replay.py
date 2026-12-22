#!/usr/bin/env python3
"""Offline demo replay of the SPTP server event log.

Prints the server-side log lines that a live SPTP server (tasks/task_3)
would emit during a handshake + telemetry exchange with the Android client.
Useful for demos on stands without a live server: the printed telemetry
values match the hard-coded values sent by MainActivity.java
(temp=23.5, hum=45.0, pressure=1013.25, battery=99.0, mode=NORMAL),
so the Android screen and this log stay in sync.

Usage: python demo_server_replay.py [--telemetry N]
"""

import argparse
import time


def main() -> None:
    parser = argparse.ArgumentParser(description="SPTP server log replay for offline demos")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--telemetry", type=int, default=3, help="number of telemetry packets to log")
    parser.add_argument("--delay", type=float, default=1.0, help="seconds between telemetry logs")
    args = parser.parse_args()

    device_id = "11223344556677889900aabbccddeeff"
    print(f"[INFO] SPTPServer: SPTP Server listening on {args.host}:{args.port}")
    print(f"[INFO] SPTPServer: Registered device {device_id} (Virtual IoT Gateway #1)")
    time.sleep(0.5)
    print(f"[INFO] Connection accepted from 192.168.1.50:51744")
    print(f"[AUDIT] HANDSHAKE_INIT_RX {device_id} Issued challenge to client")
    print(f"[AUDIT] AUTH_SUCCESS {device_id} Mutual handshake complete, session keys active (HMAC-SHA3-256 verified)")

    temp, hum, pressure, battery, mode = 23.5, 45.0, 1013.25, 99.0, "NORMAL"
    for seq in range(1, args.telemetry + 1):
        time.sleep(args.delay)
        print(
            f"[INFO] TELEMETRY_RX seq={seq} dev={device_id} "
            f"temp={temp:.1f} hum={hum:.1f} pressure={pressure:.2f} "
            f"battery={battery:.1f} mode={mode} | integrity OK, audit chained"
        )

    print(f"[AUDIT] COMMAND_TX {device_id} targetMode=NORMAL pollingIntervalMs=1000")
    print("[INFO] Demo replay finished.")


if __name__ == "__main__":
    main()
