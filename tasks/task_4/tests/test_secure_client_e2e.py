"""End-to-end tests for SecureSPTPClient interacting with the real SPTPServer from task_3."""

import asyncio

from tasks.task_3.src.protocol.constants import DeviceMode
from tasks.task_3.src.protocol.messages import CommandPayload
from tasks.task_3.src.server.tcp_server import SPTPServer
from tasks.task_4.src.secure_client import SecureSPTPClient

DEVICE_ID = bytes.fromhex("11223344556677889900aabbccddeeff")
PSK = bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")


def test_client_server_e2e_handshake_telemetry_command() -> None:
    async def scenario() -> None:
        server = SPTPServer(host="127.0.0.1", port=0)
        server.client_manager.register_device(DEVICE_ID, "Android Test Device", PSK)
        server.client_manager.queue_command(
            DEVICE_ID,
            CommandPayload(
                command_id=42,
                target_mode=int(DeviceMode.MODE_DIAGNOSTIC),
                polling_interval_ms=500,
                flags=0,
            ),
        )
        await server.start()
        assert server._server is not None
        port = server._server.sockets[0].getsockname()[1]

        client = SecureSPTPClient(
            device_id=DEVICE_ID,
            psk=PSK,
            server_host="127.0.0.1",
            server_port=port,
        )
        try:
            await client.connect()
            await client.perform_handshake()
            assert client.is_authenticated is True
            assert client.server_authenticated is True

            await client.send_telemetry()
            assert client.current_mode == DeviceMode.MODE_DIAGNOSTIC
            assert client.polling_interval_ms == 500
            assert client.last_command is not None

            ok, _, _ = client.audit.verify_integrity()
            assert ok is True
        finally:
            await client.disconnect()
            assert client.session_enc_key is None
            assert client.session_auth_key is None
            await server.stop()

    asyncio.run(scenario())
