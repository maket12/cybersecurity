"""Unit tests for the Virtual IoT Client Device and Attack Injector."""

import asyncio
import time
import pytest
from tasks.task_3.src.protocol.constants import (
    DeviceMode,
    ErrorCode,
    MessageType,
    PacketFlags,
)
from tasks.task_3.src.client.iot_device import VirtualIoTDevice
from tasks.task_3.src.client.attack_injector import AttackInjector, AttackType
from tasks.task_3.src.server.tcp_server import SPTPServer


@pytest.fixture
def test_device_creds():
    dev_id = bytes.fromhex("11223344556677889900aabbccddeeff")
    psk = bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    return dev_id, psk


def test_virtual_device_sensor_generation(test_device_creds):
    """Verify sensors generate realistic, physically valid telemetry."""
    dev_id, psk = test_device_creds
    device = VirtualIoTDevice(device_id=dev_id, psk=psk)

    t1 = device.read_sensors()
    assert 15.0 <= t1.temperature <= 35.0
    assert 30.0 <= t1.humidity <= 70.0
    assert 900.0 <= t1.pressure <= 1100.0
    assert 0.0 <= t1.battery_pct <= 100.0

    t2 = device.read_sensors()
    # Consecutive readings should be continuous without huge spikes
    assert abs(t2.temperature - t1.temperature) < 2.0


def test_attack_injector_packet_mutations(test_device_creds):
    """Verify AttackInjector correctly creates attack variations."""
    dev_id, psk = test_device_creds
    device = VirtualIoTDevice(device_id=dev_id, psk=psk)
    device.session_auth_key = b"\x88" * 32
    device.session_enc_key = b"\x99" * 32
    device.seq_id = 10

    # 1. Replay attack packet (seq_id reverted to past)
    replay_pkt = AttackInjector.create_replay_packet(device, past_seq=5)
    assert replay_pkt.header.sequence_id == 5

    # 2. Tampered packet (payload bit flipped)
    normal_pkt, tampered_pkt = AttackInjector.create_tampered_packet(device)
    assert normal_pkt.payload != tampered_pkt.payload

    # 3. Timestamp drift packet (skewed by 60 seconds)
    drift_pkt = AttackInjector.create_drift_packet(device, drift_seconds=60)
    now_ms = int(time.time() * 1000)
    assert abs(now_ms - drift_pkt.header.timestamp) >= 59000

    # 4. Anomaly spike packet (temperature 110C)
    anomaly_pkt = AttackInjector.create_anomaly_packet(device, spike_temp=110.0)
    assert anomaly_pkt.header.msg_type == MessageType.TELEMETRY


@pytest.mark.asyncio
async def test_client_device_connection_and_telemetry(test_device_creds):
    """Verify VirtualIoTDevice connects, handshakes, and sends telemetry to SPTPServer."""
    dev_id, psk = test_device_creds
    server = SPTPServer(host="127.0.0.1", port=0)
    server.client_manager.register_device(dev_id, "Emulated Client", psk)
    await server.start()

    device = VirtualIoTDevice(
        device_id=dev_id,
        psk=psk,
        server_host="127.0.0.1",
        server_port=server.port,
    )

    try:
        await device.connect()
        assert device.is_connected is True

        await device.perform_handshake()
        assert device.is_authenticated is True
        assert device.session_enc_key is not None
        assert device.session_auth_key is not None

        # Send 1 telemetry packet
        resp = await device.send_telemetry()
        # Verify server received and stored telemetry
        client_prof = server.client_manager.get_client(dev_id)
        assert client_prof is not None
        assert len(client_prof.telemetry_history) == 1

        await device.disconnect()
        assert device.is_connected is False
    finally:
        await server.stop()
