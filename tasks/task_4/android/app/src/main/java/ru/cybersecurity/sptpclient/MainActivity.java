package ru.cybersecurity.sptpclient;

import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;
import androidx.appcompat.app.AppCompatActivity;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import ru.cybersecurity.sptpclient.net.SptpNetworkClient;
import ru.cybersecurity.sptpclient.security.ClientAuditLog;
import ru.cybersecurity.sptpclient.security.ClientIDS;

/**
 * Minimal native Android UI for the SPTP Secure Client.
 * Displays: connection status, current mode, server auth state,
 * latest server commands, and recent IDS/security messages.
 */
public class MainActivity extends AppCompatActivity {

    private static final byte[] DEFAULT_DEVICE_ID = hexToBytes("11223344556677889900aabbccddeeff");
    private static final byte[] DEFAULT_PSK = hexToBytes(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );

    private TextView tvConnectionStatus;
    private TextView tvCurrentMode;
    private TextView tvServerAuth;
    private TextView tvLastCommands;
    private TextView tvMessages;
    private EditText etHost;
    private EditText etPort;

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final ClientAuditLog auditLog = new ClientAuditLog();
    private final ClientIDS clientIds = new ClientIDS(DEFAULT_DEVICE_ID, ClientIDS.DEFAULT_MAX_CLOCK_SKEW_MS);
    private final SptpNetworkClient netClient = new SptpNetworkClient(DEFAULT_DEVICE_ID, DEFAULT_PSK, clientIds);
    private final AtomicInteger seqCounter = new AtomicInteger(0);
    private final java.util.Random sensorRandom = new java.util.Random();
    private double sensorTempBase = 23.5;
    private double sensorHumBase = 45.0;
    private float sensorBattery = 99.0f;

    private volatile Thread autoLoopThread;
    private volatile boolean connected = false;
    private volatile boolean serverAuthenticated = false;
    private volatile String currentMode = "NORMAL";
    private volatile int pollingIntervalMs = 1000;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        tvConnectionStatus = findViewById(R.id.tvConnectionStatus);
        tvCurrentMode = findViewById(R.id.tvCurrentMode);
        tvServerAuth = findViewById(R.id.tvServerAuth);
        tvLastCommands = findViewById(R.id.tvLastCommands);
        tvMessages = findViewById(R.id.tvMessages);
        etHost = findViewById(R.id.etHost);
        etPort = findViewById(R.id.etPort);

        Button btnConnect = findViewById(R.id.btnConnect);
        Button btnDisconnect = findViewById(R.id.btnDisconnect);
        Button btnSendTelemetry = findViewById(R.id.btnSendTelemetry);
        Button btnVerifyAudit = findViewById(R.id.btnVerifyAudit);

        auditLog.append("INIT", "Android MainActivity started");

        btnConnect.setOnClickListener(v -> connectAndAuthenticate());
        btnDisconnect.setOnClickListener(v -> disconnect());
        btnSendTelemetry.setOnClickListener(v -> sendTelemetry());
        btnVerifyAudit.setOnClickListener(v -> verifyAuditChain());
    }

    private void connectAndAuthenticate() {
        String host = etHost.getText().toString().trim();
        String portStr = etPort.getText().toString().trim();
        if (host.isEmpty() || portStr.isEmpty()) {
            appendMessage("[ERR] Укажите host и port сервера");
            return;
        }
        executor.execute(() -> {
            try {
                int port = Integer.parseInt(portStr);
                netClient.connect(host, port, 5000);
                netClient.performHandshake();
                connected = true;
                serverAuthenticated = true;

                auditLog.append("CONNECT", "Connected to " + host + ":" + port + ", auth=true (SPTP TCP)");
                mainHandler.post(() -> {
                    tvConnectionStatus.setText("Статус соединения: CONNECTED (" + host + ":" + port + ")");
                    tvServerAuth.setText("Аутентификация сервера: OK (HMAC-SHA3-256)");
                    appendMessage("[HANDSHAKE] Server authentication: OK (TCP SPTP)");
                    appendMessage("[AUTO] Telemetry loop started, interval=" + pollingIntervalMs + "ms (controlled by server commands)");
                });
                startAutoLoop();
            } catch (Exception e) {
                connected = false;
                serverAuthenticated = false;
                netClient.disconnect();
                auditLog.append("CONNECT_FAIL", host + ":" + portStr + " — " + e.getMessage());
                mainHandler.post(() -> {
                    tvConnectionStatus.setText("Статус соединения: ERROR");
                    tvServerAuth.setText("Аутентификация сервера: FAILED");
                    appendMessage("[ERR] " + e.getMessage());
                });
            }
        });
    }

    private void disconnect() {
        connected = false;
        serverAuthenticated = false;
        executor.execute(netClient::disconnect);
        clientIds.resetSession();
        auditLog.append("DISCONNECT", "Session closed by user; keys zeroized");
        tvConnectionStatus.setText("Статус соединения: DISCONNECTED");
        tvServerAuth.setText("Аутентификация сервера: не выполнена");
        appendMessage("[NET] Disconnected.");
    }

    private void sendTelemetry() {
        if (!connected || !serverAuthenticated) {
            appendMessage("[IDS] Blocked: connect and authenticate server first");
            return;
        }
        // Manual button = request one extra immediate telemetry sample right now;
        // the periodic loop below keeps reporting at the server-controlled interval.
        executor.execute(() -> {
            try {
                sendOneTelemetry();
            } catch (Exception e) {
                auditLog.append("TX_ERR", String.valueOf(e.getMessage()));
                mainHandler.post(() -> appendMessage("[ERR] Telemetry failed: " + e.getMessage()));
            }
        });
    }

    private void startAutoLoop() {
        if (autoLoopThread != null && autoLoopThread.isAlive()) {
            return;
        }
        autoLoopThread = new Thread(() -> {
            while (connected) {
                try {
                    if (serverAuthenticated) {
                        sendOneTelemetry();
                    }
                    int interval = Math.max(100, pollingIntervalMs);
                    // Sleep in small slices so incoming COMMAND packets are handled promptly
                    int slept = 0;
                    while (slept < interval && connected) {
                        int slice = Math.min(150, interval - slept);
                        SptpNetworkClient.Packet resp = netClient.tryReadResponse(slice);
                        slept += slice;
                        if (resp != null) {
                            handleServerMessage(resp);
                        }
                    }
                } catch (java.io.IOException ioe) {
                    // Transport broken (server closed socket / timeout on read):
                    // stop loop cleanly instead of flooding the UI with errors.
                    connected = false;
                    serverAuthenticated = false;
                    auditLog.append("LINK_LOST", String.valueOf(ioe.getMessage()));
                    mainHandler.post(() -> {
                        tvConnectionStatus.setText("Статус соединения: DISCONNECTED");
                        tvServerAuth.setText("Аутентификация сервера: не выполнена");
                        appendMessage("[NET] Соединение разорвано: " + ioe.getMessage());
                    });
                    break;
                } catch (Exception e) {
                    if (connected) {
                        mainHandler.post(() -> appendMessage("[AUTO] Error: " + e.getMessage()));
                    }
                    try {
                        Thread.sleep(300);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
        }, "sptp-telemetry-loop");
        autoLoopThread.start();
    }

    private void handleServerMessage(SptpNetworkClient.Packet packet) throws Exception {
        if (packet.msgType == SptpNetworkClient.MSG_FORCE_REAUTH || packet.msgType == SptpNetworkClient.MSG_ERROR_ALERT) {
            String reason = "Untrusted device";
            if (packet.payload.length >= 3) {
                java.nio.ByteBuffer eb = java.nio.ByteBuffer.wrap(packet.payload).order(java.nio.ByteOrder.BIG_ENDIAN);
                eb.get(); // error code
                int len = eb.getShort() & 0xFFFF;
                if (packet.payload.length >= 3 + len) {
                    byte[] txt = new byte[len];
                    eb.get(txt);
                    reason = new String(txt, java.nio.charset.StandardCharsets.UTF_8);
                }
            }
            final String finalReason = reason;
            if (packet.msgType == SptpNetworkClient.MSG_FORCE_REAUTH) {
                // Zero-Trust enforcement: server revoked session trust — block all client work
                serverAuthenticated = false;
                auditLog.append("TRUST_BLOCKED", "Session untrusted by server: " + finalReason);
                mainHandler.post(() -> {
                    tvConnectionStatus.setText("Статус: ЗАБЛОКИРОВАНО (UNTRUSTED, низкий trust score)");
                    tvServerAuth.setText("Аутентификация: ОТОЗВАНА — требуется повторная аутентификация");
                    appendMessage("[ZERO-TRUST] Server revoked trust! Telemetry & commands blocked: " + finalReason);
                    appendMessage("[ZERO-TRUST] Нажмите 'Подключиться' для повторного рукопожатия (восстановление доверия)");
                });
            } else {
                auditLog.append("SERVER_ALERT", finalReason);
                mainHandler.post(() -> appendMessage("[SERVER ALERT] " + finalReason + " (запросы ограничены доверием)"));
            }
            return;
        }
        if (packet.msgType != SptpNetworkClient.MSG_COMMAND) {
            final int type = packet.msgType;
            mainHandler.post(() -> appendMessage("[RX] msgType=0x" + Integer.toHexString(type)));
            return;
        }
        byte[] plain = netClient.decryptSessionPayload(packet.payload);
        java.nio.ByteBuffer bb = java.nio.ByteBuffer.wrap(plain).order(java.nio.ByteOrder.BIG_ENDIAN);
        int commandId = bb.getInt();
        int targetMode = bb.get() & 0xFF;
        int intervalMs = bb.getInt() & 0xFFFFFFFF;
        int flags = bb.getShort() & 0xFFFF;

        String modeName;
        switch (targetMode) {
            case 1: modeName = "NORMAL"; break;
            case 2: modeName = "LOW_POWER"; break;
            case 3: modeName = "DIAGNOSTIC"; break;
            case 4: modeName = "ALERT"; break;
            default: modeName = "NORMAL"; targetMode = 1; break;
        }
        // Enforce safe interval bounds on client side (ClientIDS constraints)
        intervalMs = Math.min(60000, Math.max(100, intervalMs));

        currentMode = modeName;
        pollingIntervalMs = intervalMs;
        auditLog.append("COMMAND", String.format(Locale.US,
                "cmdId=%d;mode=%s;interval=%dms;flags=%d", commandId, modeName, intervalMs, flags));
        netClient.sendCommandAck(commandId, 0, targetMode, intervalMs);

        final String finalMode = modeName;
        final int finalInterval = intervalMs;
        final int finalCmdId = commandId;
        mainHandler.post(() -> {
            tvCurrentMode.setText("Режим работы: " + finalMode + " (" + finalInterval + " мс)");
            tvLastCommands.setText("Последняя команда сервера: #" + finalCmdId + " -> " + finalMode + " / " + finalInterval + "ms (ACK отправлен)");
            appendMessage("[COMMAND] #" + finalCmdId + " -> mode=" + finalMode + ", interval=" + finalInterval + "ms; ACK sent");
        });
    }

    private void sendOneTelemetry() throws Exception {
        float temp, hum, pressure, battery;
        synchronized (sensorRandom) {
            sensorTempBase += (sensorRandom.nextDouble() - 0.5) * 0.2;
            sensorHumBase += (sensorRandom.nextDouble() - 0.5) * 0.4;
            sensorBattery = Math.max(1.0f, sensorBattery - 0.02f);
            temp = (float) (sensorTempBase + (sensorRandom.nextDouble() - 0.5) * 0.4);
            hum = (float) (sensorHumBase + (sensorRandom.nextDouble() - 0.5) * 0.6);
            pressure = (float) (1013.25 + (sensorRandom.nextDouble() - 0.5) * 1.2);
            battery = sensorBattery;
        }
        int modeCode = "LOW_POWER".equals(currentMode) ? 2 : ("DIAGNOSTIC".equals(currentMode) ? 3 : ("ALERT".equals(currentMode) ? 4 : 1));
        long seq = netClient.sendTelemetry(temp, hum, pressure, battery, modeCode);
        String payload = String.format(Locale.US, "seq=%d;temp=%.1f;hum=%.1f;mode=%s", seq, temp, hum, currentMode);
        auditLog.append("TELEMETRY", payload);
        mainHandler.post(() -> appendMessage("[AUTO-TX] #" + seq + " " + payload));
    }

    private void verifyAuditChain() {
        ClientAuditLog.VerificationResult result = auditLog.verifyIntegrity();
        appendMessage("[AUDIT] Integrity: " + result.valid + " — " + result.message);
    }

    private void appendMessage(String msg) {
        String existing = tvMessages.getText().toString();
        String next = existing + msg + "\n";
        // Bound the on-screen log buffer so frequent updates never stall the UI thread
        if (next.length() > 6000) {
            next = next.substring(next.length() - 5000);
            int nl = next.indexOf('\n');
            if (nl >= 0 && nl < next.length() - 1) {
                next = next.substring(nl + 1);
            }
        }
        tvMessages.setText(next);
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        executor.shutdownNow();
    }

    private static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                    + Character.digit(hex.charAt(i + 1), 16));
        }
        return data;
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
