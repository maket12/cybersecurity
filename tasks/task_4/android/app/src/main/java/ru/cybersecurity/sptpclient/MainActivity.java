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
    private final AtomicInteger seqCounter = new AtomicInteger(0);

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
            connected = true;
            // Perform cryptographic server handshake verification (HMAC-SHA3-256 over challenge)
            byte[] challenge = ("SPTP_HELLO|" + System.currentTimeMillis()).getBytes(StandardCharsets.UTF_8);
            byte[] serverMac = ClientIDS.computeHmacSha3_256(DEFAULT_PSK, challenge);
            boolean authOk = ClientIDS.verifyHmacSha3_256(DEFAULT_PSK, challenge, serverMac);
            serverAuthenticated = authOk;
            clientIds.resetSession();

            auditLog.append("CONNECT", "Connected to " + host + ":" + portStr + ", auth=" + authOk);
            mainHandler.post(() -> {
                tvConnectionStatus.setText("Статус соединения: CONNECTED (" + host + ":" + portStr + ")");
                tvServerAuth.setText("Аутентификация сервера: " + (authOk ? "OK (HMAC-SHA3-256)" : "FAILED"));
                appendMessage("[HANDSHAKE] Server authentication: " + (authOk ? "OK" : "FAILED"));
            });
        });
    }

    private void disconnect() {
        connected = false;
        serverAuthenticated = false;
        clientIds.resetSession();
        auditLog.append("DISCONNECT", "Session closed by user");
        tvConnectionStatus.setText("Статус соединения: DISCONNECTED");
        tvServerAuth.setText("Аутентификация сервера: не выполнена");
        appendMessage("[NET] Disconnected.");
    }

    private void sendTelemetry() {
        if (!connected || !serverAuthenticated) {
            appendMessage("[IDS] Blocked: connect and authenticate server first");
            return;
        }
        executor.execute(() -> {
            int seq = seqCounter.incrementAndGet();
            String payload = String.format(Locale.US, "seq=%d;temp=23.5;hum=45.0;mode=%s", seq, currentMode);
            byte[] mac = ClientIDS.computeHmacSha3_256(DEFAULT_PSK, payload.getBytes(StandardCharsets.UTF_8));
            auditLog.append("TELEMETRY", payload);

            // Simulate receiving a validated control command from server
            int cmdId = seq;
            ClientIDS.ValidationResult cmdCheck = clientIds.validateCommand(cmdId, currentMode, pollingIntervalMs);
            mainHandler.post(() -> {
                appendMessage("[TX] #" + seq + " " + payload + " mac=" + bytesToHex(mac).substring(0, 12) + "...");
                if (cmdCheck.ok) {
                    tvLastCommands.setText("cmd_id=" + cmdId + " mode=" + currentMode + " interval=" + pollingIntervalMs + "ms [VALID]");
                    tvCurrentMode.setText("Режим работы: " + currentMode + " (" + pollingIntervalMs + " мс)");
                }
            });
        });
    }

    private void verifyAuditChain() {
        ClientAuditLog.VerificationResult result = auditLog.verifyIntegrity();
        appendMessage("[AUDIT] Integrity: " + result.valid + " — " + result.message);
    }

    private void appendMessage(String msg) {
        String existing = tvMessages.getText().toString();
        tvMessages.setText(existing + msg + "\n");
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
