package ru.cybersecurity.sptpclient.net;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;

import ru.cybersecurity.sptpclient.security.ClientIDS;
import ru.cybersecurity.sptpclient.security.Kuznyechik;

/**
 * Real TCP binary SPTP client matching tasks/task_3/src/protocol/.
 * Header (38 bytes, Big-Endian): Magic("SECT") | Ver(1) | MsgType(1) | Flags(1) | Status(1)
 *                               | SeqID(4) | Timestamp(8) | DeviceID(16) | PayloadLen(2)
 * Trailer: HMAC-SHA3-256 (32 bytes).
 */
public class SptpNetworkClient {

    public static final int HEADER_SIZE = 38;
    public static final int MAC_SIZE = 32;
    public static final int MAX_PAYLOAD_SIZE = 4096;
    public static final byte[] MAGIC_BYTES = new byte[]{'S', 'E', 'C', 'T'};
    public static final int PROTOCOL_VERSION = 1;

    public static final int MSG_HANDSHAKE_INIT = 0x01;
    public static final int MSG_HANDSHAKE_CHALLENGE = 0x02;
    public static final int MSG_HANDSHAKE_AUTH = 0x03;
    public static final int MSG_HANDSHAKE_SUCCESS = 0x04;
    public static final int MSG_TELEMETRY = 0x10;
    public static final int MSG_COMMAND = 0x20;
    public static final int MSG_COMMAND_ACK = 0x21;
    public static final int MSG_HEARTBEAT = 0x30;
    public static final int MSG_FORCE_REAUTH = 0xFE;
    public static final int MSG_ERROR_ALERT = 0xFF;

    public static final int FLAG_NONE = 0x00;
    public static final int FLAG_ENCRYPTED = 0x01;
    public static final int FLAG_ACK_REQ = 0x02;

    public static final class Packet {
        public final byte[] headerBytes;
        public final int msgType;
        public final int flags;
        public final int status;
        public final long sequenceId;
        public final long timestampMs;
        public final byte[] deviceId;
        public final byte[] payload;
        public final byte[] mac;

        Packet(byte[] headerBytes, int msgType, int flags, int status, long sequenceId,
               long timestampMs, byte[] deviceId, byte[] payload, byte[] mac) {
            this.headerBytes = headerBytes;
            this.msgType = msgType;
            this.flags = flags;
            this.status = status;
            this.sequenceId = sequenceId;
            this.timestampMs = timestampMs;
            this.deviceId = deviceId;
            this.payload = payload;
            this.mac = mac;
        }

        byte[] headerAndPayload() {
            byte[] out = new byte[headerBytes.length + payload.length];
            System.arraycopy(headerBytes, 0, out, 0, headerBytes.length);
            System.arraycopy(payload, 0, out, headerBytes.length, payload.length);
            return out;
        }
    }

    private final byte[] deviceId;
    private final byte[] psk;
    private final ClientIDS ids;
    private final SecureRandom random = new SecureRandom();

    private Socket socket;
    private DataInputStream in;
    private OutputStream out;
    private byte[] sessionEncKey;
    private byte[] sessionAuthKey;
    private Kuznyechik sessionCipher;
    private long seqId = 1;

    public SptpNetworkClient(byte[] deviceId, byte[] psk, ClientIDS ids) {
        this.deviceId = Arrays.copyOf(deviceId, deviceId.length);
        this.psk = Arrays.copyOf(psk, psk.length);
        this.ids = ids;
    }

    public boolean isConnected() {
        return socket != null && socket.isConnected() && !socket.isClosed();
    }

    public boolean isAuthenticated() {
        return isConnected() && sessionAuthKey != null;
    }

    public synchronized void connect(String host, int port, int timeoutMs) throws IOException {
        disconnect();
        socket = new Socket();
        socket.connect(new InetSocketAddress(host, port), timeoutMs);
        socket.setSoTimeout(timeoutMs);
        in = new DataInputStream(socket.getInputStream());
        out = socket.getOutputStream();
    }

    public synchronized void disconnect() {
        zeroize(sessionEncKey);
        zeroize(sessionAuthKey);
        sessionEncKey = null;
        sessionAuthKey = null;
        sessionCipher = null;
        ids.resetSession();
        seqId = 1;
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
            socket = null;
        }
        in = null;
        out = null;
    }

    public synchronized void performHandshake() throws IOException {
        byte[] nonceC = new byte[16];
        random.nextBytes(nonceC);

        ByteBuffer initBuf = ByteBuffer.allocate(18).order(ByteOrder.BIG_ENDIAN);
        initBuf.put(nonceC);
        initBuf.putShort((short) 1);
        byte[] initPayload = initBuf.array();
        sendPacket(MSG_HANDSHAKE_INIT, FLAG_NONE, 0, 0, initPayload, psk);

        Packet chal = readPacket();
        ClientIDS.ValidationResult hdrCheck = ids.validateHeader(
                Arrays.copyOfRange(chal.headerBytes, 0, 4),
                chal.headerBytes[4] & 0xFF,
                chal.deviceId
        );
        if (!hdrCheck.ok) {
            throw new IOException("Handshake challenge header invalid: " + hdrCheck.reason);
        }
        if (chal.msgType != MSG_HANDSHAKE_CHALLENGE) {
            throw new IOException("Expected HANDSHAKE_CHALLENGE, got 0x" + Integer.toHexString(chal.msgType));
        }
        if (!ClientIDS.verifyHmacSha3_256(psk, chal.headerAndPayload(), chal.mac)) {
            throw new IOException("Server HANDSHAKE_CHALLENGE HMAC verification failed");
        }
        if (chal.payload.length < 48) {
            throw new IOException("Challenge payload too short: " + chal.payload.length);
        }

        byte[] nonceS = Arrays.copyOfRange(chal.payload, 0, 16);
        byte[] challenge = Arrays.copyOfRange(chal.payload, 16, 48);

        byte[] kEnc = deriveSessionKey(psk, nonceC, nonceS, "SPTP_SESSION_ENC");
        byte[] kAuth = deriveSessionKey(psk, nonceC, nonceS, "SPTP_SESSION_AUTH");

        ByteBuffer proofInput = ByteBuffer.allocate(64);
        proofInput.put(nonceC).put(nonceS).put(challenge);
        byte[] clientProof = ClientIDS.computeHmacSha3_256(psk, proofInput.array());
        sendPacket(MSG_HANDSHAKE_AUTH, FLAG_NONE, 0, 0, clientProof, psk);

        Packet ok = readPacket();
        if (ok.msgType != MSG_HANDSHAKE_SUCCESS) {
            throw new IOException("Expected HANDSHAKE_SUCCESS, got 0x" + Integer.toHexString(ok.msgType));
        }
        if (!ClientIDS.verifyHmacSha3_256(kAuth, ok.headerAndPayload(), ok.mac)) {
            throw new IOException("Server HANDSHAKE_SUCCESS HMAC verification failed");
        }

        sessionEncKey = kEnc;
        sessionAuthKey = kAuth;
        sessionCipher = new Kuznyechik(kEnc);
        ids.resetSession();
        seqId = 1;
    }

    public synchronized long sendTelemetry(float temp, float hum, float pressure, float battery, int modeCode)
            throws IOException {
        if (sessionAuthKey == null) {
            throw new IllegalStateException("Session is not authenticated");
        }
        ByteBuffer buf = ByteBuffer.allocate(30).order(ByteOrder.BIG_ENDIAN);
        buf.putFloat(temp);
        buf.putFloat(hum);
        buf.putFloat(pressure);
        buf.putFloat(battery);
        buf.putFloat(0.01f);
        buf.putFloat(-0.01f);
        buf.putFloat(9.81f);
        buf.putShort((short) modeCode);

        byte[] plain = buf.array();
        byte[] enc = sessionCipher != null ? sessionCipher.encryptPayload(plain) : plain;
        long currentSeq = seqId++;
        sendPacket(MSG_TELEMETRY, FLAG_ACK_REQ | (sessionCipher != null ? FLAG_ENCRYPTED : FLAG_NONE),
                0, currentSeq, enc, sessionAuthKey);
        return currentSeq;
    }

    public synchronized byte[] decryptSessionPayload(byte[] payload) {
        return sessionCipher != null ? sessionCipher.decryptPayload(payload) : payload;
    }

    public synchronized void sendCommandAck(int commandId, int statusCode, int appliedMode, int appliedIntervalMs)
            throws IOException {
        if (sessionAuthKey == null) {
            throw new IllegalStateException("Session is not authenticated");
        }
        ByteBuffer buf = ByteBuffer.allocate(10).order(ByteOrder.BIG_ENDIAN);
        buf.putInt(commandId);
        buf.put((byte) statusCode);
        buf.put((byte) appliedMode);
        buf.putInt(appliedIntervalMs);
        byte[] plain = buf.array();
        byte[] enc = sessionCipher != null ? sessionCipher.encryptPayload(plain) : plain;
        sendPacket(MSG_COMMAND_ACK, FLAG_ENCRYPTED, 0, seqId++, enc, sessionAuthKey);
    }

    public synchronized Packet tryReadResponse(int timeoutMs) throws IOException {
        if (socket == null) {
            return null;
        }
        int prevTimeout = socket.getSoTimeout();
        try {
            socket.setSoTimeout(timeoutMs);
            return readPacket();
        } catch (SocketTimeoutException e) {
            return null;
        } finally {
            if (socket != null && !socket.isClosed()) {
                socket.setSoTimeout(prevTimeout);
            }
        }
    }

    private void sendPacket(int msgType, int flags, int status, long sequenceId, byte[] payload, byte[] macKey)
            throws IOException {
        byte[] header = buildHeader(msgType, flags, status, sequenceId, System.currentTimeMillis(), deviceId, payload.length);
        byte[] hdrAndPayload = new byte[header.length + payload.length];
        System.arraycopy(header, 0, hdrAndPayload, 0, header.length);
        System.arraycopy(payload, 0, hdrAndPayload, header.length, payload.length);
        byte[] mac = ClientIDS.computeHmacSha3_256(macKey, hdrAndPayload);

        out.write(hdrAndPayload);
        out.write(mac);
        out.flush();
    }

    private Packet readPacket() throws IOException {
        byte[] header = new byte[HEADER_SIZE];
        in.readFully(header);
        if (header[0] != 'S' || header[1] != 'E' || header[2] != 'C' || header[3] != 'T') {
            throw new IOException("Received non-SPTP data (bad magic). "
                    + "Check that host/port point to the SPTP server and no proxy/VPN intercepts the connection.");
        }
        ByteBuffer bb = ByteBuffer.wrap(header).order(ByteOrder.BIG_ENDIAN);
        bb.position(4); // skip magic
        bb.get(); // version
        int msgType = bb.get() & 0xFF;
        int flags = bb.get() & 0xFF;
        int status = bb.get() & 0xFF;
        long sequenceId = bb.getInt() & 0xFFFFFFFFL;
        long timestampMs = bb.getLong();
        byte[] devId = new byte[16];
        bb.get(devId);
        int payloadLen = bb.getShort() & 0xFFFF;
        if (payloadLen > MAX_PAYLOAD_SIZE) {
            throw new IOException("Payload exceeds MAX_PAYLOAD_SIZE: " + payloadLen);
        }
        byte[] payload = new byte[payloadLen];
        if (payloadLen > 0) {
            in.readFully(payload);
        }
        byte[] mac = new byte[MAC_SIZE];
        in.readFully(mac);
        return new Packet(header, msgType, flags, status, sequenceId, timestampMs, devId, payload, mac);
    }

    private static byte[] buildHeader(int msgType, int flags, int status, long sequenceId,
                                      long timestampMs, byte[] deviceId, int payloadLength) {
        ByteBuffer bb = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.BIG_ENDIAN);
        bb.put(MAGIC_BYTES);
        bb.put((byte) PROTOCOL_VERSION);
        bb.put((byte) msgType);
        bb.put((byte) flags);
        bb.put((byte) status);
        bb.putInt((int) sequenceId);
        bb.putLong(timestampMs);
        bb.put(deviceId, 0, 16);
        bb.putShort((short) payloadLength);
        return bb.array();
    }

    private static byte[] deriveSessionKey(byte[] psk, byte[] nonceC, byte[] nonceS, String label) {
        byte[] labelBytes = label.getBytes(StandardCharsets.US_ASCII);
        ByteBuffer bb = ByteBuffer.allocate(psk.length + nonceC.length + nonceS.length + labelBytes.length);
        bb.put(psk).put(nonceC).put(nonceS).put(labelBytes);
        return ru.cybersecurity.sptpclient.security.Sha3_256.digest(bb.array());
    }

    private static void zeroize(byte[] buf) {
        if (buf != null) {
            Arrays.fill(buf, (byte) 0);
        }
    }
}
