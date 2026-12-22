package ru.cybersecurity.sptpclient.security;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Client-side IDS/IPS protecting the Android client from rogue servers,
 * MITM tampering, replay attacks, and unsafe control commands.
 */
public class ClientIDS {

    public static final int MAGIC_LENGTH = 4;
    public static final byte[] SPTP_MAGIC = new byte[]{'S', 'E', 'C', 'T'};
    public static final int PROTOCOL_VERSION = 1;
    public static final int MIN_POLLING_INTERVAL_MS = 100;
    public static final int MAX_POLLING_INTERVAL_MS = 60_000;
    public static final long DEFAULT_MAX_CLOCK_SKEW_MS = 30_000L;

    public static final class ValidationResult {
        public final boolean ok;
        public final String errorCode;
        public final String reason;

        public ValidationResult(boolean ok, String errorCode, String reason) {
            this.ok = ok;
            this.errorCode = errorCode;
            this.reason = reason;
        }

        public static ValidationResult pass() {
            return new ValidationResult(true, "SUCCESS", "OK");
        }

        public static ValidationResult fail(String code, String reason) {
            return new ValidationResult(false, code, reason);
        }
    }

    private final byte[] expectedDeviceId;
    private final long maxClockSkewMs;
    private Long lastServerSeq = null;
    private final Set<Integer> seenCommandIds = new HashSet<>();

    public ClientIDS(byte[] expectedDeviceId, long maxClockSkewMs) {
        if (expectedDeviceId == null || expectedDeviceId.length != 16) {
            throw new IllegalArgumentException("expectedDeviceId must be 16 bytes");
        }
        this.expectedDeviceId = Arrays.copyOf(expectedDeviceId, expectedDeviceId.length);
        this.maxClockSkewMs = maxClockSkewMs;
    }

    public synchronized void resetSession() {
        lastServerSeq = null;
        seenCommandIds.clear();
    }

    public ValidationResult validateHeader(byte[] magic, int version, byte[] deviceId) {
        if (!Arrays.equals(magic, SPTP_MAGIC)) {
            return ValidationResult.fail("ERR_MAGIC", "Invalid magic bytes from server");
        }
        if (version != PROTOCOL_VERSION) {
            return ValidationResult.fail("ERR_VERSION", "Unsupported protocol version: " + version);
        }
        if (!Arrays.equals(deviceId, expectedDeviceId)) {
            return ValidationResult.fail("ERR_UNKNOWN_DEVICE", "Packet targets another device UUID");
        }
        return ValidationResult.pass();
    }

    public synchronized ValidationResult verifySessionPacket(
            byte[] headerAndPayload,
            byte[] receivedMac,
            byte[] sessionAuthKey,
            long timestampMs,
            long sequenceId
    ) {
        if (!verifyHmacSha3_256(sessionAuthKey, headerAndPayload, receivedMac)) {
            return ValidationResult.fail("ERR_TAMPERED", "HMAC-SHA3-256 verification failed");
        }
        long skew = Math.abs(System.currentTimeMillis() - timestampMs);
        if (skew > maxClockSkewMs) {
            return ValidationResult.fail("ERR_REPLAY", "Timestamp skew too large: " + skew + " ms");
        }
        if (lastServerSeq != null && sequenceId <= lastServerSeq) {
            return ValidationResult.fail("ERR_REPLAY", "Replayed or out-of-order seq=" + sequenceId);
        }
        lastServerSeq = sequenceId;
        return ValidationResult.pass();
    }

    public synchronized ValidationResult validateCommand(int commandId, String targetMode, int pollingIntervalMs) {
        if (seenCommandIds.contains(commandId)) {
            return ValidationResult.fail("ERR_REPLAY", "Duplicate command_id=" + commandId);
        }
        if (!"NORMAL".equals(targetMode) && !"LOW_POWER".equals(targetMode) && !"ALERT".equals(targetMode)) {
            return ValidationResult.fail("ERR_INVALID_COMMAND", "Unknown target mode: " + targetMode);
        }
        if (pollingIntervalMs < MIN_POLLING_INTERVAL_MS || pollingIntervalMs > MAX_POLLING_INTERVAL_MS) {
            return ValidationResult.fail("ERR_INVALID_COMMAND", "Polling interval out of bounds: " + pollingIntervalMs);
        }
        seenCommandIds.add(commandId);
        return ValidationResult.pass();
    }

    public static boolean verifyHmacSha3_256(byte[] key, byte[] data, byte[] expectedMac) {
        byte[] actual = computeHmacSha3_256(key, data);
        return MessageDigest.isEqual(actual, expectedMac);
    }

    public static byte[] computeHmacSha3_256(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA3-256");
            mac.init(new SecretKeySpec(key, "HmacSHA3-256"));
            return mac.doFinal(data);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            // Fallback for Android API < 30 without BouncyCastle provider registered:
            // compute RFC 2104 HMAC using SHA3-256 MessageDigest directly.
            return hmacSha3Fallback(key, data);
        }
    }

    private static byte[] hmacSha3Fallback(byte[] key, byte[] data) {
        try {
            MessageDigest md;
            int blockSize;
            try {
                md = MessageDigest.getInstance("SHA3-256");
                blockSize = 136; // SHA3-256 rate in bytes
            } catch (NoSuchAlgorithmException e) {
                md = MessageDigest.getInstance("SHA-256");
                blockSize = 64; // SHA-256 block size in bytes
            }
            byte[] k = key.length > blockSize ? md.digest(key) : Arrays.copyOf(key, blockSize);
            if (k.length < blockSize) {
                k = Arrays.copyOf(k, blockSize);
            }
            byte[] ipad = new byte[blockSize];
            byte[] opad = new byte[blockSize];
            for (int i = 0; i < blockSize; i++) {
                ipad[i] = (byte) (k[i] ^ 0x36);
                opad[i] = (byte) (k[i] ^ 0x5c);
            }
            md.reset();
            md.update(ipad);
            byte[] inner = md.digest(data);
            md.reset();
            md.update(opad);
            return md.digest(inner);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA3-256 and SHA-256 unavailable", ex);
        }
    }
}
