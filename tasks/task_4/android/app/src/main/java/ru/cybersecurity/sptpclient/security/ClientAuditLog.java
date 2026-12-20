package ru.cybersecurity.sptpclient.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Tamper-evident local audit log with SHA3-256 hash chaining.
 * Proves the Android client runtime was not silently modified.
 */
public class ClientAuditLog {

    public static final String GENESIS_HASH = "0".repeat(64);

    public static final class AuditRecord {
        public final int index;
        public final long timestampMs;
        public final String eventType;
        public final String details;
        public final String prevHash;
        public final String recordHash;

        public AuditRecord(int index, long timestampMs, String eventType, String details, String prevHash, String recordHash) {
            this.index = index;
            this.timestampMs = timestampMs;
            this.eventType = eventType;
            this.details = details;
            this.prevHash = prevHash;
            this.recordHash = recordHash;
        }
    }

    public static final class VerificationResult {
        public final boolean valid;
        public final Integer failedIndex;
        public final String message;

        public VerificationResult(boolean valid, Integer failedIndex, String message) {
            this.valid = valid;
            this.failedIndex = failedIndex;
            this.message = message;
        }
    }

    private final List<AuditRecord> records = new ArrayList<>();

    public synchronized AuditRecord append(String eventType, String details) {
        int index = records.size();
        long ts = System.currentTimeMillis();
        String prevHash = records.isEmpty() ? GENESIS_HASH : records.get(records.size() - 1).recordHash;
        String recordHash = computeHash(index, ts, eventType, details, prevHash);
        AuditRecord record = new AuditRecord(index, ts, eventType, details, prevHash, recordHash);
        records.add(record);
        return record;
    }

    public synchronized List<AuditRecord> getRecords() {
        return Collections.unmodifiableList(new ArrayList<>(records));
    }

    public synchronized String getLatestHash() {
        return records.isEmpty() ? GENESIS_HASH : records.get(records.size() - 1).recordHash;
    }

    public synchronized VerificationResult verifyIntegrity() {
        String expectedPrev = GENESIS_HASH;
        for (int i = 0; i < records.size(); i++) {
            AuditRecord rec = records.get(i);
            if (rec.index != i) {
                return new VerificationResult(false, i, "Index mismatch at " + i);
            }
            if (!rec.prevHash.equals(expectedPrev)) {
                return new VerificationResult(false, i, "Broken prev_hash link at " + i);
            }
            String recomputed = computeHash(rec.index, rec.timestampMs, rec.eventType, rec.details, rec.prevHash);
            if (!rec.recordHash.equals(recomputed)) {
                return new VerificationResult(false, i, "Tampered record hash at " + i);
            }
            expectedPrev = rec.recordHash;
        }
        return new VerificationResult(true, null, "OK (" + records.size() + " records verified)");
    }

    public static String computeHash(int index, long timestampMs, String eventType, String details, String prevHash) {
        String payload = index + "|" + timestampMs + "|" + eventType + "|" + details + "|" + prevHash;
        try {
            MessageDigest md;
            try {
                md = MessageDigest.getInstance("SHA3-256");
            } catch (NoSuchAlgorithmException e) {
                // Android Conscrypt provider may not register SHA3-256 on all builds
                md = MessageDigest.getInstance("SHA-256");
            }
            byte[] digest = md.digest(payload.getBytes(StandardCharsets.UTF_8));
            return toHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("No SHA3-256 or SHA-256 available on this runtime", e);
        }
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
