package ru.cybersecurity.sptpclient.security;

import java.util.Arrays;

/**
 * Pure-Java FIPS 202 SHA3-256 implementation (Keccak-f[1600], rate=136, capacity=64).
 * Ensures exact HMAC-SHA3-256 compatibility with the Python SPTP server on all Android versions.
 */
public final class Sha3_256 {

    private static final int RATE_BYTES = 136;
    private static final int OUTPUT_BYTES = 32;

    private static final long[] RC = new long[]{
            0x0000000000000001L, 0x0000000000008082L, 0x800000000000808aL, 0x8000000080008000L,
            0x000000000000808bL, 0x0000000080000001L, 0x8000000080008081L, 0x8000000000008009L,
            0x000000000000008aL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000aL,
            0x000000008000808bL, 0x800000000000008bL, 0x8000000000008089L, 0x8000000000008003L,
            0x8000000000008002L, 0x8000000000000080L, 0x000000000000800aL, 0x800000008000000aL,
            0x8000000080008081L, 0x8000000000008080L, 0x0000000080000001L, 0x8000000080008008L
    };

    private static final int[] RHO = new int[]{
            0, 1, 62, 28, 27,
            36, 44, 6, 55, 20,
            3, 10, 43, 25, 39,
            41, 45, 15, 21, 8,
            18, 2, 61, 56, 14
    };

    private static final int[] PI = new int[]{
            0, 10, 20, 5, 15,
            16, 1, 11, 21, 6,
            7, 17, 2, 12, 22,
            23, 8, 18, 3, 13,
            14, 24, 9, 19, 4
    };

    private Sha3_256() {
    }

    public static byte[] digest(byte[] message) {
        long[] state = new long[25];
        int offset = 0;
        int len = message.length;

        while (len - offset >= RATE_BYTES) {
            absorbBlock(state, message, offset, RATE_BYTES);
            keccakF1600(state);
            offset += RATE_BYTES;
        }

        byte[] last = new byte[RATE_BYTES];
        int rem = len - offset;
        if (rem > 0) {
            System.arraycopy(message, offset, last, 0, rem);
        }
        // FIPS 202 SHA-3 domain separation suffix: 0x06 ... 0x80
        last[rem] ^= 0x06;
        last[RATE_BYTES - 1] ^= (byte) 0x80;
        absorbBlock(state, last, 0, RATE_BYTES);
        keccakF1600(state);

        byte[] out = new byte[OUTPUT_BYTES];
        for (int i = 0; i < OUTPUT_BYTES / 8; i++) {
            long lane = state[i];
            for (int b = 0; b < 8; b++) {
                out[i * 8 + b] = (byte) ((lane >>> (8 * b)) & 0xFF);
            }
        }
        return out;
    }

    public static byte[] hmac(byte[] key, byte[] message) {
        byte[] k = key.length > RATE_BYTES ? digest(key) : Arrays.copyOf(key, RATE_BYTES);
        byte[] ipadAndMsg = new byte[RATE_BYTES + message.length];
        byte[] opadAndInner = new byte[RATE_BYTES + OUTPUT_BYTES];
        for (int i = 0; i < RATE_BYTES; i++) {
            ipadAndMsg[i] = (byte) (k[i] ^ 0x36);
            opadAndInner[i] = (byte) (k[i] ^ 0x5c);
        }
        System.arraycopy(message, 0, ipadAndMsg, RATE_BYTES, message.length);
        byte[] inner = digest(ipadAndMsg);
        System.arraycopy(inner, 0, opadAndInner, RATE_BYTES, OUTPUT_BYTES);
        return digest(opadAndInner);
    }

    private static void absorbBlock(long[] state, byte[] buf, int offset, int rateBytes) {
        int lanes = rateBytes / 8;
        for (int i = 0; i < lanes; i++) {
            long lane = 0;
            int base = offset + i * 8;
            for (int b = 0; b < 8; b++) {
                lane |= ((long) (buf[base + b] & 0xFF)) << (8 * b);
            }
            state[i] ^= lane;
        }
    }

    private static void keccakF1600(long[] s) {
        long[] c = new long[5];
        long[] d = new long[5];
        long[] b = new long[25];

        for (int round = 0; round < 24; round++) {
            // Theta
            for (int x = 0; x < 5; x++) {
                c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
            }
            for (int x = 0; x < 5; x++) {
                d[x] = c[(x + 4) % 5] ^ Long.rotateLeft(c[(x + 1) % 5], 1);
            }
            for (int i = 0; i < 25; i++) {
                s[i] ^= d[i % 5];
            }
            // Rho and Pi
            for (int i = 0; i < 25; i++) {
                b[PI[i]] = Long.rotateLeft(s[i], RHO[i]);
            }
            // Chi
            for (int y = 0; y < 25; y += 5) {
                for (int x = 0; x < 5; x++) {
                    s[y + x] = b[y + x] ^ ((~b[y + ((x + 1) % 5)]) & b[y + ((x + 2) % 5)]);
                }
            }
            // Iota
            s[0] ^= RC[round];
        }
    }
}
