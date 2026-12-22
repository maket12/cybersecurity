package ru.cybersecurity.sptpclient.security;

import java.security.SecureRandom;
import java.util.Arrays;

/**
 * GOST R 34.12-2015 (Kuznyechik) block cipher and CTR payload protection.
 * Matches tasks/task_2/src/kuznyechik.py and CryptoEngine.encrypt_payload:
 * payload = [8-byte random nonce] || [ciphertext],
 * keystream block i = E_K(nonce || BE64(i)).
 */
public final class Kuznyechik {

    private static final int[] PI = {
            252, 238, 221, 17, 207, 110, 49, 22, 251, 196, 250, 218, 35, 197, 4, 77,
            233, 119, 240, 219, 147, 46, 153, 186, 23, 54, 241, 187, 20, 205, 95, 193,
            249, 24, 101, 90, 226, 92, 239, 33, 129, 28, 60, 66, 139, 1, 142, 79,
            5, 132, 2, 174, 227, 106, 143, 160, 6, 11, 237, 152, 127, 212, 211, 31,
            235, 52, 44, 81, 234, 200, 72, 171, 242, 42, 104, 162, 253, 58, 206, 204,
            181, 112, 14, 86, 8, 12, 118, 18, 191, 114, 19, 71, 156, 183, 93, 135,
            21, 161, 150, 41, 16, 123, 154, 199, 243, 145, 120, 111, 157, 158, 178, 177,
            50, 117, 25, 61, 255, 53, 138, 126, 109, 84, 198, 128, 195, 189, 13, 87,
            223, 245, 36, 169, 62, 168, 67, 201, 215, 121, 214, 246, 124, 34, 185, 3,
            224, 15, 236, 222, 122, 148, 176, 188, 220, 232, 40, 80, 78, 51, 10, 74,
            167, 151, 96, 115, 30, 0, 98, 68, 26, 184, 56, 130, 100, 159, 38, 65,
            173, 69, 70, 146, 39, 94, 85, 47, 140, 163, 165, 125, 105, 213, 149, 59,
            7, 88, 179, 64, 134, 172, 29, 247, 48, 55, 107, 228, 136, 217, 231, 137,
            225, 27, 131, 73, 76, 63, 248, 254, 141, 83, 170, 144, 202, 216, 133, 97,
            32, 113, 103, 164, 45, 43, 9, 91, 203, 155, 37, 208, 190, 229, 108, 82,
            89, 166, 116, 210, 230, 244, 180, 192, 209, 102, 175, 194, 57, 75, 99, 182,
    };

    private static final int[] C_VEC = {148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1};

    private final int[][] roundKeys;

    public Kuznyechik(byte[] masterKey) {
        if (masterKey == null || masterKey.length != 32) {
            throw new IllegalArgumentException("Kuznyechik key must be 32 bytes");
        }
        roundKeys = expandKeys(masterKey);
    }

    public byte[] encryptPayload(byte[] plaintext) {
        byte[] nonce = new byte[8];
        new SecureRandom().nextBytes(nonce);
        byte[] body = ctr(nonce, plaintext);
        byte[] out = new byte[8 + body.length];
        System.arraycopy(nonce, 0, out, 0, 8);
        System.arraycopy(body, 0, out, 8, body.length);
        return out;
    }

    public byte[] decryptPayload(byte[] payloadWithNonce) {
        if (payloadWithNonce.length < 8) {
            throw new IllegalArgumentException("Ciphertext too short");
        }
        return ctr(Arrays.copyOfRange(payloadWithNonce, 0, 8), Arrays.copyOfRange(payloadWithNonce, 8, payloadWithNonce.length));
    }

    private byte[] ctr(byte[] nonce, byte[] input) {
        byte[] out = new byte[input.length];
        byte[] block = new byte[16];
        System.arraycopy(nonce, 0, block, 0, 8);
        for (int i = 0, off = 0; off < input.length; i++, off += 16) {
            putLongBE(block, 8, i);
            byte[] ks = encryptBlock(block);
            int n = Math.min(16, input.length - off);
            for (int j = 0; j < n; j++) {
                out[off + j] = (byte) (input[off + j] ^ ks[j]);
            }
        }
        return out;
    }

    private static void putLongBE(byte[] dst, int offset, long value) {
        for (int i = 0; i < 8; i++) {
            dst[offset + i] = (byte) ((value >>> (56 - 8 * i)) & 0xFF);
        }
    }

    public byte[] encryptBlock(byte[] block) {
        int[] s = new int[16];
        for (int i = 0; i < 16; i++) s[i] = block[i] & 0xFF;
        for (int i = 0; i < 9; i++) {
            int[] t = xor(s, roundKeys[i]);
            t = sBox(t);
            s = lTransform(t);
        }
        s = xor(s, roundKeys[9]);
        byte[] out = new byte[16];
        for (int i = 0; i < 16; i++) out[i] = (byte) s[i];
        return out;
    }

    private static int gfMul(int a, int b) {
        int p = 0;
        for (int i = 0; i < 8; i++) {
            if ((b & 1) != 0) p ^= a;
            int hi = a & 0x80;
            a = (a << 1) & 0xFF;
            if (hi != 0) a ^= 0xC3;
            b >>= 1;
        }
        return p;
    }

    private static int lFunc(int[] s) {
        int val = 0;
        for (int i = 0; i < 16; i++) val ^= gfMul(C_VEC[i], s[i]);
        return val;
    }

    private static int[] rTransform(int[] s) {
        int[] out = new int[16];
        out[0] = lFunc(s);
        System.arraycopy(s, 0, out, 1, 15);
        return out;
    }

    private static int[] lTransform(int[] s) {
        int[] cur = s.clone();
        for (int i = 0; i < 16; i++) cur = rTransform(cur);
        return cur;
    }

    private static int[] sBox(int[] s) {
        int[] out = new int[s.length];
        for (int i = 0; i < s.length; i++) out[i] = PI[s[i]];
        return out;
    }

    private static int[] xor(int[] a, int[] b) {
        int[] out = new int[a.length];
        for (int i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
        return out;
    }

    private static int[][] expandKeys(byte[] masterKey) {
        int[] k1 = new int[16];
        int[] k2 = new int[16];
        for (int i = 0; i < 16; i++) {
            k1[i] = masterKey[i] & 0xFF;
            k2[i] = masterKey[i + 16] & 0xFF;
        }
        int[][] keys = new int[10][];
        keys[0] = k1;
        keys[1] = k2;
        int[][] consts = new int[32][];
        for (int i = 1; i <= 32; i++) {
            int[] v = new int[16];
            v[15] = i;
            consts[i - 1] = lTransform(v);
        }
        int[] a = k1, b = k2;
        for (int j = 0; j < 4; j++) {
            for (int k = 0; k < 8; k++) {
                int[] transformed = lTransform(sBox(xor(a, consts[8 * j + k])));
                int[] nextA = xor(transformed, b);
                b = a;
                a = nextA;
            }
            keys[2 + 2 * j] = a;
            keys[3 + 2 * j] = b;
        }
        return keys;
    }
}
