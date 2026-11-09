package eu.eparmak.aerohub;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.util.Arrays;

public class Crypto {
    private static final BigInteger P = BigInteger.valueOf(2).pow(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger A24 = BigInteger.valueOf(121665);
    private static final BigInteger POLY1305_P = BigInteger.ONE.shiftLeft(130).subtract(BigInteger.valueOf(5));

    public static byte[] decodeKey(String s) {
        if (s == null) return new byte[32];
        s = s.trim();
        // Hex
        if (s.length() == 64 && s.matches("^[0-9a-fA-F]+$")) {
            byte[] out = new byte[32];
            for (int i = 0; i < 32; i++) {
                out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
            }
            return out;
        }
        // Base64
        try {
            byte[] b = android.util.Base64.decode(s, android.util.Base64.DEFAULT);
            if (b.length == 32) return b;
        } catch (Exception ignored) {}
        return new byte[32];
    }

    private static BigInteger decodeU(byte[] u) {
        byte[] copy = new byte[32];
        for (int i = 0; i < 32; i++) copy[i] = u[31 - i];
        copy[0] &= 0x7F;
        return new BigInteger(1, copy);
    }

    private static byte[] encodeU(BigInteger u) {
        byte[] b = u.toByteArray();
        byte[] out = new byte[32];
        int len = Math.min(b.length, 32);
        for (int i = 0; i < len; i++) {
            out[i] = b[b.length - 1 - i];
        }
        return out;
    }

    public static byte[] x25519(byte[] scalar, byte[] u) {
        byte[] k = Arrays.copyOf(scalar, 32);
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;

        BigInteger x1 = decodeU(u);
        BigInteger x2 = BigInteger.ONE;
        BigInteger z2 = BigInteger.ZERO;
        BigInteger x3 = x1;
        BigInteger z3 = BigInteger.ONE;
        int swap = 0;

        for (int t = 254; t >= 0; t--) {
            int kt = (k[t / 8] >>> (t % 8)) & 1;
            swap ^= kt;
            if (swap == 1) {
                BigInteger tmp = x2; x2 = x3; x3 = tmp;
                tmp = z2; z2 = z3; z3 = tmp;
            }
            swap = kt;

            BigInteger A = x2.add(z2).mod(P);
            BigInteger AA = A.multiply(A).mod(P);
            BigInteger B = x2.subtract(z2).mod(P);
            BigInteger BB = B.multiply(B).mod(P);
            BigInteger E = AA.subtract(BB).mod(P);
            BigInteger C = x3.add(z3).mod(P);
            BigInteger D = x3.subtract(z3).mod(P);
            BigInteger DA = D.multiply(A).mod(P);
            BigInteger CB = C.multiply(B).mod(P);

            x3 = DA.add(CB).mod(P); x3 = x3.multiply(x3).mod(P);
            z3 = DA.subtract(CB).mod(P); z3 = z3.multiply(z3).mod(P); z3 = x1.multiply(z3).mod(P);
            x2 = AA.multiply(BB).mod(P);
            z2 = AA.add(A24.multiply(E)).mod(P); z2 = E.multiply(z2).mod(P);
        }
        if (swap == 1) {
            BigInteger tmp = x2; x2 = x3; x3 = tmp;
            tmp = z2; z2 = z3; z3 = tmp;
        }

        return encodeU(x2.multiply(z2.modInverse(P)).mod(P));
    }

    private static int rotl(int v, int c) {
        return (v << c) | (v >>> (32 - c));
    }

    private static void quarterRound(int[] s, int a, int b, int c, int d) {
        s[a] += s[b]; s[d] = rotl(s[d] ^ s[a], 16);
        s[c] += s[d]; s[b] = rotl(s[b] ^ s[c], 12);
        s[a] += s[b]; s[d] = rotl(s[d] ^ s[a], 8);
        s[c] += s[d]; s[b] = rotl(s[b] ^ s[c], 7);
    }

    public static byte[] hchacha20(byte[] key, byte[] nonce16) {
        int[] s = new int[16];
        s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
        ByteBuffer kb = ByteBuffer.wrap(key).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < 8; i++) s[4 + i] = kb.getInt();
        ByteBuffer nb = ByteBuffer.wrap(nonce16).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < 4; i++) s[12 + i] = nb.getInt();

        for (int i = 0; i < 10; i++) {
            quarterRound(s, 0, 4, 8, 12);
            quarterRound(s, 1, 5, 9, 13);
            quarterRound(s, 2, 6, 10, 14);
            quarterRound(s, 3, 7, 11, 15);
            quarterRound(s, 0, 5, 10, 15);
            quarterRound(s, 1, 6, 11, 12);
            quarterRound(s, 2, 7, 8, 13);
            quarterRound(s, 3, 4, 9, 14);
        }

        ByteBuffer out = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN);
        out.putInt(s[0]); out.putInt(s[1]); out.putInt(s[2]); out.putInt(s[3]);
        out.putInt(s[12]); out.putInt(s[13]); out.putInt(s[14]); out.putInt(s[15]);
        return out.array();
    }

    private static void chacha20Block(int[] key, int counter, int[] nonce, byte[] out) {
        int[] s = new int[16];
        s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
        System.arraycopy(key, 0, s, 4, 8);
        s[12] = counter;
        s[13] = nonce[0]; s[14] = nonce[1]; s[15] = nonce[2];

        int[] working = new int[16];
        System.arraycopy(s, 0, working, 0, 16);

        for (int i = 0; i < 10; i++) {
            quarterRound(working, 0, 4, 8, 12);
            quarterRound(working, 1, 5, 9, 13);
            quarterRound(working, 2, 6, 10, 14);
            quarterRound(working, 3, 7, 11, 15);
            quarterRound(working, 0, 5, 10, 15);
            quarterRound(working, 1, 6, 11, 12);
            quarterRound(working, 2, 7, 8, 13);
            quarterRound(working, 3, 4, 9, 14);
        }

        for (int i = 0; i < 16; i++) {
            int val = working[i] + s[i];
            out[i * 4] = (byte) val;
            out[i * 4 + 1] = (byte) (val >>> 8);
            out[i * 4 + 2] = (byte) (val >>> 16);
            out[i * 4 + 3] = (byte) (val >>> 24);
        }
    }

    private static byte[] chacha20Xor(int[] key, int[] nonce, int initialCounter, byte[] src) {
        byte[] dst = new byte[src.length];
        byte[] block = new byte[64];
        int numBlocks = (src.length + 63) / 64;

        for (int b = 0; b < numBlocks; b++) {
            chacha20Block(key, initialCounter + b, nonce, block);
            int offset = b * 64;
            int len = Math.min(64, src.length - offset);
            for (int i = 0; i < len; i++) {
                dst[offset + i] = (byte) (src[offset + i] ^ block[i]);
            }
        }
        return dst;
    }

    private static byte[] poly1305Mac(byte[] msg, byte[] polyKey) {
        byte[] rBytes = Arrays.copyOfRange(polyKey, 0, 16);
        rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15;
        rBytes[4] &= (byte) 252; rBytes[8] &= (byte) 252; rBytes[12] &= (byte) 252;

        BigInteger r = toBigIntLittleEndian(rBytes);
        BigInteger s = toBigIntLittleEndian(Arrays.copyOfRange(polyKey, 16, 32));
        BigInteger a = BigInteger.ZERO;

        for (int offset = 0; offset < msg.length; offset += 16) {
            int chunkLen = Math.min(16, msg.length - offset);
            byte[] chunk = new byte[chunkLen + 1];
            System.arraycopy(msg, offset, chunk, 0, chunkLen);
            chunk[chunkLen] = 1;

            BigInteger n = toBigIntLittleEndian(chunk);
            a = a.add(n).multiply(r).mod(POLY1305_P);
        }

        BigInteger tagInt = a.add(s).mod(BigInteger.ONE.shiftLeft(128));
        return fromBigIntLittleEndian(tagInt, 16);
    }

    private static BigInteger toBigIntLittleEndian(byte[] b) {
        byte[] rev = new byte[b.length];
        for (int i = 0; i < b.length; i++) rev[i] = b[b.length - 1 - i];
        return new BigInteger(1, rev);
    }

    private static byte[] fromBigIntLittleEndian(BigInteger n, int len) {
        byte[] raw = n.toByteArray();
        byte[] out = new byte[len];
        for (int i = 0; i < raw.length && i < len; i++) {
            out[i] = raw[raw.length - 1 - i];
        }
        return out;
    }

    public static byte[] chacha20Poly1305Encrypt(byte[] keyBytes, byte[] nonce12, byte[] plaintext, byte[] ad) {
        int[] key = new int[8];
        ByteBuffer.wrap(keyBytes).order(ByteOrder.LITTLE_ENDIAN).asIntBuffer().get(key);
        int[] nonce = new int[3];
        ByteBuffer.wrap(nonce12).order(ByteOrder.LITTLE_ENDIAN).asIntBuffer().get(nonce);

        byte[] block0 = new byte[64];
        chacha20Block(key, 0, nonce, block0);
        byte[] polyKey = Arrays.copyOfRange(block0, 0, 32);

        byte[] ciphertext = chacha20Xor(key, nonce, 1, plaintext);

        if (ad == null) ad = new byte[0];
        int adPad = (ad.length % 16 == 0) ? 0 : 16 - (ad.length % 16);
        int ctPad = (ciphertext.length % 16 == 0) ? 0 : 16 - (ciphertext.length % 16);

        ByteBuffer macBuf = ByteBuffer.allocate(ad.length + adPad + ciphertext.length + ctPad + 16);
        macBuf.order(ByteOrder.LITTLE_ENDIAN);
        macBuf.put(ad);
        if (adPad > 0) macBuf.put(new byte[adPad]);
        macBuf.put(ciphertext);
        if (ctPad > 0) macBuf.put(new byte[ctPad]);
        macBuf.putLong((long) ad.length);
        macBuf.putLong((long) ciphertext.length);

        byte[] tag = poly1305Mac(macBuf.array(), polyKey);

        byte[] out = new byte[ciphertext.length + 16];
        System.arraycopy(ciphertext, 0, out, 0, ciphertext.length);
        System.arraycopy(tag, 0, out, ciphertext.length, 16);
        return out;
    }

    public static byte[] chacha20Poly1305Decrypt(byte[] keyBytes, byte[] nonce12, byte[] ciphertextAndTag, byte[] ad) throws Exception {
        if (ciphertextAndTag == null || ciphertextAndTag.length < 16) {
            throw new IllegalArgumentException("Ciphertext too short (missing 16-byte tag)");
        }
        int[] key = new int[8];
        ByteBuffer.wrap(keyBytes).order(ByteOrder.LITTLE_ENDIAN).asIntBuffer().get(key);
        int[] nonce = new int[3];
        ByteBuffer.wrap(nonce12).order(ByteOrder.LITTLE_ENDIAN).asIntBuffer().get(nonce);

        int ctLen = ciphertextAndTag.length - 16;
        byte[] ciphertext = Arrays.copyOfRange(ciphertextAndTag, 0, ctLen);
        byte[] expectedTag = Arrays.copyOfRange(ciphertextAndTag, ctLen, ciphertextAndTag.length);

        byte[] block0 = new byte[64];
        chacha20Block(key, 0, nonce, block0);
        byte[] polyKey = Arrays.copyOfRange(block0, 0, 32);

        if (ad == null) ad = new byte[0];
        int adPad = (ad.length % 16 == 0) ? 0 : 16 - (ad.length % 16);
        int ctPad = (ciphertext.length % 16 == 0) ? 0 : 16 - (ciphertext.length % 16);

        ByteBuffer macBuf = ByteBuffer.allocate(ad.length + adPad + ciphertext.length + ctPad + 16);
        macBuf.order(ByteOrder.LITTLE_ENDIAN);
        macBuf.put(ad);
        if (adPad > 0) macBuf.put(new byte[adPad]);
        macBuf.put(ciphertext);
        if (ctPad > 0) macBuf.put(new byte[ctPad]);
        macBuf.putLong((long) ad.length);
        macBuf.putLong((long) ciphertext.length);

        byte[] calculatedTag = poly1305Mac(macBuf.array(), polyKey);

        int diff = 0;
        for (int i = 0; i < 16; i++) {
            diff |= (calculatedTag[i] ^ expectedTag[i]);
        }
        if (diff != 0) {
            throw new SecurityException("ChaCha20-Poly1305 authentication tag mismatch");
        }

        return chacha20Xor(key, nonce, 1, ciphertext);
    }

    public static byte[] xchacha20Poly1305Encrypt(byte[] key, byte[] nonce24, byte[] plaintext, byte[] ad) throws Exception {
        byte[] subkey = hchacha20(key, Arrays.copyOfRange(nonce24, 0, 16));
        byte[] subnonce = new byte[12];
        System.arraycopy(nonce24, 16, subnonce, 4, 8);
        return chacha20Poly1305Encrypt(subkey, subnonce, plaintext, ad);
    }

    public static byte[] xchacha20Poly1305Decrypt(byte[] key, byte[] nonce24, byte[] ciphertext, byte[] ad) throws Exception {
        byte[] subkey = hchacha20(key, Arrays.copyOfRange(nonce24, 0, 16));
        byte[] subnonce = new byte[12];
        System.arraycopy(nonce24, 16, subnonce, 4, 8);
        return chacha20Poly1305Decrypt(subkey, subnonce, ciphertext, ad);
    }

    public static byte[] hmacSha256(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static byte[] sha256(byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (byte[] p : parts) if (p != null) md.update(p);
            return md.digest();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static byte[] mixHash(byte[] h, byte[] data) {
        return sha256(h, data);
    }

    public static byte[][] mixKey(byte[] ck, byte[] data) {
        byte[] tempKey = hmacSha256(ck, data);
        byte[] out1 = hmacSha256(tempKey, new byte[]{ 0x01 });
        byte[] b2 = ByteBuffer.allocate(out1.length + 1).put(out1).put((byte) 0x02).array();
        byte[] out2 = hmacSha256(tempKey, b2);
        return new byte[][]{ out1, out2 };
    }

    public static byte[][] mixKeyAndHash(byte[] ck, byte[] h, byte[] data) {
        byte[] tempKey = hmacSha256(ck, data);
        byte[] out1 = hmacSha256(tempKey, new byte[]{ 0x01 });
        byte[] b2 = ByteBuffer.allocate(out1.length + 1).put(out1).put((byte) 0x02).array();
        byte[] out2 = hmacSha256(tempKey, b2);
        byte[] b3 = ByteBuffer.allocate(out2.length + 1).put(out2).put((byte) 0x03).array();
        byte[] out3 = hmacSha256(tempKey, b3);
        byte[] newH = mixHash(h, out2);
        return new byte[][]{ out1, newH, out3 };
    }

    public static byte[][] split(byte[] ck) {
        byte[] tempKey = hmacSha256(ck, new byte[0]);
        byte[] c1 = hmacSha256(tempKey, new byte[]{ 0x01 });
        byte[] b2 = ByteBuffer.allocate(c1.length + 1).put(c1).put((byte) 0x02).array();
        byte[] c2 = hmacSha256(tempKey, b2);
        return new byte[][]{ c1, c2 };
    }

    public static byte[] hkdf(byte[] ikm, byte[] salt, byte[] info, int len) {
        if (salt == null || salt.length == 0) salt = new byte[32];
        byte[] prk = hmacSha256(salt, ikm);
        byte[] t = new byte[0];
        byte[] okm = new byte[len];
        int pos = 0;
        int counter = 1;
        while (pos < len) {
            ByteBuffer buf = ByteBuffer.allocate(t.length + (info != null ? info.length : 0) + 1);
            buf.put(t);
            if (info != null) buf.put(info);
            buf.put((byte) counter++);
            t = hmacSha256(prk, buf.array());
            int toCopy = Math.min(t.length, len - pos);
            System.arraycopy(t, 0, okm, pos, toCopy);
            pos += toCopy;
        }
        return okm;
    }

    // LZ4 Block Decompressor
    public static int lz4Decompress(byte[] src, int srcOffset, int srcLen, byte[] dst, int dstOffset, int maxDstLen) {
        int s = srcOffset, sEnd = srcOffset + srcLen;
        int d = dstOffset, dEnd = dstOffset + maxDstLen;

        while (s < sEnd) {
            int token = src[s++] & 0xFF;
            int litLen = token >>> 4;
            if (litLen == 15) {
                int b;
                while ((b = (src[s++] & 0xFF)) == 255) litLen += 255;
                litLen += b;
            }
            if (s + litLen > sEnd || d + litLen > dEnd) return -1;
            System.arraycopy(src, s, dst, d, litLen);
            s += litLen;
            d += litLen;

            if (s >= sEnd) break;

            int offset = (src[s++] & 0xFF) | ((src[s++] & 0xFF) << 8);
            if (offset == 0 || offset > (d - dstOffset)) return -1;

            int matchLen = (token & 0x0F) + 4;
            if (matchLen == 19) {
                int b;
                while ((b = (src[s++] & 0xFF)) == 255) matchLen += 255;
                matchLen += b;
            }
            if (d + matchLen > dEnd) return -1;

            int matchSrc = d - offset;
            for (int i = 0; i < matchLen; i++) {
                dst[d++] = dst[matchSrc++];
            }
        }
        return d - dstOffset;
    }
}
