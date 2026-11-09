package eu.eparmak.aerohub;

import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

public class AeroTunnel implements Runnable {
    private static final String TAG = "AeroTunnel";

    private final VpnService vpnService;
    private final Profile profile;
    private final ParcelFileDescriptor vpnInterface;
    private final Listener listener;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicLong txBytes = new AtomicLong(0);
    private final AtomicLong rxBytes = new AtomicLong(0);
    private final AtomicLong txPackets = new AtomicLong(0);
    private final AtomicLong rxPackets = new AtomicLong(0);

    private DatagramSocket socket;
    private InetSocketAddress serverAddr;

    // Session keys & state
    private int localIndex;
    private int remoteIndex;
    private byte[] txKey;
    private byte[] txPrefix;
    private byte[] rxKey;
    private byte[] rxPrefix;
    private long txCounter = 0;
    private boolean serverCompression = false;

    public interface Listener {
        void onConnected(String endpoint, boolean compression);
        void onDisconnected();
        void onError(String message);
        void onStats(long txBytes, long rxBytes, long txPackets, long rxPackets);
        void onLog(String message);
    }

    private void log(String message) {
        Log.i(TAG, message);
        if (listener != null) {
            listener.onLog(message);
        }
    }

    public AeroTunnel(VpnService vpnService, Profile profile, ParcelFileDescriptor vpnInterface, Listener listener) {
        this.vpnService = vpnService;
        this.profile = profile;
        this.vpnInterface = vpnInterface;
        this.listener = listener;
    }

    public void stop() {
        running.set(false);
        if (socket != null && !socket.isClosed()) {
            try { socket.close(); } catch (Exception ignored) {}
        }
    }

    @Override
    public void run() {
        running.set(true);
        FileInputStream in = null;
        FileOutputStream out = null;

        try {
            // 1. Resolve Endpoint
            log("Resolving server endpoint " + profile.endpoint + "…");
            String[] parts = profile.endpoint.split(":");
            String host = parts[0];
            int port = (parts.length > 1) ? Integer.parseInt(parts[1]) : 53000;
            serverAddr = new InetSocketAddress(host, port);

            // 2. Open UDP socket and PROTECT it from the VPN
            log("Creating UDP socket bound to " + serverAddr + "…");
            socket = new DatagramSocket();
            if (!vpnService.protect(socket)) {
                throw new IllegalStateException("Failed to protect UDP tunnel socket from VPN loop");
            }
            socket.setSoTimeout(3000);

            // 3. Noise IKpsk2 Handshake
            log("Starting Noise IKpsk2 handshake (ChaCha20-Poly1305)…");
            performHandshake();

            log("Handshake successful! Tunnel active (LocalIndex=" + localIndex + ", RemoteIndex=" + remoteIndex + ")");
            if (listener != null) {
                listener.onConnected(profile.endpoint, profile.compression && serverCompression);
            }

            // 4. Start I/O loops
            in = new FileInputStream(vpnInterface.getFileDescriptor());
            out = new FileOutputStream(vpnInterface.getFileDescriptor());
            socket.setSoTimeout(25000); // 25s timeout for keepalive

            // Start UDP Receiver thread
            final FileOutputStream tunOut = out;
            Thread rxThread = new Thread(() -> receiveLoop(tunOut));
            rxThread.setName("AeroTUN-RX");
            rxThread.start();

            // Start Keepalive thread
            Thread keepaliveThread = new Thread(this::keepaliveLoop);
            keepaliveThread.setName("AeroTUN-Keepalive");
            keepaliveThread.start();

            // TX Loop: Read from TUN and send encrypted packets to UDP
            byte[] packetBuffer = new byte[profile.mtu + 100];
            while (running.get()) {
                int len = in.read(packetBuffer);
                if (len <= 0) break;

                sendDataPacket(packetBuffer, len);
            }

        } catch (Exception e) {
            String errStr = e.getClass().getSimpleName() + ": " + (e.getMessage() != null ? e.getMessage() : "unknown error");
            Log.e(TAG, "Tunnel execution error", e);
            log("❌ Tunnel error: " + errStr);
            if (listener != null && running.get()) {
                listener.onError(errStr);
            }
        } finally {
            running.set(false);
            if (socket != null) {
                try { socket.close(); } catch (Exception ignored) {}
            }
            try { if (in != null) in.close(); } catch (Exception ignored) {}
            try { if (out != null) out.close(); } catch (Exception ignored) {}
            if (listener != null) {
                listener.onDisconnected();
            }
        }
    }

    private void performHandshake() throws Exception {
        SecureRandom rng = new SecureRandom();
        localIndex = rng.nextInt(0x7FFFFFFE) + 1;

        byte[] sPriv = Crypto.decodeKey(profile.privateKey);
        byte[] sPub = Crypto.decodeKey(profile.peerPublicKey); // Remote server's static public key
        byte[] psk = Crypto.decodeKey(profile.psk);

        // Ephemeral key pair
        byte[] ePriv = new byte[32];
        rng.nextBytes(ePriv);
        byte[] base = new byte[32]; base[0] = 9;
        byte[] ePub = Crypto.x25519(ePriv, base);

        // Header: Magic (0xAE70), Ver=3, Kind=1 (Init), LocalIndex, Nonce
        byte[] header = new byte[16];
        header[0] = (byte) 0xAE; header[1] = 0x70;
        header[2] = 3; header[3] = 1; // secureInit
        ByteBuffer.wrap(header, 4, 4).order(ByteOrder.BIG_ENDIAN).putInt(localIndex);
        byte[] initNonce = new byte[8];
        rng.nextBytes(initNonce);
        System.arraycopy(initNonce, 0, header, 8, 8);

        // Noise IKpsk2 State:
        // Hash = SHA256("Noise_IKpsk2_25519_ChaChaPoly_SHA256")
        byte[] h = Crypto.sha256("Noise_IKpsk2_25519_ChaChaPoly_SHA256".getBytes());
        byte[] ck = Arrays.copyOf(h, 32);

        // Mix prologue: "AeroTUN-v3/Noise-IKpsk2/XChaCha-data-v1\0" + header
        byte[] prologueStr = "AeroTUN-v3/Noise-IKpsk2/XChaCha-data-v1\0".getBytes();
        ByteBuffer pb = ByteBuffer.allocate(prologueStr.length + header.length);
        pb.put(prologueStr).put(header);
        h = Crypto.sha256(h, pb.array());

        // Mix remote static public key
        h = Crypto.sha256(h, sPub);

        // -> e
        h = Crypto.sha256(h, ePub);

        // -> es: DH(e, s_remote)
        byte[] dh_es = Crypto.x25519(ePriv, sPub);
        byte[] k1 = Crypto.hkdf(dh_es, ck, null, 64);
        ck = Arrays.copyOfRange(k1, 0, 32);
        byte[] cipherKey1 = Arrays.copyOfRange(k1, 32, 64);

        // -> s: encrypt static public key
        byte[] myStaticPub = Crypto.x25519(sPriv, base);
        byte[] sEnc = Crypto.chacha20Poly1305Encrypt(cipherKey1, new byte[12], myStaticPub, h);
        h = Crypto.sha256(h, sEnc);

        // -> ss: DH(s, s_remote)
        byte[] dh_ss = Crypto.x25519(sPriv, sPub);
        byte[] k2 = Crypto.hkdf(dh_ss, ck, null, 64);
        ck = Arrays.copyOfRange(k2, 0, 32);
        byte[] cipherKey2 = Arrays.copyOfRange(k2, 32, 64);

        // -> psk: mixKeyAndHash
        byte[] k3 = Crypto.hkdf(psk, ck, null, 64);
        ck = Arrays.copyOfRange(k3, 0, 32);
        byte[] cipherKey3 = Arrays.copyOfRange(k3, 32, 64);

        // Metadata payload: index(4) + mtu(2) + compression(1) + pad(1)
        byte[] meta = new byte[8];
        ByteBuffer.wrap(meta).order(ByteOrder.BIG_ENDIAN).putInt(localIndex);
        ByteBuffer.wrap(meta, 4, 2).order(ByteOrder.BIG_ENDIAN).putShort((short) profile.mtu);
        if (profile.compression) meta[6] = 1;

        byte[] metaEnc = Crypto.chacha20Poly1305Encrypt(cipherKey3, new byte[12], meta, h);
        h = Crypto.sha256(h, metaEnc);

        // Build handshake packet: Header(16) + ePub(32) + sEnc(48) + metaEnc(24) + cookie(16) + MAC(16)
        byte[] cookie = new byte[16];
        ByteBuffer pktBuf = ByteBuffer.allocate(header.length + ePub.length + sEnc.length + metaEnc.length + cookie.length);
        pktBuf.put(header).put(ePub).put(sEnc).put(metaEnc).put(cookie);
        byte[] pktWithoutMac = pktBuf.array();

        byte[] macData = ByteBuffer.allocate(24 + pktWithoutMac.length)
                .put("AeroTUN-v3-handshake-MAC".getBytes())
                .put(pktWithoutMac).array();
        byte[] mac = Arrays.copyOf(Crypto.hmacSha256(psk, macData), 16);

        byte[] initPacket = ByteBuffer.allocate(pktWithoutMac.length + 16).put(pktWithoutMac).put(mac).array();

        // Send Handshake Initiation & wait for response
        DatagramPacket sendPkt = new DatagramPacket(initPacket, initPacket.length, serverAddr);
        byte[] respBuf = new byte[512];
        DatagramPacket respPkt = new DatagramPacket(respBuf, respBuf.length);

        int attempts = 0;
        while (attempts++ < 3) {
            log("Sending handshake attempt " + attempts + "/3 to " + serverAddr + "…");
            socket.send(sendPkt);
            try {
                socket.receive(respPkt);
                if (respPkt.getLength() >= 64) break;
            } catch (Exception e) {
                log("Attempt " + attempts + " timed out, retrying…");
                if (attempts >= 3) throw e;
            }
        }

        byte[] resp = Arrays.copyOf(respPkt.getData(), respPkt.getLength());
        log("Received server handshake response (" + resp.length + " bytes). Verifying HMAC-SHA256 MAC…");

        // Validate response MAC
        byte[] respBody = Arrays.copyOf(resp, resp.length - 16);
        byte[] respMac = Arrays.copyOfRange(resp, resp.length - 16, resp.length);
        byte[] expMac = Arrays.copyOf(Crypto.hmacSha256(psk, ByteBuffer.allocate(24 + respBody.length).put("AeroTUN-v3-handshake-MAC".getBytes()).put(respBody).array()), 16);
        if (!Arrays.equals(respMac, expMac)) {
            throw new SecurityException("Handshake response MAC mismatch");
        }

        // Parse Response: Header(16) + e_remote(32) + encrypted_meta(24)
        byte[] eRemote = Arrays.copyOfRange(resp, 16, 48);
        byte[] metaEncRemote = Arrays.copyOfRange(resp, 48, resp.length - 16);

        // <- e
        h = Crypto.sha256(h, eRemote);

        // <- ee: DH(e_remote, e)
        byte[] dh_ee = Crypto.x25519(ePriv, eRemote);
        byte[] k4 = Crypto.hkdf(dh_ee, ck, null, 64);
        ck = Arrays.copyOfRange(k4, 0, 32);

        // <- se: DH(s, e_remote)
        byte[] dh_se = Crypto.x25519(sPriv, eRemote);
        byte[] k5 = Crypto.hkdf(dh_se, ck, null, 64);
        ck = Arrays.copyOfRange(k5, 0, 32);

        // <- psk
        byte[] k6 = Crypto.hkdf(psk, ck, null, 64);
        ck = Arrays.copyOfRange(k6, 0, 32);
        byte[] respKey = Arrays.copyOfRange(k6, 32, 64);

        // Decrypt server metadata
        byte[] serverMeta = Crypto.chacha20Poly1305Decrypt(respKey, new byte[12], metaEncRemote, h);
        remoteIndex = ByteBuffer.wrap(serverMeta, 0, 4).order(ByteOrder.BIG_ENDIAN).getInt();
        serverCompression = (serverMeta[6] == 1);

        // Split keys: c1 (client TX), c2 (client RX)
        byte[] splitKeys = Crypto.hkdf(new byte[0], ck, null, 64);
        byte[] c1 = Arrays.copyOfRange(splitKeys, 0, 32);
        byte[] c2 = Arrays.copyOfRange(splitKeys, 32, 64);

        // Derive XChaCha20 data state:
        // HKDF(key, channelBinding = h, "AeroTUN-v3-XChaCha20-Poly1305-data") -> 48 bytes
        byte[] txMaterial = Crypto.hkdf(c1, h, "AeroTUN-v3-XChaCha20-Poly1305-data".getBytes(), 48);
        txKey = Arrays.copyOfRange(txMaterial, 0, 32);
        txPrefix = Arrays.copyOfRange(txMaterial, 32, 48);

        byte[] rxMaterial = Crypto.hkdf(c2, h, "AeroTUN-v3-XChaCha20-Poly1305-data".getBytes(), 48);
        rxKey = Arrays.copyOfRange(rxMaterial, 0, 32);
        rxPrefix = Arrays.copyOfRange(rxMaterial, 32, 48);
    }

    private void sendDataPacket(byte[] payload, int len) {
        try {
            long counter = ++txCounter;

            // XChaCha nonce: 16 bytes txPrefix + 8 bytes counter
            byte[] nonce = new byte[24];
            System.arraycopy(txPrefix, 0, nonce, 0, 16);
            ByteBuffer.wrap(nonce, 16, 8).order(ByteOrder.BIG_ENDIAN).putLong(counter);

            byte kind = 16; // secureRaw
            byte[] dataToEncrypt = Arrays.copyOf(payload, len);

            // 16-byte Header: Magic(2), Ver(1)=3, Kind(1), RemoteIndex(4), Counter(8)
            byte[] header = new byte[16];
            header[0] = (byte) 0xAE; header[1] = 0x70; header[2] = 3; header[3] = kind;
            ByteBuffer.wrap(header, 4, 4).order(ByteOrder.BIG_ENDIAN).putInt(remoteIndex);
            ByteBuffer.wrap(header, 8, 8).order(ByteOrder.BIG_ENDIAN).putLong(counter);

            byte[] ciphertext = Crypto.xchacha20Poly1305Encrypt(txKey, nonce, dataToEncrypt, header);

            byte[] wirePkt = new byte[16 + ciphertext.length];
            System.arraycopy(header, 0, wirePkt, 0, 16);
            System.arraycopy(ciphertext, 0, wirePkt, 16, ciphertext.length);

            DatagramPacket p = new DatagramPacket(wirePkt, wirePkt.length, serverAddr);
            socket.send(p);

            txBytes.addAndGet(len);
            txPackets.incrementAndGet();
            notifyStats();
        } catch (Exception e) {
            Log.e(TAG, "TX error", e);
        }
    }

    private void receiveLoop(FileOutputStream tunOut) {
        byte[] buf = new byte[65535];
        DatagramPacket p = new DatagramPacket(buf, buf.length);

        while (running.get()) {
            try {
                socket.receive(p);
                int wireLen = p.getLength();
                if (wireLen < 32) continue;

                byte[] data = p.getData();
                if ((data[0] & 0xFF) != 0xAE || (data[1] & 0xFF) != 0x70 || data[2] != 3) continue;

                byte kind = data[3];
                long counter = ByteBuffer.wrap(data, 8, 8).order(ByteOrder.BIG_ENDIAN).getLong();

                // Nonce: rxPrefix(16) + counter(8)
                byte[] nonce = new byte[24];
                System.arraycopy(rxPrefix, 0, nonce, 0, 16);
                ByteBuffer.wrap(nonce, 16, 8).order(ByteOrder.BIG_ENDIAN).putLong(counter);

                byte[] header = Arrays.copyOf(data, 16);
                byte[] ciphertext = Arrays.copyOfRange(data, 16, wireLen);

                byte[] decrypted = Crypto.xchacha20Poly1305Decrypt(rxKey, nonce, ciphertext, header);

                if (kind == 18) {
                    // Keepalive pong - ignore
                    continue;
                }

                if (kind == 17) {
                    // Decompress LZ4
                    byte[] decomp = new byte[profile.mtu + 100];
                    int decompLen = Crypto.lz4Decompress(decrypted, 0, decrypted.length, decomp, 0, decomp.length);
                    if (decompLen > 0) {
                        tunOut.write(decomp, 0, decompLen);
                        rxBytes.addAndGet(decompLen);
                    }
                } else {
                    tunOut.write(decrypted);
                    rxBytes.addAndGet(decrypted.length);
                }

                rxPackets.incrementAndGet();
                notifyStats();

            } catch (Exception e) {
                if (!running.get()) break;
            }
        }
    }

    private void keepaliveLoop() {
        while (running.get()) {
            try {
                Thread.sleep(25000);
                if (!running.get()) break;

                long counter = ++txCounter;
                byte[] nonce = new byte[24];
                System.arraycopy(txPrefix, 0, nonce, 0, 16);
                ByteBuffer.wrap(nonce, 16, 8).order(ByteOrder.BIG_ENDIAN).putLong(counter);

                byte[] header = new byte[16];
                header[0] = (byte) 0xAE; header[1] = 0x70; header[2] = 3; header[3] = 18; // secureKeepalive
                ByteBuffer.wrap(header, 4, 4).order(ByteOrder.BIG_ENDIAN).putInt(remoteIndex);
                ByteBuffer.wrap(header, 8, 8).order(ByteOrder.BIG_ENDIAN).putLong(counter);

                byte[] ciphertext = Crypto.xchacha20Poly1305Encrypt(txKey, nonce, new byte[0], header);
                byte[] wirePkt = new byte[16 + ciphertext.length];
                System.arraycopy(header, 0, wirePkt, 0, 16);
                System.arraycopy(ciphertext, 0, wirePkt, 16, ciphertext.length);

                socket.send(new DatagramPacket(wirePkt, wirePkt.length, serverAddr));
            } catch (Exception ignored) {}
        }
    }

    private void notifyStats() {
        if (listener != null && (txPackets.get() % 20 == 0)) {
            listener.onStats(txBytes.get(), rxBytes.get(), txPackets.get(), rxPackets.get());
        }
    }
}
