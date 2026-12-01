package eu.eparmak.aerohub;

import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

public class AeroTunnel implements Runnable {
    private static final String TAG = "AeroTunnel";
    private static final long KEEPALIVE_INTERVAL_MS = 15_000L;
    private static final long DEAD_PEER_TIMEOUT_MS = 50_000L;

    private final VpnService vpnService;
    private final Profile profile;
    private final ParcelFileDescriptor vpnInterface;
    private final Listener listener;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean sessionActive = new AtomicBoolean(false);
    private final AtomicLong txBytes = new AtomicLong(0);
    private final AtomicLong rxBytes = new AtomicLong(0);
    private final AtomicLong txPackets = new AtomicLong(0);
    private final AtomicLong rxPackets = new AtomicLong(0);

    private volatile DatagramSocket socket;
    private volatile InetSocketAddress serverAddr;
    private volatile long lastRxMillis = 0L;

    // Session keys & state
    private int localIndex;
    private int remoteIndex;
    private byte[] txKey;
    private byte[] txPrefix;
    private byte[] rxKey;
    private byte[] rxPrefix;
    private final AtomicLong txCounter = new AtomicLong(0);
    private boolean serverCompression = false;

    public interface Listener {
        void onConnected(String endpoint, boolean compression);
        void onReconnecting(String endpoint);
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
        sessionActive.set(false);
        DatagramSocket s = socket;
        if (s != null && !s.isClosed()) {
            try { s.close(); } catch (Exception ignored) {}
        }
    }

    @Override
    public void run() {
        running.set(true);
        FileInputStream in = null;
        FileOutputStream out = null;

        try {
            in = new FileInputStream(vpnInterface.getFileDescriptor());
            out = new FileOutputStream(vpnInterface.getFileDescriptor());
            final FileInputStream tunIn = in;
            final FileOutputStream tunOut = out;

            // Dedicated TX thread lives for the lifetime of the TUN fd
            Thread txThread = new Thread(() -> {
                byte[] packetBuffer = new byte[profile.mtu + 100];
                log("AeroTUN TUN TX reader started.");
                while (running.get()) {
                    int len;
                    try {
                        len = tunIn.read(packetBuffer);
                    } catch (Exception e) {
                        if (!running.get()) break;
                        log("TUN read exception: " + e.getMessage());
                        running.set(false);
                        sessionActive.set(false);
                        break;
                    }
                    if (len < 0) {
                        log("TUN interface reached EOF (len=" + len + ")");
                        running.set(false);
                        sessionActive.set(false);
                        break;
                    }
                    if (len > 0 && sessionActive.get()) {
                        sendDataPacket(packetBuffer, len);
                    }
                }
            });
            txThread.setName("AeroTUN-TX");
            txThread.start();

            long backoffMs = 2000L;

            while (running.get()) {
                DatagramSocket sessSocket = null;
                try {
                    // 1. Resolve Endpoint
                    log("Resolving server endpoint " + profile.endpoint + "…");
                    String[] parts = profile.endpoint.split(":");
                    String host = parts[0];
                    int port = (parts.length > 1) ? Integer.parseInt(parts[1]) : 53000;
                    serverAddr = new InetSocketAddress(host, port);

                    // 2. Open fresh UDP socket and PROTECT it from the VPN
                    sessSocket = new DatagramSocket();
                    socket = sessSocket;
                    if (!vpnService.protect(sessSocket)) {
                        throw new IllegalStateException("Failed to protect UDP tunnel socket from VPN loop");
                    }
                    sessSocket.setSoTimeout(3000);

                    // 3. Noise IKpsk2 Handshake
                    log("Starting Noise IKpsk2 handshake (ChaCha20-Poly1305)…");
                    performHandshake();

                    backoffMs = 2000L;
                    lastRxMillis = System.currentTimeMillis();
                    sessionActive.set(true);
                    sessSocket.setSoTimeout(10000);

                    log("Handshake successful! Tunnel active (LocalIndex=" + localIndex + ", RemoteIndex=" + remoteIndex + ")");
                    if (listener != null) {
                        listener.onConnected(profile.endpoint, profile.compression && serverCompression);
                    }

                    final DatagramSocket activeSocket = sessSocket;
                    Thread rxThread = new Thread(() -> receiveLoop(tunOut, activeSocket));
                    rxThread.setName("AeroTUN-RX");
                    rxThread.start();

                    // Run keepalive & dead-peer monitor on current loop thread
                    keepaliveLoop(activeSocket);

                    sessionActive.set(false);
                    try { activeSocket.close(); } catch (Exception ignored) {}
                    try { rxThread.join(1500); } catch (InterruptedException ignored) {}

                } catch (Exception e) {
                    sessionActive.set(false);
                    if (sessSocket != null) {
                        try { sessSocket.close(); } catch (Exception ignored) {}
                    }
                    String errStr = e.getClass().getSimpleName() + ": " + (e.getMessage() != null ? e.getMessage() : "unknown error");
                    Log.w(TAG, "Tunnel session ended: " + errStr);
                    log("⚠ Connection lost: " + errStr);
                }

                if (!running.get()) break;

                if (listener != null) {
                    listener.onReconnecting(profile.endpoint);
                }
                log("Reconnecting in " + (backoffMs / 1000) + "s…");
                long slept = 0;
                while (running.get() && slept < backoffMs) {
                    try { Thread.sleep(500); } catch (InterruptedException ignored) { break; }
                    slept += 500;
                }
                backoffMs = Math.min(backoffMs * 2, 15000L);
            }

        } catch (Exception e) {
            String errStr = e.getClass().getSimpleName() + ": " + (e.getMessage() != null ? e.getMessage() : "unknown error");
            Log.e(TAG, "Tunnel fatal error", e);
            log("❌ Tunnel error: " + errStr);
            if (listener != null && running.get()) {
                listener.onError(errStr);
            }
        } finally {
            boolean wasRunning = running.getAndSet(false);
            sessionActive.set(false);
            log("Tunnel worker finished (wasRunning=" + wasRunning + ")");
            DatagramSocket s = socket;
            if (s != null) {
                try { s.close(); } catch (Exception ignored) {}
            }
            try { if (in != null) in.close(); } catch (Exception ignored) {}
            try { if (out != null) out.close(); } catch (Exception ignored) {}
            if (listener != null && wasRunning) {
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
        h = Crypto.mixHash(h, pb.array());

        // ResponderPreMessages: mix remote static public key
        h = Crypto.mixHash(h, sPub);

        // Msg 1 (Initiator write): e, es, s, ss
        // -> e
        h = Crypto.mixHash(h, ePub);
        byte[][] mk_e = Crypto.mixKey(ck, ePub);
        ck = mk_e[0];

        // -> es: DH(e, s_remote)
        byte[] dh_es = Crypto.x25519(ePriv, sPub);
        byte[][] mk_es = Crypto.mixKey(ck, dh_es);
        ck = mk_es[0];
        byte[] cipherKey1 = mk_es[1];

        // -> s: encrypt static public key
        byte[] myStaticPub = Crypto.x25519(sPriv, base);
        byte[] sEnc = Crypto.chacha20Poly1305Encrypt(cipherKey1, new byte[12], myStaticPub, h);
        h = Crypto.mixHash(h, sEnc);

        // -> ss: DH(s, s_remote)
        byte[] dh_ss = Crypto.x25519(sPriv, sPub);
        byte[][] mk_ss = Crypto.mixKey(ck, dh_ss);
        ck = mk_ss[0];
        byte[] cipherKey2 = mk_ss[1];

        // Metadata payload: index(4) + mtu(2) + compression(1) + pad(1)
        byte[] meta = new byte[8];
        ByteBuffer.wrap(meta).order(ByteOrder.BIG_ENDIAN).putInt(localIndex);
        ByteBuffer.wrap(meta, 4, 2).order(ByteOrder.BIG_ENDIAN).putShort((short) profile.mtu);
        if (profile.compression) meta[6] = 1;

        byte[] metaEnc = Crypto.chacha20Poly1305Encrypt(cipherKey2, new byte[12], meta, h);
        h = Crypto.mixHash(h, metaEnc);

        // Build handshake initiation packet: Header(16) + ePub(32) + sEnc(48) + metaEnc(24) + cookie(16) + MAC(16)
        byte[] cookie = new byte[16];
        ByteBuffer pktBuf = ByteBuffer.allocate(header.length + ePub.length + sEnc.length + metaEnc.length + cookie.length);
        pktBuf.put(header).put(ePub).put(sEnc).put(metaEnc).put(cookie);
        byte[] pktWithoutMac = pktBuf.array();

        byte[] macData = ByteBuffer.allocate(24 + pktWithoutMac.length)
                .put("AeroTUN-v3-handshake-MAC".getBytes())
                .put(pktWithoutMac).array();
        byte[] mac = Arrays.copyOf(Crypto.hmacSha256(psk, macData), 16);

        byte[] initPacket = ByteBuffer.allocate(pktWithoutMac.length + 16).put(pktWithoutMac).put(mac).array();

        // Send Handshake Initiation & handle cookie challenge / response
        DatagramPacket sendPkt = new DatagramPacket(initPacket, initPacket.length, serverAddr);
        byte[] respBuf = new byte[512];
        DatagramPacket respPkt = new DatagramPacket(respBuf, respBuf.length);

        byte[] resp = null;
        for (int attempt = 1; attempt <= 5; attempt++) {
            log("Sending handshake attempt " + attempt + "/5 to " + serverAddr + "…");
            socket.send(sendPkt);

            try {
                while (true) {
                    socket.receive(respPkt);
                    if (respPkt.getLength() < 32) continue;

                    byte[] candidate = Arrays.copyOf(respPkt.getData(), respPkt.getLength());

                    // Validate HMAC-SHA256 MAC
                    byte[] candBody = Arrays.copyOf(candidate, candidate.length - 16);
                    byte[] candMac = Arrays.copyOfRange(candidate, candidate.length - 16, candidate.length);
                    byte[] candMacData = ByteBuffer.allocate(24 + candBody.length)
                            .put("AeroTUN-v3-handshake-MAC".getBytes())
                            .put(candBody).array();
                    byte[] expMac = Arrays.copyOf(Crypto.hmacSha256(psk, candMacData), 16);
                    if (!Arrays.equals(candMac, expMac)) {
                        log("Received packet with invalid MAC, ignoring…");
                        continue;
                    }

                    int magic = ByteBuffer.wrap(candidate, 0, 2).order(ByteOrder.BIG_ENDIAN).getShort() & 0xFFFF;
                    if (magic != 0xAE70 || candidate[2] != 3) {
                        log("Received non-AeroTUN packet, ignoring…");
                        continue;
                    }

                    byte kind = candidate[3];
                    if (kind == 3) { // secureCookie challenge (48 bytes)
                        log("Received address cookie challenge (48 bytes) from server. Applying cookie…");
                        if (candidate.length == 48) {
                            byte[] cookieVal = Arrays.copyOfRange(candidate, 16, 32);
                            System.arraycopy(cookieVal, 0, initPacket, initPacket.length - 32, 16);
                            byte[] newMacData = ByteBuffer.allocate(24 + initPacket.length - 16)
                                    .put("AeroTUN-v3-handshake-MAC".getBytes())
                                    .put(initPacket, 0, initPacket.length - 16).array();
                            byte[] newMac = Arrays.copyOf(Crypto.hmacSha256(psk, newMacData), 16);
                            System.arraycopy(newMac, 0, initPacket, initPacket.length - 16, 16);
                            sendPkt.setData(initPacket);
                            sendPkt.setLength(initPacket.length);

                            log("Re-sending handshake initiation with verified cookie…");
                            socket.send(sendPkt);
                            continue; // Wait for the actual secureResponse in this receive loop
                        }
                    } else if (kind == 2) { // secureResponse (88 bytes)
                        log("Received server handshake response (" + candidate.length + " bytes). Verifying…");
                        resp = candidate;
                        break;
                    }
                }
            } catch (SocketTimeoutException e) {
                log("Handshake attempt " + attempt + " timed out, retrying…");
            } catch (Exception e) {
                log("Handshake receive error: " + e.getMessage());
            }

            if (resp != null) break;
        }

        if (resp == null) {
            throw new IOException("Failed to establish handshake after 5 attempts (server unreachable or unresponsive)");
        }

        // Parse Response: Header(16) + e_remote(32) + encrypted_meta(24) + MAC(16)
        byte[] eRemote = Arrays.copyOfRange(resp, 16, 48);
        byte[] metaEncRemote = Arrays.copyOfRange(resp, 48, resp.length - 16);

        // Msg 2 (Responder write / Initiator read): e, ee, se, psk
        // <- e
        h = Crypto.mixHash(h, eRemote);
        byte[][] mk_eRemote = Crypto.mixKey(ck, eRemote);
        ck = mk_eRemote[0];

        // <- ee: DH(e, e_remote)
        byte[] dh_ee = Crypto.x25519(ePriv, eRemote);
        byte[][] mk_ee = Crypto.mixKey(ck, dh_ee);
        ck = mk_ee[0];

        // <- se: DH(s, e_remote)
        byte[] dh_se = Crypto.x25519(sPriv, eRemote);
        byte[][] mk_se = Crypto.mixKey(ck, dh_se);
        ck = mk_se[0];

        // <- psk: MixKeyAndHash(psk)
        byte[][] mkh_psk = Crypto.mixKeyAndHash(ck, h, psk);
        ck = mkh_psk[0];
        h = mkh_psk[1];
        byte[] respKey = mkh_psk[2];

        // Decrypt server metadata
        byte[] serverMeta = Crypto.chacha20Poly1305Decrypt(respKey, new byte[12], metaEncRemote, h);
        remoteIndex = ByteBuffer.wrap(serverMeta, 0, 4).order(ByteOrder.BIG_ENDIAN).getInt();
        serverCompression = (serverMeta[6] == 1);
        log("Server metadata decrypted: remoteIndex=" + remoteIndex + ", serverCompression=" + serverCompression);

        // Channel binding: mix server metadata ciphertext into h
        h = Crypto.mixHash(h, metaEncRemote);

        // Split keys: c1 (client TX), c2 (client RX)
        byte[][] splitKeys = Crypto.split(ck);
        byte[] c1 = splitKeys[0];
        byte[] c2 = splitKeys[1];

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
            long counter = txCounter.incrementAndGet();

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

    private void receiveLoop(FileOutputStream tunOut, DatagramSocket sessSocket) {
        byte[] buf = new byte[65535];
        DatagramPacket p = new DatagramPacket(buf, buf.length);

        while (running.get() && sessionActive.get() && !sessSocket.isClosed()) {
            try {
                sessSocket.receive(p);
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
                lastRxMillis = System.currentTimeMillis();

                if (kind == 18) {
                    // Keepalive pong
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

            } catch (SocketTimeoutException ste) {
                if (!running.get() || !sessionActive.get()) break;
                if (System.currentTimeMillis() - lastRxMillis > DEAD_PEER_TIMEOUT_MS) {
                    log("⚠ RX idle timeout (" + (DEAD_PEER_TIMEOUT_MS / 1000) + "s) — triggering reconnect.");
                    sessionActive.set(false);
                    break;
                }
            } catch (Exception e) {
                if (!running.get() || !sessionActive.get() || sessSocket.isClosed()) break;
                log("⚠ RX socket error: " + e.getMessage());
                sessionActive.set(false);
                break;
            }
        }
    }

    private void keepaliveLoop(DatagramSocket sessSocket) {
        while (running.get() && sessionActive.get() && !sessSocket.isClosed()) {
            long slept = 0;
            while (running.get() && sessionActive.get() && slept < KEEPALIVE_INTERVAL_MS) {
                try { Thread.sleep(1000); } catch (InterruptedException ignored) { break; }
                slept += 1000;
            }
            if (!running.get() || !sessionActive.get() || sessSocket.isClosed()) break;

            if (System.currentTimeMillis() - lastRxMillis > DEAD_PEER_TIMEOUT_MS) {
                log("⚠ Keepalive timeout (no response for " + (DEAD_PEER_TIMEOUT_MS / 1000) + "s) — reconnecting…");
                sessionActive.set(false);
                try { sessSocket.close(); } catch (Exception ignored) {}
                break;
            }

            try {
                long counter = txCounter.incrementAndGet();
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

                sessSocket.send(new DatagramPacket(wirePkt, wirePkt.length, serverAddr));
            } catch (Exception e) {
                log("⚠ Keepalive send failed: " + e.getMessage());
                sessionActive.set(false);
                try { sessSocket.close(); } catch (Exception ignored) {}
                break;
            }
        }
    }

    private void notifyStats() {
        if (listener != null && (txPackets.get() % 20 == 0)) {
            listener.onStats(txBytes.get(), rxBytes.get(), txPackets.get(), rxPackets.get());
        }
    }
}
