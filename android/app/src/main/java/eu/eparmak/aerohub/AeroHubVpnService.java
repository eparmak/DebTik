package eu.eparmak.aerohub;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;

public class AeroHubVpnService extends VpnService implements AeroTunnel.Listener {
    private static final String TAG = "AeroHubVpnService";
    public static final String ACTION_CONNECT = "eu.eparmak.aerohub.CONNECT";
    public static final String ACTION_DISCONNECT = "eu.eparmak.aerohub.DISCONNECT";
    public static final String BROADCAST_STATUS = "eu.eparmak.aerohub.STATUS_UPDATE";

    private static final String CHANNEL_ID = "aerohub_vpn_channel";
    private static final int NOTIF_ID = 1001;

    public static boolean isRunning = false;

    private ParcelFileDescriptor vpnInterface;
    private AeroTunnel tunnel;
    private Profile activeProfile;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null) return START_NOT_STICKY;

        String action = intent.getAction();
        if (ACTION_DISCONNECT.equals(action)) {
            stopVpn();
            return START_NOT_STICKY;
        }

        if (ACTION_CONNECT.equals(action)) {
            activeProfile = Profile.load(this);
            if (activeProfile == null) {
                broadcastStatus("ERROR", "No active profile found", 0, 0);
                stopSelf();
                return START_NOT_STICKY;
            }
            startVpn();
        }

        return START_STICKY;
    }

    private void startVpn() {
        try {
            createNotificationChannel();
            Notification initialNotification = buildNotification("Connecting to " + activeProfile.endpoint + "…");
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIF_ID, initialNotification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(NOTIF_ID, initialNotification, ServiceInfo.FOREGROUND_SERVICE_TYPE_MANIFEST);
            } else {
                startForeground(NOTIF_ID, initialNotification);
            }

            Builder builder = new Builder();
            builder.setSession("AeroHUB: " + activeProfile.name);
            builder.setMtu(activeProfile.mtu);
            builder.setBlocking(true);

            // IP Address (e.g. "10.230.0.2/32" or "10.230.0.2")
            String ipStr = activeProfile.localAddress;
            int prefix = 32;
            if (ipStr.contains("/")) {
                String[] p = ipStr.split("/");
                ipStr = p[0];
                prefix = Integer.parseInt(p[1]);
            }
            builder.addAddress(ipStr, prefix);

            // DNS
            if (!activeProfile.pushDns.isEmpty()) {
                for (String dns : activeProfile.pushDns) {
                    try { builder.addDnsServer(dns.trim()); } catch (Exception ignored) {}
                }
            } else {
                builder.addDnsServer("1.1.1.1");
            }

            // Routes
            boolean hasDefaultRoute = false;
            for (String route : activeProfile.pushRoutes) {
                route = route.trim();
                if (route.equals("0.0.0.0/0")) {
                    hasDefaultRoute = true;
                    break;
                }
                if (route.contains("/")) {
                    String[] r = route.split("/");
                    try { builder.addRoute(r[0], Integer.parseInt(r[1])); } catch (Exception ignored) {}
                }
            }
            if (hasDefaultRoute || activeProfile.pushRoutes.isEmpty()) {
                builder.addRoute("0.0.0.0", 0);
            }

            Intent configureIntent = new Intent(this, MainActivity.class);
            PendingIntent pi = PendingIntent.getActivity(this, 0, configureIntent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            builder.setConfigureIntent(pi);

            vpnInterface = builder.establish();
            if (vpnInterface == null) {
                throw new IllegalStateException("Failed to establish VpnService interface");
            }

            tunnel = new AeroTunnel(this, activeProfile, vpnInterface, this);
            Thread tunnelThread = new Thread(tunnel);
            tunnelThread.setName("AeroTunnel-Worker");
            tunnelThread.start();

            isRunning = true;
            broadcastStatus("CONNECTING", "Connecting to " + activeProfile.endpoint, 0, 0);

        } catch (Exception e) {
            Log.e(TAG, "Failed to start VPN", e);
            String err = e.getClass().getSimpleName() + ": " + (e.getMessage() != null ? e.getMessage() : "unknown error");
            broadcastStatus("ERROR", err, 0, 0);
            stopVpn(true);
        }
    }

    private void stopVpn(boolean causedByError) {
        if (!isRunning) return;
        isRunning = false;
        if (tunnel != null) {
            tunnel.stop();
            tunnel = null;
        }
        if (vpnInterface != null) {
            try { vpnInterface.close(); } catch (Exception ignored) {}
            vpnInterface = null;
        }
        if (!causedByError) {
            broadcastStatus("DISCONNECTED", "Disconnected", 0, 0);
        }
        stopForeground(true);
        stopSelf();
    }

    private void stopVpn() {
        stopVpn(false);
    }

    @Override
    public void onDestroy() {
        stopVpn();
        super.onDestroy();
    }

    @Override
    public void onConnected(String endpoint, boolean compression) {
        String statusText = "Connected to " + endpoint + (compression ? " (LZ4)" : "");
        updateNotification(statusText);
        broadcastStatus("CONNECTED", statusText, 0, 0);
    }

    @Override
    public void onReconnecting(String endpoint) {
        String statusText = "Reconnecting to " + endpoint + "…";
        updateNotification(statusText);
        broadcastStatus("CONNECTING", statusText, 0, 0);
    }

    @Override
    public void onDisconnected() {
        stopVpn();
    }

    @Override
    public void onError(String message) {
        broadcastStatus("ERROR", message, 0, 0);
        stopVpn(true);
    }

    @Override
    public void onLog(String message) {
        broadcastStatus("LOG", message, 0, 0);
    }

    @Override
    public void onStats(long txBytes, long rxBytes, long txPackets, long rxPackets) {
        Intent intent = new Intent(BROADCAST_STATUS);
        intent.setPackage(getPackageName());
        intent.putExtra("state", "STATS");
        intent.putExtra("tx_bytes", txBytes);
        intent.putExtra("rx_bytes", rxBytes);
        intent.putExtra("tx_packets", txPackets);
        intent.putExtra("rx_packets", rxPackets);
        sendBroadcast(intent);
    }

    private void broadcastStatus(String state, String message, long tx, long rx) {
        Intent intent = new Intent(BROADCAST_STATUS);
        intent.setPackage(getPackageName());
        intent.putExtra("state", state);
        intent.putExtra("message", message);
        intent.putExtra("tx_bytes", tx);
        intent.putExtra("rx_bytes", rx);
        sendBroadcast(intent);
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    "AeroHUB Tunnel Status",
                    NotificationManager.IMPORTANCE_LOW
            );
            channel.setDescription("Ongoing status and controls for active AeroHUB VPN tunnel");
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) nm.createNotificationChannel(channel);
        }
    }

    private Notification buildNotification(String text) {
        Intent openIntent = new Intent(this, MainActivity.class);
        PendingIntent openPi = PendingIntent.getActivity(this, 0, openIntent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        Intent disconnectIntent = new Intent(this, AeroHubVpnService.class);
        disconnectIntent.setAction(ACTION_DISCONNECT);
        PendingIntent disconnectPi = PendingIntent.getService(this, 1, disconnectIntent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        Notification.Builder builder;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            builder = new Notification.Builder(this, CHANNEL_ID);
        } else {
            builder = new Notification.Builder(this);
        }

        builder.setSmallIcon(R.drawable.ic_launcher)
                .setContentTitle("AeroHUB Secure Tunnel")
                .setContentText(text)
                .setContentIntent(openPi)
                .setOngoing(true)
                .addAction(new Notification.Action.Builder(null, "Disconnect", disconnectPi).build());

        return builder.build();
    }

    private void updateNotification(String text) {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null) nm.notify(NOTIF_ID, buildNotification(text));
    }
}
