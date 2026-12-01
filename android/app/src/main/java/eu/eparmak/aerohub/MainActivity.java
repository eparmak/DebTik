package eu.eparmak.aerohub;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.Locale;

public class MainActivity extends Activity {
    private static final int VPN_REQUEST_CODE = 2001;
    private static final int FILE_PICK_CODE = 2002;

    private TextView txtStatus;
    private Button btnToggle;
    private TextView txtProfileInfo;
    private Button btnImportFile;
    private Button btnPasteJson;

    // Telemetry Card
    private LinearLayout cardTelemetry;
    private TextView txtEndpoint;
    private TextView txtTunnelIp;
    private TextView txtCompression;
    private TextView txtTraffic;

    private Profile activeProfile;
    private boolean isConnected = false;
    private boolean lastWasError = false;

    // Logs Card
    private ScrollView scrollLogs;
    private TextView txtLogs;
    private Button btnClearLogs;
    private final StringBuilder logBuilder = new StringBuilder();
    private final java.text.SimpleDateFormat timeFormat = new java.text.SimpleDateFormat("HH:mm:ss", Locale.US);

    private void appendLog(String message) {
        String time = timeFormat.format(new java.util.Date());
        String entry = "[" + time + "] " + message + "\n";
        logBuilder.append(entry);
        if (txtLogs != null) {
            txtLogs.setText(logBuilder.toString());
            if (scrollLogs != null) {
                scrollLogs.post(() -> scrollLogs.fullScroll(View.FOCUS_DOWN));
            }
        }
    }

    private final BroadcastReceiver statusReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (intent == null) return;
            String state = intent.getStringExtra("state");
            String message = intent.getStringExtra("message");
            long tx = intent.getLongExtra("tx_bytes", 0);
            long rx = intent.getLongExtra("rx_bytes", 0);

            if ("CONNECTED".equals(state)) {
                lastWasError = false;
                appendLog("✅ Connected: " + (message != null ? message : "Tunnel active"));
                setUiConnected(true, message != null ? message : "CONNECTED");
            } else if ("CONNECTING".equals(state)) {
                lastWasError = false;
                appendLog("⏳ " + (message != null ? message : "Connecting…"));
                setUiConnecting();
            } else if ("DISCONNECTED".equals(state)) {
                appendLog("⏹ Disconnected");
                if (!lastWasError) {
                    setUiConnected(false, "DISCONNECTED");
                }
            } else if ("ERROR".equals(state)) {
                lastWasError = true;
                appendLog("❌ ERROR: " + (message != null ? message : "Unknown error"));
                setUiError(message != null ? message : "Connection error");
            } else if ("LOG".equals(state)) {
                if (message != null) appendLog(message);
            } else if ("STATS".equals(state)) {
                updateStats(tx, rx);
            }
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        txtStatus = findViewById(R.id.txt_status);
        btnToggle = findViewById(R.id.btn_toggle_vpn);
        txtProfileInfo = findViewById(R.id.txt_profile_info);
        btnImportFile = findViewById(R.id.btn_import_file);
        btnPasteJson = findViewById(R.id.btn_paste_json);

        cardTelemetry = findViewById(R.id.card_telemetry);
        txtEndpoint = findViewById(R.id.txt_endpoint);
        txtTunnelIp = findViewById(R.id.txt_tunnel_ip);
        txtCompression = findViewById(R.id.txt_compression);
        txtTraffic = findViewById(R.id.txt_traffic);

        scrollLogs = findViewById(R.id.scroll_logs);
        txtLogs = findViewById(R.id.txt_logs);
        btnClearLogs = findViewById(R.id.btn_clear_logs);
        if (btnClearLogs != null) {
            btnClearLogs.setOnClickListener(v -> {
                logBuilder.setLength(0);
                if (txtLogs != null) txtLogs.setText("");
            });
        }
        appendLog("AeroHUB ready. Select or import a profile to connect.");

        activeProfile = Profile.load(this);
        updateProfileDisplay();

        btnToggle.setOnClickListener(v -> onToggleClicked());
        btnImportFile.setOnClickListener(v -> openFilePicker());
        btnPasteJson.setOnClickListener(v -> openPasteDialog());

        if (AeroHubVpnService.isRunning) {
            setUiConnected(true, "CONNECTED");
        } else {
            setUiConnected(false, "DISCONNECTED");
        }

        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission("android.permission.POST_NOTIFICATIONS") != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 101);
            }
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        IntentFilter filter = new IntentFilter(AeroHubVpnService.BROADCAST_STATUS);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(statusReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(statusReceiver, filter);
        }

        if (AeroHubVpnService.isRunning) {
            setUiConnected(true, "CONNECTED");
        }
    }

    @Override
    protected void onPause() {
        super.onPause();
        try { unregisterReceiver(statusReceiver); } catch (Exception ignored) {}
    }

    private void onToggleClicked() {
        if (isConnected || AeroHubVpnService.isRunning) {
            // Disconnect
            lastWasError = false;
            appendLog("Disconnect requested by user…");
            Intent intent = new Intent(this, AeroHubVpnService.class);
            intent.setAction(AeroHubVpnService.ACTION_DISCONNECT);
            startService(intent);
            setUiConnected(false, "DISCONNECTING…");
        } else {
            // Connect
            lastWasError = false;
            if (activeProfile == null) {
                appendLog("⚠️ No active profile. Please import a profile first.");
                Toast.makeText(this, "Import a profile from AeroHUB first!", Toast.LENGTH_SHORT).show();
                return;
            }
            SharedPreferences prefs = getSharedPreferences("aerohub_prefs", MODE_PRIVATE);
            if (!prefs.getBoolean("vpn_disclosure_accepted", false)) {
                new AlertDialog.Builder(this)
                    .setTitle("VPN Connection Disclosure")
                    .setMessage("AeroHUB uses Android's VpnService to establish an encrypted ChaCha20-Poly1305 tunnel directly to your configured server (" + activeProfile.endpoint + ").\n\nNetwork traffic matching your server profile routes is encrypted and transmitted only to your self-hosted AeroHUB server. No personal data or traffic logs are collected or shared with third parties.")
                    .setPositiveButton("Agree & Connect", (dialog, which) -> {
                        prefs.edit().putBoolean("vpn_disclosure_accepted", true).apply();
                        proceedWithVpnConnect();
                    })
                    .setNegativeButton("Cancel", null)
                    .show();
                return;
            }
            proceedWithVpnConnect();
        }
    }

    private void proceedWithVpnConnect() {
        appendLog("Connecting to profile: " + activeProfile.name + " (" + activeProfile.endpoint + ")…");
        Intent vpnIntent = VpnService.prepare(this);
        if (vpnIntent != null) {
            appendLog("Requesting Android VPN system permission…");
            startActivityForResult(vpnIntent, VPN_REQUEST_CODE);
        } else {
            startVpnService();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == VPN_REQUEST_CODE) {
            if (resultCode == RESULT_OK) {
                appendLog("Android VPN system permission granted.");
                startVpnService();
            } else {
                appendLog("❌ VPN permission rejected by user.");
                Toast.makeText(this, "VPN permission is required to create tunnel", Toast.LENGTH_SHORT).show();
            }
        } else if (requestCode == FILE_PICK_CODE && resultCode == RESULT_OK && data != null) {
            Uri uri = data.getData();
            if (uri != null) {
                readProfileFromUri(uri);
            }
        }
        super.onActivityResult(requestCode, resultCode, data);
    }

    private void startVpnService() {
        setUiConnecting();
        Intent intent = new Intent(this, AeroHubVpnService.class);
        intent.setAction(AeroHubVpnService.ACTION_CONNECT);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent);
        } else {
            startService(intent);
        }
    }

    private void setUiConnecting() {
        isConnected = false;
        txtStatus.setText(R.string.status_connecting);
        txtStatus.setTextColor(getResources().getColor(R.color.status_connecting));
        btnToggle.setText(R.string.btn_disconnect);
        btnToggle.setBackgroundResource(R.drawable.bg_btn_disconnect);
    }

    private void setUiConnected(boolean connected, String statusText) {
        this.isConnected = connected;
        if (connected) {
            txtStatus.setText(statusText);
            txtStatus.setTextColor(getResources().getColor(R.color.status_connected));
            btnToggle.setText(R.string.btn_disconnect);
            btnToggle.setBackgroundResource(R.drawable.bg_btn_disconnect);
            cardTelemetry.setVisibility(View.VISIBLE);
            if (activeProfile != null) {
                txtEndpoint.setText(activeProfile.endpoint);
                txtTunnelIp.setText(activeProfile.localAddress);
                txtCompression.setText(activeProfile.compression ? "Adaptive LZ4" : "Off");
                txtCompression.setTextColor(activeProfile.compression ? getResources().getColor(R.color.accent_cyan) : getResources().getColor(R.color.text_muted));
            }
        } else {
            txtStatus.setText(statusText);
            txtStatus.setTextColor(getResources().getColor(R.color.status_disconnected));
            btnToggle.setText(R.string.btn_connect);
            btnToggle.setBackgroundResource(R.drawable.bg_btn_connect);
            cardTelemetry.setVisibility(View.GONE);
        }
    }

    private void setUiError(String err) {
        isConnected = false;
        txtStatus.setText("ERROR: " + err);
        txtStatus.setTextColor(getResources().getColor(R.color.status_error));
        btnToggle.setText(R.string.btn_connect);
        btnToggle.setBackgroundResource(R.drawable.bg_btn_connect);
        cardTelemetry.setVisibility(View.GONE);
    }

    private void updateStats(long tx, long rx) {
        String txFormatted = formatBytes(tx);
        String rxFormatted = formatBytes(rx);
        txtTraffic.setText(String.format(Locale.US, "↑ %s   ↓ %s", txFormatted, rxFormatted));
    }

    private String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format(Locale.US, "%.1f KB", bytes / 1024.0);
        if (bytes < 1024 * 1024 * 1024) return String.format(Locale.US, "%.1f MB", bytes / (1024.0 * 1024.0));
        return String.format(Locale.US, "%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0));
    }

    private void updateProfileDisplay() {
        if (activeProfile != null) {
            StringBuilder sb = new StringBuilder();
            sb.append("• Name: ").append(activeProfile.name).append("\n");
            sb.append("• Server: ").append(activeProfile.endpoint).append("\n");
            sb.append("• Assigned IP: ").append(activeProfile.localAddress).append("\n");
            sb.append("• Compression: ").append(activeProfile.compression ? "Adaptive LZ4" : "Disabled");
            if (!activeProfile.pushRoutes.isEmpty()) {
                sb.append("\n• Routes: ").append(String.join(", ", activeProfile.pushRoutes));
            }
            txtProfileInfo.setText(sb.toString());
        } else {
            txtProfileInfo.setText(R.string.label_no_profile);
        }
    }

    private void openFilePicker() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        startActivityForResult(intent, FILE_PICK_CODE);
    }

    private void readProfileFromUri(Uri uri) {
        try {
            InputStream is = getContentResolver().openInputStream(uri);
            if (is == null) return;
            BufferedReader reader = new BufferedReader(new InputStreamReader(is));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) sb.append(line).append("\n");
            reader.close();

            Profile p = Profile.fromJson(sb.toString());
            Profile.save(this, p);
            this.activeProfile = p;
            updateProfileDisplay();
            appendLog("Imported profile file: " + p.name + " (" + p.endpoint + ")");
            Toast.makeText(this, "Profile loaded: " + p.name, Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            appendLog("❌ Failed to parse profile: " + e.getMessage());
            Toast.makeText(this, "Error parsing JSON profile: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void openPasteDialog() {
        AlertDialog.Builder builder = new AlertDialog.Builder(this);
        builder.setTitle("Paste AeroHUB Profile JSON");

        final EditText input = new EditText(this);
        input.setHint("Paste JSON content here…");
        input.setMinLines(6);
        input.setTextColor(Color.WHITE);
        input.setHintTextColor(Color.GRAY);
        input.setBackgroundColor(Color.parseColor("#1e293b"));
        builder.setView(input);

        builder.setPositiveButton("Save Profile", (dialog, which) -> {
            String json = input.getText().toString().trim();
            if (json.isEmpty()) return;
            try {
                Profile p = Profile.fromJson(json);
                Profile.save(this, p);
                this.activeProfile = p;
                updateProfileDisplay();
                appendLog("Pasted & saved profile: " + p.name + " (" + p.endpoint + ")");
                Toast.makeText(this, "Profile saved: " + p.name, Toast.LENGTH_SHORT).show();
            } catch (Exception e) {
                appendLog("❌ Invalid JSON profile: " + e.getMessage());
                Toast.makeText(this, "Invalid profile JSON: " + e.getMessage(), Toast.LENGTH_LONG).show();
            }
        });
        builder.setNegativeButton("Cancel", (dialog, which) -> dialog.cancel());
        builder.show();
    }
}
