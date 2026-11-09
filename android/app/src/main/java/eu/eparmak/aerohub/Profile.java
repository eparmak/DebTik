package eu.eparmak.aerohub;

import android.content.Context;
import android.content.SharedPreferences;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.ArrayList;
import java.util.List;

public class Profile {
    private static final String PREF_NAME = "aerohub_profile";
    private static final String KEY_JSON = "saved_profile_json";

    public String name = "AeroHUB";
    public String ifName = "aehub0c";
    public int protocolVersion = 3;
    public String endpoint = "";
    public String controlUrl = "";
    public String localAddress = "";
    public String peerAddress = "";
    public String gatewayIp = "";
    public String privateKey = "";
    public String peerPublicKey = "";
    public String psk = "";
    public int mtu = 1420;
    public boolean compression = false;
    public List<String> pushRoutes = new ArrayList<>();
    public List<String> pushDns = new ArrayList<>();
    public long revision = 0;

    public static Profile fromJson(String jsonStr) throws Exception {
        JSONObject obj = new JSONObject(jsonStr);
        Profile p = new Profile();
        p.name = obj.optString("name", "AeroHUB");
        p.ifName = obj.optString("interface", "aehub0c");
        p.protocolVersion = obj.optInt("protocol_version", 3);
        p.endpoint = obj.optString("endpoint", "");
        p.controlUrl = obj.optString("control_url", "");
        p.localAddress = obj.optString("local_address", "");
        p.peerAddress = obj.optString("peer_address", "");
        p.gatewayIp = obj.optString("gateway_ip", "");
        p.privateKey = obj.optString("private_key", "");
        p.peerPublicKey = obj.optString("peer_public_key", "");
        p.psk = obj.optString("psk", "");
        p.mtu = obj.optInt("mtu", 1420);
        p.compression = obj.optBoolean("compression", false);
        p.revision = obj.optLong("revision", 0);

        JSONArray routes = obj.optJSONArray("push_routes");
        if (routes != null) {
            for (int i = 0; i < routes.length(); i++) {
                p.pushRoutes.add(routes.getString(i));
            }
        }
        JSONArray dns = obj.optJSONArray("push_dns");
        if (dns != null) {
            for (int i = 0; i < dns.length(); i++) {
                p.pushDns.add(dns.getString(i));
            }
        }

        if (p.endpoint.isEmpty() || p.localAddress.isEmpty() || p.privateKey.isEmpty() || p.peerPublicKey.isEmpty() || p.psk.isEmpty()) {
            throw new IllegalArgumentException("Profile is missing required fields (endpoint, address, or keys).");
        }
        return p;
    }

    public String toJson() {
        try {
            JSONObject obj = new JSONObject();
            obj.put("name", name);
            obj.put("interface", ifName);
            obj.put("protocol_version", protocolVersion);
            obj.put("endpoint", endpoint);
            obj.put("control_url", controlUrl);
            obj.put("local_address", localAddress);
            obj.put("peer_address", peerAddress);
            obj.put("gateway_ip", gatewayIp);
            obj.put("private_key", privateKey);
            obj.put("peer_public_key", peerPublicKey);
            obj.put("psk", psk);
            obj.put("mtu", mtu);
            obj.put("compression", compression);
            obj.put("revision", revision);
            obj.put("push_routes", new JSONArray(pushRoutes));
            obj.put("push_dns", new JSONArray(pushDns));
            return obj.toString();
        } catch (Exception e) {
            return "{}";
        }
    }

    public static void save(Context ctx, Profile p) {
        SharedPreferences prefs = ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        prefs.edit().putString(KEY_JSON, p.toJson()).apply();
    }

    public static Profile load(Context ctx) {
        SharedPreferences prefs = ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
        String json = prefs.getString(KEY_JSON, null);
        if (json == null) return null;
        try {
            return fromJson(json);
        } catch (Exception e) {
            return null;
        }
    }
}
