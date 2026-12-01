# DebTik NordVPN (NordLynx / WireGuard) Guide

DebTik integrates **NordVPN** natively using the **NordLynx (WireGuard)** protocol and the NordVPN REST API, without installing the desktop `nordvpnd` daemon. This preserves full control over Linux routing tables, Firewall rules, DNS, and multi-tunnel Policy-Based Routing (PBR).

---

## Key Features

- **Multi-Account Management:** Configure multiple NordVPN accounts via **Access Token** (auto-fetches your NordLynx Private Key & service credentials) or **Manual NordLynx Private Key** (`wg show nordlynx private-key`).
- **Live Server Explorer:** Query NordVPN's live recommendations by **Country**, **City**, **Specialty Group** (`standard`, `p2p`, `double_vpn`, `onion_over_vpn`, `obfuscated`, `dedicated_ip`), and **Load %**.
- **Simultaneous Multi-Tunnel Support:** Run multiple NordVPN interfaces at once (e.g. `nvpn-de` and `nvpn-us`), each with its own dedicated routing table (`210+`).
- **Policy-Based Routing (PBR) & SD-WAN Coexistence:**
  - `policy`: Route only specified `source_subnets` / IPs or `fwmark` through the tunnel.
  - `default`: Route all non-local traffic through the tunnel while keeping `bypass_subnets` in `main`.
  - `table_only`: Provision the interface and routing table only, for manual Mangle / SD-WAN control.
  - Policy rules are inserted at priority `2150` (before SD-WAN `fwmark` rules at `2201+`) and automatically flush stale `conntrack` sessions on tunnel startup.
- **Leak Protection & Failover:**
  - **Auto-NAT (Masquerade)** on the tunnel interface (`iptables -t nat`).
  - **TCP MSS Clamping** (`--clamp-mss-to-pmtu`) on `FORWARD`.
  - **Kill Switch:** Installs a `blackhole default metric 255` fallback route in the tunnel's routing table.
  - **DNS Leak Protection:** Optional DNAT (UDP/TCP port `53`) from `source_subnets` to NordVPN DNS (`103.86.96.100`) or custom DNS.
  - **Auto-Failover & Server Rotation:** Background health monitor checks stale handshakes and rotates to the next recommended server automatically.

---

## Configuration Storage

- Accounts & tunnels: `/etc/debtik/vpn/nordvpn.json` (`0600`)
- Cached countries & servers: `/etc/debtik/vpn/nordvpn_cache.json`

---

## CLI Reference

```routeros
# Add account with Access Token (auto-syncs NordLynx key)
/interface nordvpn account add name=Primary token=<ACCESS_TOKEN>

# Or add account using an existing NordLynx Private Key (no token needed)
/interface nordvpn account add name=Primary private-key="<44-char-base64-key>"
/interface nordvpn account print

# Browse countries and recommended servers
/interface nordvpn countries
/interface nordvpn servers country=DE group=standard limit=10

# Create a policy-routed tunnel with Kill Switch & NordVPN DNS
/interface nordvpn add name=nvpn-de account=Primary country=DE routing-mode=policy src-address=192.168.10.0/24 kill-switch=yes nord-dns=yes auto-failover=yes

# Manage & inspect tunnels
/interface nordvpn print
/interface nordvpn reconnect nvpn-de
/interface nordvpn public-ip nvpn-de
/interface nordvpn disable nvpn-de
/interface nordvpn enable nvpn-de
/interface nordvpn remove nvpn-de
```

---

## REST API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/vpn/nordvpn/accounts` | List configured accounts |
| `POST` | `/api/vpn/nordvpn/accounts` | Create or update an account |
| `DELETE` | `/api/vpn/nordvpn/accounts/{id}` | Delete an account |
| `POST` | `/api/vpn/nordvpn/accounts/{id}/sync` | Sync NordLynx credentials via API |
| `GET` | `/api/vpn/nordvpn/countries` | List countries (`?refresh=1`) |
| `GET` | `/api/vpn/nordvpn/servers` | Query servers (`?country=&group=&limit=&refresh=1`) |
| `GET` | `/api/vpn/nordvpn/tunnels` | List tunnels with live WireGuard stats |
| `POST` | `/api/vpn/nordvpn/tunnels` | Save & apply a tunnel |
| `DELETE` | `/api/vpn/nordvpn/tunnels/{id}` | Delete a tunnel |
| `POST` | `/api/vpn/nordvpn/tunnels/{id}/state` | Enable/disable tunnel |
| `POST` | `/api/vpn/nordvpn/tunnels/{id}/start` | Start tunnel |
| `POST` | `/api/vpn/nordvpn/tunnels/{id}/stop` | Stop tunnel |
| `POST` | `/api/vpn/nordvpn/tunnels/{id}/reconnect` | Rotate server & reconnect |
| `GET` | `/api/vpn/nordvpn/tunnels/{id}/public-ip` | Check exit IP through tunnel |
