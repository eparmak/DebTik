# VPN Suite Overview

DebTik integrates multiple Layer 2 and Layer 3 VPN engines, all coordinated through `internal/vpn.Manager`.

---

## 1. NordVPN (NordLynx / WireGuard) (`internal/vpn/nordvpn.go`)
- **How it works:** Uses native kernel **WireGuard** + the NordVPN REST API (no `nordvpnd` daemon). Supports multiple accounts (via Access Token credential sync or manual 44-char NordLynx Private Key), live Server Explorer, dedicated PBR routing tables (`210+`, priority `2150` before SD-WAN), Auto-NAT, MSS clamping, Kill Switch (`blackhole`), DNS DNAT (`103.86.96.100`), and background auto-failover.
- **Details:** See [NordVPN Guide](NordVPN.md).

## 2. WireGuard (`internal/vpn/wireguard.go`)
- **How it works:** Generates `/etc/wireguard/<iface>.conf` and manages interfaces via `wg-quick` + `wg show <iface> dump` for live peer handshakes and RX/TX counters. Includes a background **DNS re-resolver** (every 30s) that updates kernel peer endpoints automatically if a dynamic DNS hostname changes IP.
- **Config:** `/etc/debtik/vpn/wireguard_interfaces.json`, `wireguard_peers.json`
- **CLI:** `/interface wireguard ...`, `/interface wireguard peers ...`

## 3. AeroTUN v3 & AeroHUB (`internal/aerotun`, `internal/aerohub`)
- **How it works:**
  - **AeroTUN v3:** High-speed encrypted Layer 3 UDP tunnel using **XChaCha20-Poly1305** AEAD and adaptive **LZ4** compression with pinned peer identities (Ed25519/X25519 keys stored locally). Uses native `/dev/net/tun` when available, with automatic **`veth` pair fallback** (`<name>` + `<name>_ep`) in restricted LXC containers without `/dev/net/tun`.
  - **AeroHUB:** Centralized multi-user provisioning server managing client identities, `192.168.254.0/24` gateway pools, aggregate routes, pushed DNS, and downloadable Windows/Android client configs.
- **Config:** `/etc/debtik/vpn/aerotun_instances.json`, `aerohub.json`
- **CLI:** `/interface aerotun ...`

## 4. IPsec (IKEv2 strongSwan) (`internal/vpn/ipsec.go`)
- **How it works:** Renders strongSwan **swanctl** configurations (`/etc/swanctl/conf.d/`), manages charon SAs via `swanctl --initiate` / `--terminate` / `--list-sas`, and supports site-to-site and roadwarrior tunnels.
- **Config:** `/etc/debtik/vpn/ipsec.json`
- **CLI:** `/interface ipsec ...`

## 5. PPP Clients & Concentrator Servers (`internal/vpn/pppoe.go`, `l2tp.go`, `pptp.go`, `ppp_server.go`)
- **Clients:**
  - **PPPoE Client:** Uses `pppd` + `rp-pppoe.so` plugin for WAN DSL/FTTH connections.
  - **L2TP Client:** Uses `xl2tpd` + `pppd` (with optional IPsec transport).
  - **PPTP Client:** Uses `pppd` + `pptp` with MPPE encryption.
- **Servers (`ppp_server.go`):**
  - Centralized **PPPoE**, **L2TP**, **PPTP**, and **IPsec** concentrators sharing **PPP Profiles** (`/etc/debtik/vpn/ppp_profiles.json`) and **PPP Secrets** (`/etc/debtik/vpn/ppp_secrets.json`), with live session tracking and disconnect controls.
- **CLI:** `/interface pppoe-client ...`, `/interface l2tp-server ...`, `/interface pptp-server ...`, `/ppp profile ...`, `/ppp secret ...`, `/ppp active print`

## 6. Layer 2 Overlays: EoIP & VXLAN (`internal/vpn/eoip.go`, `vxlan.go`)
- **EoIP:** Ethernet-over-IP Layer 2 tunneling via Linux `gretap` interfaces, bridgeable with local LANs.
- **VXLAN:** RFC 7348 Layer 2 overlay (`ip link add ... type vxlan`) supporting VNI, UDP port (`4789`), and dynamic/static VTEP peer tables.
- **CLI:** `/interface eoip ...`, `/interface vxlan ...`
