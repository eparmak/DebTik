# DebTik Architecture & System Layout

DebTik (`DebianGateway`) is compiled as static Go binaries (`CGO_ENABLED=0`) for **AMD64** and **ARM64** running on Debian 13 with `systemd`.

---

## Binaries & Services

| Component | Path | Description |
| --- | --- | --- |
| **Controller Daemon** | `/usr/local/bin/debtik` | Web UI, REST API, SSH CLI, Telnet CLI, and all managers |
| **Standalone CLI** | `/usr/local/bin/debtik-cli` | Client binary connecting to Telnet CLI (`127.0.0.1:8282`) |
| **Interface Naming Helper** | `/usr/local/libexec/debtik-ifnames` | Preserves persistent interface names at boot |
| **OTA Updater Helper** | `/usr/local/libexec/debtik-update` | Git-based build, atomic swap, and rollback script |
| **Main Unit** | `/etc/systemd/system/debtik.service` | Runs `/usr/local/bin/debtik` as `root` |
| **Boot Naming Unit** | `/etc/systemd/system/debtik-ifnames.service` | Runs before networking starts |

---

## Configuration Directory (`/etc/debtik/`)

All appliance state is stored as JSON under `/etc/debtik/`:

- **Core & Users:** `users.json` (bcrypt hashed), `services.json`, `metadata.json`, `neighbor.json`, `vrrp.json`, `bridge.json`, `sdwan.json`, `reverse_proxy.json`
- **DHCP & DNS:** `dhcp_clients.json`, `dhcp_server.json`, `dns/settings.json`
- **Certificates:** `certs/certs.json`, `certs/*.crt`, `certs/*.key`
- **Routing:** `routing/dynamic.json` (BGP, OSPF, RIP, BFD, Babel, RAdv, EIGRP, Routing Filters), `routing/static_routes.json`, `routing/policy_rules.json`, `routing/custom_tables.json`
- **Firewall & WebFilter:** `firewall/{filter,nat,mangle,address_lists}.json`, `firewall/geoip/config.json`, `webfilter/config.json`
- **VPN:** `vpn/nordvpn.json`, `vpn/wireguard_{interfaces,peers}.json`, `vpn/aerotun_instances.json`, `vpn/aerohub.json`, `vpn/{ipsec,eoip,vxlan}.json`, `vpn/{l2tp,pptp,pppoe}_instances.json`, `vpn/ppp_{profiles,secrets}.json`

---

## Underlying Linux Daemons

| Subsystem | Underlying Engine |
| --- | --- |
| **BGP / OSPF / RIP / BFD / Babel / RAdv** | `bird` (BIRD 2 via `/etc/bird/bird.conf` & `birdc`) |
| **EIGRP** | `frr` (`eigrpd` via `/etc/frr/frr.conf` & `vtysh`) |
| **Firewall / NAT / Mangle** | Native `iptables` + `ipset` |
| **DHCP & Local DNS** | `dnsmasq` |
| **WireGuard & NordVPN** | Kernel `wireguard` + `wg` + `ip rule` / `ip route` |
| **IPsec** | `strongswan` (`swanctl` / charon) |
| **L2TP / PPTP / PPPoE** | `xl2tpd`, `pppd`, `rp-pppoe` |
| **Bridges / RSTP** | `mstpd` |
| **Neighbor Discovery** | `lldpd` (LLDP/CDP) + native Go MNDP (`:5678`) |
| **Reverse Proxy & WebFilter** | Native Go HTTP/TLS proxy & Trie DNS/SNI filter |
