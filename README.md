# DebTik

**DebTik** is a full-featured Linux network router & security appliance controller with an embedded modern Web UI, REST API, and RouterOS-style CLI. Built in Go for **Debian 13 (AMD64, ARM64 & experimental PPC64)** hosts, LXC containers, and embedded appliances.

Current release: **`v1.8.113`**

---

## Key Features

### Interfaces, Layer 2 & Discovery
- **Interfaces:** Physical NICs, VLANs (`802.1Q`), Linux Bridges with `mstpd` RSTP, Link Aggregation / Bonding (`802.3ad` LACP, `active-backup`, `balance-rr`, `balance-xor`), and **VRRP** high availability.
- **Neighbor Discovery:** Live **CDP**, **LLDP**, and **MNDP** (MikroTik Neighbor Discovery Protocol) with per-protocol enable/disable controls.

### Dynamic Routing & SD-WAN
- **Routing Engines (BIRD 2 & FRR):** Multi-instance **BGP**, **OSPF**, **RIP**, **BFD**, **Babel** mesh, **IPv6 RAdv**, and **EIGRP**.
- **Routing Policy Filters:** RouterOS v7-style filter chains, community lists, AS-path lists, rule reordering, and live BIRD/FRR synchronization.
- **Policy Routing & SD-WAN:** Multiple routing tables, `ip rule` policies, multi-WAN load balancing, and SLA health failover.

### VPN Suite
- **NordVPN (NordLynx / WireGuard):** Multi-account credential sync (Access Token or manual NordLynx Private Key), live Server Explorer (Standard, P2P, Double VPN, Onion, Obfuscated, Dedicated IP), dedicated policy-routing tables, Auto-NAT, TCP MSS clamping, Kill Switch, DNS leak protection, and auto-failover server rotation.
- **WireGuard:** Native kernel interfaces, peer management, dynamic DNS endpoint re-resolution, QR/config generation.
- **AeroTUN v3 & AeroHUB:** Encrypted high-speed tunnels with pinned peer identities, adaptive compression, native TUN with automatic `veth` fallback, and centralized multi-user provisioning.
- **Classic & Overlay VPNs:** **IPsec (IKEv2 strongSwan)**, **L2TP**, **PPTP**, **PPPoE** (clients & concentrator servers), **EoIP**, and **VXLAN**.

### Firewall, Web Filtering & Reverse Proxy
- **Native Linux Firewall:** `iptables` + `ipset` Filter, NAT, and Mangle tables with drag-and-drop rule reordering, GeoIP country matching, and dynamic Address Lists.
- **Web & Content Filtering:** High-speed Trie domain categorization, SafeSearch enforcement, and DNS/SNI filtering.
- **Reverse Proxy:** HTTP/HTTPS reverse proxy with Let's Encrypt / custom TLS certificates and per-rule Geo-Location & IP/Address-List access control.

### System, Reports, Services & Diagnostics
- **DHCP & DNS:** DHCP Client, DHCP Server (leases, static bindings, customizable form prefix templates), and local DNS forwarder/static entries.
- **Reports & Bandwidth Monitor:** Real-time per-interface In/Out traffic charts with synchronized crosshairs, peak reference lines, PNG export, and persistent drag-and-drop custom dashboards (**Tools → Reports → Bandwidth Monitor**).
- **Structured System Logs:** Categorized system & journald log viewer (`Authentication`, `System`, `Routing`, `Kernel`, `Firewall`, `VPN`, `Network`, `Web & Proxy`) with live counters and per-package filtering (e.g. `bird`, `wireguard`, `ulogd2`, `dnsmasq`, `sshd`).
- **Diagnostics:** Built-in Ping, Traceroute, MTR, DNS lookup, Port Probe, and high-throughput Bandwidth Test server.
- **Management:** Role-based users, Quick Jump Command Palette (`Ctrl+K`), Backup & Restore (`/etc/debtik`), and one-click Git OTA updates with automatic rollback.

---

## Installation

On a **Debian 13** AMD64 or ARM64 host/container with `systemd`, run as `root`:

```sh
apt-get update
apt-get install -y git ca-certificates
git clone https://github.com/eparmak/DebTik.git
cd DebTik
./install.sh
```

`install.sh` installs and verifies all system dependencies listed in [Dependencies](docs/dependencies.md) (Go, WireGuard, BIRD 2, FRR, `iptables`/`ipset`, `dnsmasq`, PPP/strongSwan, `lldpd`, `mstpd`, etc.), builds `debtik` and `debtik-cli`, preserves existing `/etc/debtik` configurations if present, and starts `debtik.service`.

To install or verify dependencies only without replacing binaries:

```sh
sudo ./install.sh --dependencies-only
sudo ./install.sh --check-dependencies
```

> **LXC Note:** For native TUN devices inside Proxmox LXC containers, ensure `/dev/net/tun` is passed through on the host; otherwise AeroTUN automatically falls back to `veth`.

---

## Default Ports & Access

| Service | Default Port | Notes |
| --- | --- | --- |
| **Web UI & REST API (HTTP)** | `80` | Configurable in Management Services |
| **Web UI & REST API (HTTPS)** | `443` | Optional (`www-ssl`) with Certificates |
| **SSH CLI** | `2222` | RouterOS-style interactive shell |
| **Telnet / `debtik-cli`** | `8282` | Used by `debtik-cli` |
| **Bandwidth Test** | `2000` | Built-in throughput & jitter server |

---

## CLI Usage

Connect via SSH (`ssh admin@<router-ip> -p 2222`) or locally with `debtik-cli`:

```sh
debtik-cli -addr 127.0.0.1:8282

# Single-command mode
printf '%s\n' '<password>' | debtik-cli -addr 127.0.0.1:8282 -u admin -password-stdin -c '/interface print'

# Examples
/routing filter rule print
/ip neighbor print
/interface nordvpn servers country=DE limit=10
/interface nordvpn add name=nvpn-de country=DE routing-mode=policy src-address=192.168.10.0/24 kill-switch=yes
/export
```

Run `help` inside the CLI to view all available commands.

---

## Git OTA Updates

In the Web UI under **System → Updates**, configure the repository URL (`https://github.com/eparmak/DebTik.git`) to check for new `vMAJOR.MINOR.PATCH` releases. The updater builds from source, backs up `/usr/local/bin/debtik` & `debtik-cli`, restarts the service, verifies health, and supports one-click rollback.

---

## Development & Testing

```sh
go test ./...
go vet ./...
node --test scripts/ui-regression.test.cjs
make build
```

Cross-compile for ARM64 & PowerPC64 (`ppc64`, e.g. WatchGuard Firebox M200):

```sh
CGO_ENABLED=0 GOARCH=arm64 go build -ldflags="-s -w" -o bin/debtik-arm64 cmd/server/main.go
CGO_ENABLED=0 GOARCH=arm64 go build -ldflags="-s -w" -o bin/debtik-cli-arm64 ./cmd/debtik-cli

CGO_ENABLED=0 GOARCH=ppc64 go build -ldflags="-s -w" -o bin/debtik-ppc64 cmd/server/main.go
CGO_ENABLED=0 GOARCH=ppc64 go build -ldflags="-s -w" -o bin/debtik-cli-ppc64 ./cmd/debtik-cli
```

---

## Documentation

- [Architecture & Core Services](docs/Architecture.md) — Binaries, systemd units, `/etc/debtik/` storage, auth, management services, logging
- [Interfaces, Layer 2, DHCP & DNS](docs/Networking.md) — NICs, VLANs, Bridges/RSTP (`mstpd`), Bonding, VRRP, DHCP Client/Server, DNS
- [Neighbor Discovery (CDP, LLDP & MNDP)](docs/Neighbors.md) — `lldpd` & native Go MNDP (`:5678`)
- [Routing, SD-WAN & Dynamic Routing](docs/Routing.md) — Static/Policy Routing, SD-WAN (`CONNMARK`/`fwmark`), BIRD 2 & FRR (`eigrpd`)
- [Routing Policy Filters](docs/RoutingFilters.md) — RouterOS v7 filter chains, community lists, AS lists, BIRD/FRR translation
- [Firewall & Web Content Filtering](docs/FirewallAndWebFilter.md) — Native `iptables` + `ipset`, GeoIP, Trie DNS/SNI filtering (`:5354`), SafeSearch
- [Reverse Proxy & Application Gateway](docs/ReverseProxy.md) — HTTP/HTTPS SNI proxy, path/subpath routing, GeoIP & Address-List ACLs
- [VPN Suite Overview](docs/VPN.md) & [NordVPN (NordLynx) Guide](docs/NordVPN.md) — NordVPN, WireGuard, AeroTUN v3/AeroHUB, IPsec, PPP, EoIP, VXLAN
- [Certificates, Diagnostics, Backup & Updates](docs/Operations.md) — ACME/TLS certs, Ping/Traceroute/MTR/BWTest, Backup/Restore, CLI `/export`, OTA Updates
- [WatchGuard Firebox M200 (`ppc64`) Guide](docs/FireboxM200.md) — Debian Ports `ppc64` rootfs preparation (`prepare-m200-rootfs.sh`), prebuilt binaries, and U-Boot notes
- [System Dependencies](docs/dependencies.md) — Required Debian 13 packages and daemons
