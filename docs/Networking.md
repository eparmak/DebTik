# Interfaces, Layer 2, DHCP & DNS

This document describes how DebTik manages physical/virtual interfaces, Layer 2 protocols, high availability, and IP/name services.

---

## 1. Interfaces & VLANs (`internal/network`)

- **How it works:**
  - Interfaces are discovered live via Linux **Netlink** (`github.com/vishvananda/netlink`) and persisted in `/etc/network/interfaces.d/`.
  - Custom interface names and roles (WAN/LAN/Mgmt) are stored in `/etc/debtik/metadata.json`.
  - On boot (especially in LXC containers where host interfaces revert to `eth0`, etc.), `/usr/local/libexec/debtik-ifnames` runs via `debtik-ifnames.service` before networking starts to restore persistent interface names.
  - **VLANs (`802.1Q`):** Created as sub-interfaces (`<parent>.<vid>`) via Netlink and persisted in `/etc/network/interfaces.d/`.
- **CLI:** `/interface print`, `/interface enable <name>`, `/interface disable <name>`, `/interface vlan add ...`, `/ip address add ...`

---

## 2. Bridges & RSTP (`internal/bridge`)

- **How it works:**
  - Creates Linux bridge interfaces (`br0`, etc.) via `netlink` / `ip link`, attaches member ports, and optionally enables **RSTP (Rapid Spanning Tree Protocol)**.
  - Because Debian 13 does not ship `mstpd` in its default repositories, `install.sh` builds and enables **`mstpd`** from a pinned checksum-verified release. DebTik configures bridge STP parameters and reads port states (`forwarding`, `blocking`, `root`) directly from `mstpctl`.
- **Config:** `/etc/debtik/bridge.json`
- **CLI:** `/interface bridge print`, `/interface bridge add ...`, `/interface bridge port add ...`

---

## 3. Link Aggregation / Bonding (`internal/bonding`)

- **How it works:**
  - Manages Linux kernel bonding interfaces (`bond0`, etc.) using the `bonding` kernel driver (`802.3ad` LACP, `active-backup`, `balance-rr`, `balance-xor`, `broadcast`, `balance-tlb`, `balance-alb`).
  - Supports configurable `miimon`, `lacp-rate` (`fast`/`slow`), `xmit-hash-policy` (`layer2`, `layer2+3`, `layer3+4`), and slave interface assignment.
- **CLI:** `/interface bonding print`, `/interface bonding add name=bond0 mode=802.3ad slaves=eth1,eth2`

---

## 4. VRRP High Availability (`internal/vrrp`)

- **How it works:**
  - Manages Virtual Router Redundancy Protocol instances on any interface with Virtual Router ID (`vrid`), Priority, Preempt, Virtual IP (`vip`), and advertisement intervals.
  - Synchronizes state transitions (`MASTER` / `BACKUP`) and manages VIP assignment on the active node.
- **Config:** `/etc/debtik/vrrp.json`
- **CLI:** `/interface vrrp print`, `/interface vrrp add ...`

---

## 5. DHCP Client & DHCP Server (`internal/dhcp`)

- **DHCP Client:**
  - Runs `dhclient` per WAN interface, tracks leased IP, gateway, DNS servers, and lease expiry in `/etc/debtik/dhcp_clients.json`.
- **DHCP Server:**
  - Configured in `/etc/debtik/dhcp_server.json` and rendered into **`dnsmasq`** configuration (`/etc/dnsmasq.d/`).
  - Supports multiple interface pools, address ranges, gateway, DNS servers, lease time, static MAC-to-IP reservations, and custom **form/host prefix templates** (e.g., `NA` → `NA001`, `NA002`) for auto-naming/provisioning.
  - Live leases are parsed from `/var/lib/misc/dnsmasq.leases`.
- **CLI:** `/ip dhcp-client ...`, `/ip dhcp-server ...`

---

## 6. Local DNS Resolver (`internal/dns`)

- **How it works:**
  - Powered by **`dnsmasq`** and configured via `/etc/debtik/dns/settings.json`.
  - Supports upstream forwarders (e.g., `1.1.1.1`, `8.8.8.8`), local static A/AAAA/CNAME records (used for internal services such as Reverse Proxy domains), cache size tuning, and allow-remote-requests control.
- **CLI:** `/ip dns print`, `/ip dns set servers=1.1.1.1,8.8.8.8`, `/ip dns static add name=app.local address=192.168.1.10`
