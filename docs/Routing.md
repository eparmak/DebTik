# Routing, SD-WAN & Dynamic Routing

DebTik separates **Static/Policy Routing** (Linux kernel FIB), **SD-WAN** (multi-WAN SLA & `fwmark` load balancing), and **Dynamic Routing** (BIRD 2 & FRR).

---

## 1. Static Routes, Policy Rules & Custom Tables (`internal/routing`)

- **How it works:**
  - Directly manages kernel routing tables (`ip route`), custom table mappings (`/etc/iproute2/rt_tables`), and policy routing rules (`ip rule`).
  - Persists configuration in `/etc/debtik/routing/static_routes.json`, `policy_rules.json`, and `custom_tables.json`.
  - Routes and rules are reconciled cleanly with Netlink on changes and startup.
- **CLI:** `/ip route print`, `/ip route add dst-address=10.20.0.0/16 gateway=192.168.1.254`, `/routing rule ...`, `/routing table ...`

---

## 2. SD-WAN (`internal/sdwan`)

- **How it works:**
  - Groups multiple WAN/tunnel interfaces into load-balanced or failover SD-WAN pools (`/etc/debtik/sdwan.json`).
  - **Health / SLA Probing:** Periodically probes targets (ICMP / TCP) through each member interface to measure latency, jitter, and packet loss. Dead or degraded members are automatically pulled from active rotation.
  - **Traffic Steering (`DEBTIK_SDWAN`):**
    - Installs `iptables -t mangle` rules in the `DEBTIK_SDWAN` chain on `PREROUTING`.
    - Skips local/private destinations (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, etc.) and marks WAN-bound connections with **`fwmark` (`0x5d01`, `0x5d02`, ...)** + **`CONNMARK`** so flows stay pinned to their chosen WAN.
    - Each `fwmark` is matched by an `ip rule` at priority **`2201+`** pointing to dedicated routing tables **`1101+`**.
- **CLI:** `/sdwan print`, `/sdwan member ...`

---

## 3. Dynamic Routing (`internal/dynamicrouting`)

DebTik uses **BIRD 2** (`/etc/bird/bird.conf`) for **BGP, OSPF, RIP, BFD, Babel, and IPv6 RAdv**, and **FRR (`eigrpd`)** (`/etc/frr/frr.conf`) for **EIGRP**. All configuration is stored in `/etc/debtik/routing/dynamic.json`.

- **How BIRD 2 Integration Works:**
  - On every save/change, `dynamicrouting.Manager` renders `/etc/bird/bird.conf.new`, validates syntax via `bird -p -c /etc/bird/bird.conf.new`, atomically renames it to `/etc/bird/bird.conf`, and reloads live without dropping sessions via `birdc configure`.
  - **Kernel Blackhole Routes:** For BGP advertised networks (`bgp_networks` and per-peer `output_networks`), DebTik installs `blackhole` kernel routes with `metric 255` so BIRD always has a valid RIB entry to originate prefixes while local/connected routes (`metric 0`) take precedence.
  - **Concurrency & Timeouts:** All `birdc` and `vtysh` telemetry queries run outside `RWMutex` locks with 3-second `context.WithTimeout` guards to prevent lock contention or CLI/UI hangs.
- **Supported Protocols:**
  - **BGP:** Multi-instance / multi-AS peers, `local_as`, `remote_as`, multihop, `next-hop-self`, `default-originate`, `in_filter` / `out_filter`, `output_networks`.
  - **OSPF:** Multi-instance OSPFv2, areas (`default`, `stub`, `nssa`), area ranges, interface templates (cost, priority, auth, hello/dead intervals), static neighbors, live LSADB & routes.
  - **RIP / RIPng:** Instances, interfaces, neighbors, routes.
  - **BFD:** Sub-second link failure detection (`bfd_main`) shared by BGP/OSPF.
  - **Babel:** Mesh distance-vector routing (`wired`/`wireless`, `rxcost`, `in_filter`/`out_filter`).
  - **IPv6 RAdv:** ICMPv6 Router Advertisements & RDNSS.
  - **EIGRP (FRR):** Managed via `vtysh`, with AS, router-id, interfaces, networks, K-values, variance, and topology/neighbor inspection.
- **CLI:** `/routing bgp ...`, `/routing ospf ...`, `/routing rip ...`, `/routing bfd ...`, `/routing babel ...`, `/routing radv ...`, `/routing eigrp ...`
