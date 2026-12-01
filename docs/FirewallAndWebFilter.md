# Firewall & Web Content Filtering

## 1. Native Linux Firewall (`internal/firewall`)

DebTik manages native Linux **`iptables` / `ip6tables`** and **`ipset`** without wrapper daemons (no `ufw` or `firewalld`).

- **How it works:**
  - Rules are stored in `/etc/debtik/firewall/{filter,nat,mangle,address_lists}.json` and GeoIP settings in `/etc/debtik/firewall/geoip/config.json`.
  - DebTik owns dedicated chains (`DT_filter_INPUT`, `DT_filter_FORWARD`, `DT_filter_OUTPUT`, `DT_nat_PREROUTING`, `DT_nat_POSTROUTING`, `DT_mangle_*`) hooked from the top-level netfilter chains (`-m comment --comment "debtik:hook"`).
  - **Atomic Address Lists & GeoIP (`ipset`):** Address Lists and GeoIP country CIDR lists are loaded into kernel `ipset` sets using atomic `create` + `swap` operations (`ipset_atomic.go`), avoiding packet drops during updates.
  - **Drag-and-Drop Reordering & Counters:** Filter, NAT, and Mangle rules support live reordering (`/api/firewall/{table}/reorder`) and live packet/byte counters parsed from `iptables -L -v -n -x`.
  - **Conntrack:** Exposes active connection tracking entries (`/api/firewall/conntrack`) and allows flushing/filtering flows.
- **CLI:** `/ip firewall filter ...`, `/ip firewall nat ...`, `/ip firewall mangle ...`, `/ip firewall address-list ...`

---

## 2. Web & Content Filtering (`internal/webfilter`)

DebTik includes a high-speed domain and category filtering engine (`internal/webfilter`).

- **How it works:**
  - **Domain Trie:** On startup, `webfilter.Manager` loads categorized domain feeds (Ads/Trackers, Adult, Gambling, Gaming, Malware, Social Media, Streaming from `/etc/debtik/webfilter/categories/*.txt`) into an in-memory **Trie** (~2M+ domains) for sub-microsecond lookups.
  - **DNS Interception (`:5354`):** Runs an internal UDP DNS filter server on port `5354` and redirects client DNS queries (UDP/TCP port `53`) via `iptables -t nat` (`DEBTIK_WEBFILTER` in `PREROUTING`) when enabled.
  - **Policy Enforcement:** Evaluates per-subnet/client policies, custom allow/block domain lists, and **SafeSearch** enforcement (rewriting search engine domains to SafeSearch VIPs).
  - **Forward Hook (`DEBTIK_WF_FORWARD`):** Blocks or logs disallowed connections and streams live query logs to the Web UI.
- **Config:** `/etc/debtik/webfilter/config.json`
- **CLI:** `/webfilter print`, `/webfilter enable`, `/webfilter disable`, `/webfilter category ...`
