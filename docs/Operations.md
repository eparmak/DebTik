# Certificates, Diagnostics, Backup & Updates

## 1. Certificate Manager (`internal/certs`)
- **How it works:** Manages X.509 certificates and private keys under `/etc/debtik/certs/` (`certs.json`). Supports self-signed/internal CA generation, PEM/key import, and automated **Let's Encrypt (ACME)** issuance/renewal. Certificates are shared by `www-ssl` (HTTPS Web UI) and the Reverse Proxy SNI engine.
- **CLI:** `/certificate print`, `/certificate import ...`, `/certificate export ...`

---

## 2. Diagnostic Tools & Bandwidth Test (`internal/tools`, `internal/bwtest`)
- **Tools (`internal/tools`):**
  - Built-in **Ping**, **Traceroute**, **MTR** (streaming live SSE results to Web UI), **DNS Lookup**, and **TCP Port Probe** (`/api/tools/*`, `/tool ping <host>`, `/tool traceroute <host>`).
- **Bandwidth Test (`internal/bwtest`):**
  - Embedded TCP/UDP throughput & jitter server on port **`2000`** (RouterOS-style bandwidth test client & server). Supports bidirectional, TX, and RX measurements with real-time streaming to the Web UI and `/tool bandwidth-test <host>`.

---

## 3. Backup & Restore (`internal/backup`)
- **How it works:**
  - Creates compressed archive snapshots of the entire `/etc/debtik/` configuration tree (including firewall, routing, VPN keys, certificates, users, DHCP/DNS, and reverse proxy rules).
  - Restore extracts the archive back to `/etc/debtik/` and triggers subsystem reload/service restart.
- **API:** `/api/backup/list`, `/api/backup/create`, `/api/backup/download/{name}`, `/api/backup/restore`

---

## 4. RouterOS-Style CLI & `/export` (`internal/cli`)
- **Interfaces:**
  - **SSH CLI:** Embedded SSH server on port **`2222`** (`internal/cli/ssh.go`).
  - **Telnet / `debtik-cli`:** TCP listener on port **`8282`** (`internal/cli/telnet.go`, `cmd/debtik-cli`).
- **Features:**
  - Tab auto-completion (`internal/cli/completer.go`) and syntax-highlighted output.
  - **`/export` (`internal/cli/export.go`):** Generates a full reproducible RouterOS-style configuration script covering interfaces, VLANs, bridges, bonding, WireGuard, NordVPN, VXLAN, EoIP, IP addresses, routes, firewall, NAT, mangle, reverse proxy, DHCP/DNS, BGP/OSPF, and routing filters.

---

## 5. Git OTA Updates (`scripts/debtik-update`, `internal/api/update_handlers.go`)
- **How it works:**
  - Configuration is stored in `/var/lib/debtik/update/config.json` (`repository`, `branch`, `tls_key_pin`).
  - **Check Releases:** Runs `git ls-remote --tags` against the configured repository and compares `vMAJOR.MINOR.PATCH` tags against the running `VERSION`.
  - **Install:** Clones the selected release into `/var/lib/debtik/update`, builds `debtik` and `debtik-cli` from source (or installs prebuilt `ppc64`/`ppc64le` binaries when present on PowerPC appliances), saves the previous binaries in `/var/lib/debtik/update/previous/`, atomically swaps `/usr/local/bin/debtik` & `debtik-cli`, restarts `debtik.service`, and verifies the service stays active.
  - **Rollback:** If build or startup fails (or if triggered manually via **Restore previous version**), `debtik-update rollback` restores the previous binaries and iptables state.
