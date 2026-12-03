# Architecture & Core Services

**DebTik** (`DebianGateway`) is a modular network router and security appliance written in Go (`CGO_ENABLED=0`) for **Debian 13 (AMD64, ARM64 & experimental PPC64)**. A single controller binary (`/usr/local/bin/debtik`) orchestrates Linux kernel networking and system daemons while exposing an embedded Web UI, authenticated REST API, SSH shell, and Telnet CLI.

---

## 1. Binaries & Systemd Units

| Component | Path | Purpose |
| --- | --- | --- |
| **Controller Daemon** | `/usr/local/bin/debtik` | Runs HTTP/HTTPS Web UI, REST API, SSH/Telnet CLI, and all subsystem managers |
| **Standalone CLI** | `/usr/local/bin/debtik-cli` | Connects to local/remote Telnet CLI (`127.0.0.1:8282`), supports interactive & `-c` one-shot mode |
| **Interface Naming Helper** | `/usr/local/libexec/debtik-ifnames` | Applies persistent interface names from `/etc/debtik/metadata.json` before network startup |
| **OTA Updater Helper** | `/usr/local/libexec/debtik-update` | Clones Git releases, builds binaries, swaps atomically, verifies health, and supports rollback |
| **Main Service** | `/etc/systemd/system/debtik.service` | Runs `/usr/local/bin/debtik` as `root` with `Restart=always` and `LimitNOFILE=65535` |
| **Pre-Network Unit** | `/etc/systemd/system/debtik-ifnames.service` | Runs `debtik-ifnames` before interfaces come up |

---

## 2. Configuration Storage (`/etc/debtik/`)

All configuration is persisted locally as JSON under `/etc/debtik/` (never committed to Git):

- **Core & Access:** `users.json`, `services.json`, `metadata.json`, `neighbor.json`, `vrrp.json`, `bridge.json`, `sdwan.json`, `reverse_proxy.json`
- **DHCP & DNS:** `dhcp_clients.json`, `dhcp_server.json`, `dns/settings.json`
- **Certificates:** `certs/certs.json`, `certs/*.crt`, `certs/*.key`
- **Routing:** `routing/dynamic.json`, `routing/static_routes.json`, `routing/policy_rules.json`, `routing/custom_tables.json`
- **Firewall & WebFilter:** `firewall/{filter,nat,mangle,address_lists}.json`, `firewall/geoip/config.json`, `webfilter/config.json`
- **VPN:** `vpn/nordvpn.json`, `vpn/wireguard_{interfaces,peers}.json`, `vpn/aerotun_instances.json`, `vpn/aerohub.json`, `vpn/{ipsec,eoip,vxlan}.json`, `vpn/{l2tp,pptp,pppoe}_instances.json`, `vpn/ppp_{profiles,secrets}.json`

---

## 3. Authentication & Users (`internal/auth`)

- **Password Storage:** Passwords are hashed using **bcrypt** and stored in `/etc/debtik/users.json`.
- **First Boot Initialization:** On a fresh installation where `/etc/debtik/users.json` does not exist, `auth.NewManager` automatically initializes a default **`admin`** user with password **`admin`** (`role: full`).
- **Roles:**
  - `full`: Full read/write access (required for AeroTUN, system updates, user management, and CLI tools).
  - `write`: Can inspect and modify standard network/routing/firewall configuration.
  - `read`: Read-only monitoring across Web UI, API, and CLI.
- **Sessions:** Web/API logins issue session tokens validated on every `/api/*` request (except `/api/auth/login`).

---

## 4. Management Services (`internal/services`)

Configured in `/etc/debtik/services.json` and managed via **System → Services** or `/ip service`:

| Service | Default Port | Protocol | Description |
| --- | --- | --- | --- |
| `www` | `80` | HTTP | Web UI & REST API (also shares port with Reverse Proxy when enabled) |
| `www-ssl` | `443` | HTTPS | TLS Web UI & Reverse Proxy using certificates from `/etc/debtik/certs/` |
| `ssh` | `2222` | SSH | Embedded RouterOS-style SSH CLI (`ssh_host_ed25519_key`) |
| `telnet` | `8282` | TCP | Telnet CLI & `debtik-cli` backend |
| `bwtest` | `2000` | TCP/UDP | Built-in throughput & jitter test server |

---

## 5. Logging & SafeApply (`internal/logging`, `internal/safeapply`)

- **Logging:** DebTik captures in-process topic logs and merges them with `journalctl` into structured categories (`Authentication`, `System`, `Routing`, `Kernel`, `Firewall`, `VPN`, `Network`, `Web & Proxy`) with normalized package attribution (`bird`, `wireguard`, `ulogd2`, `dnsmasq`, `sshd`, etc.), streaming live to the Web UI (**System → Logs**) and `/log print`.
- **SafeApply:** Critical network/firewall changes can be applied with automatic confirmation timers (`safeapply`), reverting to the previous snapshot if connectivity is lost before confirmation.
