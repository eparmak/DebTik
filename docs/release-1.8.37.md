# DebTik 1.8.37

## New features

- Adds AeroHUB centralized AeroTUN client provisioning with per-client tunnel interfaces, downloadable Windows x64 client package, and centrally pushed IPv4 routes and DNS.
- Shows the router and client public keys in the AeroHUB client list. Private keys and enrollment tokens remain in the protected client profile.
- Adds certificate and CA certificate downloads from the Certificates page.
- Adds reverse proxy backend load balancing/failover and WebSocket keepalive/handshake diagnostics in the system journal.

## Upgrade

Use **Updates → Check for updates** on each appliance and install version **1.8.37**. For paired AeroTUN endpoints, update one side first and verify the tunnel before updating the other.

The Windows AeroHUB client is available in the AeroHUB page after upgrading. It requires Windows x64 and administrator privileges to install the tunnel adapter.
