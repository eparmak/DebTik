# DebTik 1.8.46

## AeroHUB shared gateway

- Adds a Hub gateway IP field. The router creates a managed `aerohub` interface
  using that address and the mask from the tunnel address pool.
- Allocates unique client IPs from the configured pool and routes each client
  `/32` through its own tunnel interface.
- Installs the peer route through the tunnel on Windows and removes it when the
  client disconnects.
- Allows pushed LAN route sources through the AeroTUN receive policy and checks
  that the overlay pool does not overlap pushed routes.
- Preserves the existing per-client `/30` behavior when no gateway IP is set.

## Upgrade

Upgrade to **1.8.46**, then open **VPN → AeroHUB** and enter a gateway IP inside
the tunnel address pool (for example `10.230.0.1` for `10.230.0.0/16`). Existing
clients must be removed before changing the pool or enabling/changing the
gateway. Recreate client profiles after saving the gateway policy.
