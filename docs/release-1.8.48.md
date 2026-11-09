# DebTik 1.8.48

## AeroHUB overlay pool and aggregate routes

- Allows a broad pushed aggregate such as `192.168.0.0/16` to contain a more
  specific AeroHUB pool such as `192.168.254.0/24`. The client pool route is
  more specific and wins by longest-prefix matching.
- Continues to reject an existing route equal to or more specific than the
  pool, preventing collisions with routed LANs and peers.

## Upgrade

Use `192.168.254.0/24` with gateway `192.168.254.1` when that prefix is unused
by routed networks. Recreate client profiles after saving the gateway.
