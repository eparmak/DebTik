# DebTik Neighbor Discovery (CDP, LLDP & MNDP)

DebTik provides unified Layer 2 neighbor discovery supporting **CDP** (Cisco Discovery Protocol), **LLDP** (Link Layer Discovery Protocol), and **MNDP** (MikroTik Neighbor Discovery Protocol, UDP port `5678`). Each protocol can be enabled or disabled independently via the Web UI, CLI, or REST API.

---

## Supported Protocols

| Protocol | Transport | Engine / Source |
| --- | --- | --- |
| **LLDP** | Ethernet (`0x88cc`) | `lldpd` + `lldpctl -f json` |
| **CDP** | Ethernet (`0x2000` SNAP) | `lldpd` CDP mode |
| **MNDP** | UDP `5678` broadcast | Native Go MNDP listener & advertiser |

---

## Configuration

Settings are stored in `/etc/debtik/neighbor.json`:

- `cdp_enabled`: Enable/disable CDP reception and advertisement.
- `lldp_enabled`: Enable/disable LLDP reception and advertisement.
- `mndp_enabled`: Enable/disable MNDP discovery and advertisement.

---

## CLI Reference

```routeros
# Show discovered neighbors across CDP, LLDP, and MNDP
/ip neighbor print

# View or change protocol settings
/ip neighbor settings print
/ip neighbor settings set cdp=yes lldp=yes mndp=yes
/ip neighbor settings set cdp=no
```

---

## REST API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/neighbors` | List discovered neighbors (interface, IP, MAC, identity, platform, protocol, age) |
| `GET` | `/api/neighbors/settings` | Get CDP/LLDP/MNDP enable flags |
| `POST` | `/api/neighbors/settings` | Update CDP/LLDP/MNDP enable flags |
