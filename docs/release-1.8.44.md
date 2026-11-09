# DebTik 1.8.44

## AeroHUB credential persistence and recovery

- Persists AeroHUB PSKs, client private keys and policy tokens in the protected on-disk state while keeping them out of the client list API.
- Detects legacy client records whose secrets were lost on restart and safely reissues the client identity, PSK and control token when its profile is downloaded.
- Updates the corresponding AeroTUN peer atomically and warns in the UI that the newly issued profile must be imported on the client.
- Adds profile readiness status to the AeroHUB client list.

## Upgrade

Use **Updates → Check for updates** to install **1.8.44**. For any client marked **Profile credentials need renewal**, download/reissue its profile and import it again in the Windows app.
