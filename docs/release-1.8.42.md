# DebTik 1.8.42

## AeroHUB Windows DNS recovery

- Flushes the Windows DNS client cache once after the first endpoint lookup failure, then retries the connection.
- Logs whether the cache flush succeeded and includes any `ipconfig` error output.
- Rebuilds the downloadable Windows x64 client package.

## Upgrade

Use **Updates → Check for updates** to install **1.8.42**, then download the Windows client again from **VPN → AeroHUB**.
