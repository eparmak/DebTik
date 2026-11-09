# DebTik 1.8.38

## AeroHUB Windows client

- Fixes pushed DNS setup to target the Wintun adapter by interface index and include actionable PowerShell error output.
- Changes the tray icon to green when a recent AeroTUN peer handshake confirms the tunnel is connected.
- Adds a tray menu selector for multiple saved client profiles and migrates the previous single-profile configuration automatically.
- Rebuilds the downloadable Windows x64 package with these changes.

## Upgrade

Use **Updates → Check for updates** to install version **1.8.38**. After upgrading, download the Windows client again from **VPN → AeroHUB**. Existing imported profiles are migrated automatically on first launch.
