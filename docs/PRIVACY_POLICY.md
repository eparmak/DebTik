# Privacy Policy — AeroHUB VPN Client

**Effective Date:** December 1, 2026  
**Application:** AeroHUB (`eu.eparmak.aerohub`)

## 1. Overview
AeroHUB is an open-source client application for connecting to user-managed **DebTik / AeroHUB** VPN servers using the AeroTUN v3 protocol (Noise IKpsk2 with XChaCha20-Poly1305 encryption).

## 2. Data Collection & Usage
- **No Personal Data Collected:** AeroHUB does **not** collect, store, sell, or share personal information, analytics, crash telemetry, advertising IDs, or browsing history.
- **No Third-Party Servers:** All VPN traffic is encrypted on your device and transmitted **exclusively** to the self-hosted AeroHUB server endpoint configured in the profile you import.
- **Local Storage Only:** Your imported VPN connection profile (server endpoint, public/private keys, DNS, and routing configuration) is stored locally in private app storage on your device.

## 3. Android `VpnService` Usage
AeroHUB uses the Android `VpnService` API solely to create a secure, encrypted Layer 3 network tunnel between your Android device and your configured AeroHUB server. No traffic is inspected, monetized, or routed through third-party proxies.

## 4. Permissions
- `INTERNET` & `ACCESS_NETWORK_STATE`: Required to establish and maintain the encrypted UDP tunnel and detect network transitions for automatic reconnection.
- `FOREGROUND_SERVICE` & `FOREGROUND_SERVICE_SPECIAL_USE`: Required by Android to keep the VPN tunnel active in the background with a persistent status notification.
- `POST_NOTIFICATIONS`: Used only to display the active VPN connection status notification.

## 5. Contact
For questions or support regarding AeroHUB, please open an issue at:  
https://github.com/eparmak/DebTik
