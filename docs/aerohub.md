# AeroHUB

AeroHUB is the centralized provisioning and policy manager for multiple AeroTUN
v3 remote users. It creates a unique AeroTUN v3 identity, PSK, overlay address,
UDP listener and Linux tunnel interface for each client. The cryptographic data
plane is the existing pinned-identity AeroTUN v3 protocol.

## Configure the hub

In **VPN → AeroHUB**, set:

- **Public UDP hostname/IP** clients can reach.
- **HTTPS control URL** clients use to fetch policy updates, including its port.
- Optionally select a trusted CA certificate for the Control URL. The selected
  public CA certificate is embedded in client profiles; its private key is never
  distributed. By default clients use the Windows/system trust store.
- **Ignore certificate verification** is available for exceptional cases. It
  disables HTTPS server identity validation and should only be enabled when the
  risk is understood.
- **Tunnel address pool**, an IPv4 prefix from `/8` through `/30` when a shared gateway is configured (legacy mode without a gateway remains `/16` through `/24`).
- **Hub gateway IP**, an unused host address inside that pool. Saving this
  creates a shared Linux interface named `aerohub` on the router with the pool
  mask. AeroHUB clients then receive distinct host addresses from the same
  pool and use this common address as their tunnel peer/gateway. Keep this pool
  separate from the pushed LAN routes. Changing the pool or gateway requires
  removing existing AeroHUB clients first.
- **First UDP port** for per-client listeners and the local bind address.
- **Pushed IPv4 routes** (CIDRs) and **pushed DNS servers** (IPv4/IPv6 addresses).

Allow the allocated UDP port range through the host and upstream firewall/NAT.
The active router must have IP forwarding and firewall policy that permits the
intended client-to-LAN traffic. With a gateway IP configured, each client gets
a host route to its own `/32` address through its dedicated AeroTUN interface;
the shared `aerohub` interface carries the gateway IP and pool mask. If the
gateway field is empty, the legacy per-client `/30` allocation remains active.

Add a client in the same page and save the downloaded JSON profile securely.
Profiles hold the client's private key and policy token. Deleting a client
removes its AeroTUN listener; disabling it stops the listener and rejects policy
sync.

## Windows client

Build a package on Linux/macOS with Go, `curl`, Python 3 and SHA-256 tools:

```sh
./scripts/build-aerohub-windows.sh
```

The output is `dist/aerohub-client-windows-amd64.zip`. Extract the entire package
and keep `aerohub-client.exe` beside `wintun.dll`. Start the application as
Administrator, import the client's JSON from the tray menu, and connect. The app
requests UAC elevation when connecting if it is not already running as
Administrator. It uses Windows Wintun and PowerShell networking cmdlets to assign the address,
install pushed routes, apply pushed DNS, and restore the saved network settings
on disconnect. Imported profiles are saved separately under the AeroHUB user
configuration directory and can be selected from the tray menu. The tray icon
turns green after a recent peer handshake. It polls the HTTPS control endpoint every 20 seconds; route/DNS
policy revisions are applied by restarting the tunnel. By default it validates
HTTPS against the Windows/system trust store; if a private CA is selected in the
hub policy, that public CA is bundled in the profile and added to system roots.
DNS command failures include the
PowerShell output in the client error and `client.log` to help identify Windows
permissions or adapter issues. A temporary DNS resolution failure is retried
automatically every 10 seconds.
On the first endpoint lookup failure, the elevated client flushes the Windows
DNS cache once before retrying, to recover from cached negative answers.

Pushed DNS is assigned to the Wintun interface using `Set-DnsClientServerAddress`
without an address-family option (the Windows cmdlet does not expose that
parameter). The existing DNS servers are captured and restored on disconnect.

Profile import accepts both a standalone client profile and the `profile` object
inside the AeroHUB client-creation API response. If a profile is incomplete, the
client names the missing field instead of showing a generic validation error.
Client secrets are saved in a disk-only format and remain hidden from the client
list API. Legacy clients missing persisted credentials are repaired when their
profile is downloaded; import that newly downloaded profile to reconnect.

## Android client

Build the package or use the embedded APK:

```sh
./scripts/build-aerohub-android.sh
```

The output is `dist/aerohub-client-android.apk` (and `dist/aerohub-android-src.zip`).
The signed APK is also served directly by the router web interface at
`/aerohub-client-android.apk` and downloadable from **VPN → AeroHUB**.

Install the APK on Android 8.0+ (API 26+). Tap **Import .json** to select the downloaded
client profile or tap **Paste Config** to paste its JSON text. Tap **Connect** to start
the Android `VpnService` tunnel. Realtime stats, live data rate, and Adaptive LZ4
compression status are displayed on the main dashboard and ongoing system notification.

## Important design detail

The current AeroHUB address pool and pushed-route policy are IPv4-only. The current AeroTUN v3 transport pins one peer per tunnel listener. AeroHUB
therefore centrally manages multiple isolated UDP listeners and tunnel
interfaces, rather than multiplexing every user through one UDP socket. Route
and DNS policy are shared centrally and pushed through the authenticated HTTPS
control endpoint. A later protocol revision can consolidate those data-plane
listeners if a single shared UDP port is a hard requirement.
