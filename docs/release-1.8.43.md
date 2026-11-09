# DebTik 1.8.43

## AeroHUB Control URL certificate handling

- Adds a dropdown to select a CA certificate for verifying the HTTPS Control URL.
- Embeds only the selected public CA certificate in client profiles and central policy updates; the private key is never sent to clients.
- Adds an explicit option to ignore certificate verification for the Control URL.
- Prevents deletion of the CA while it is selected by AeroHUB.
- Rebuilds the downloadable Windows x64 client with custom CA trust and the ignore-verification option.

## Upgrade

Use **Updates → Check for updates** to install **1.8.43**. Set the CA/verification options in **VPN → AeroHUB**, save the policy, then download fresh client profiles and the Windows client.
