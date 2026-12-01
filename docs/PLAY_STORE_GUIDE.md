# Google Play Store Publishing Guide — AeroHUB (`eu.eparmak.aerohub`)

This guide covers the exact steps to build the signed `.aab` bundle and pass Google Play's `VpnService` & `ForegroundService` review for **AeroHUB**.

---

## 1. Build the Signed `.aab` (Android Studio / Gradle)

Google Play requires an **Android App Bundle (`.aab`)** signed with a permanent upload keystore (`targetSdk 35` is already configured in `android/app/build.gradle` and `AndroidManifest.xml`).

1. Copy the `android/` folder from this repository to your workstation with **Android Studio** installed (or clone `https://github.com/eparmak/DebTik.git` and open `android/`).
2. In Android Studio: **Build → Generate Signed Bundle / APK → Android App Bundle (`.aab`)**.
3. Create (or select) your permanent **Upload Keystore (`.jks`)** and **back it up safely** — losing this file prevents future updates on Google Play.
4. Select build variant **`release`** and generate `app-release.aab`.

---

## 2. Google Play Console Declarations

### A. Privacy Policy
- Host `docs/PRIVACY_POLICY.md` (for example via GitHub Pages or your own HTTPS domain) and enter its URL in **App Content → Privacy Policy**.

### B. `VpnService` Policy Declaration
Under **App Content → Sensitive Permissions / VpnService**:
- **Purpose:** Self-hosted encrypted VPN client connecting only to the user's own DebTik / AeroHUB server using AeroTUN v3 (Noise IKpsk2 + XChaCha20-Poly1305).
- **In-App Disclosure:** Already implemented in `MainActivity.java` (appears before `VpnService.prepare()` on first connect).
- **Ad Blocking / Traffic Monetization:** Select **No** (the app does not block ads, inject ads, or manipulate third-party traffic).

### C. Foreground Service (`specialUse`)
Under **App Content → Foreground Service Permissions**:
- Select **`specialUse`** (`AeroHUB VPN network tunnel service`).
- Upload a **15–20 second unlisted YouTube screen recording** showing:
  1. Opening AeroHUB
  2. Importing/selecting a profile
  3. Accepting the VPN disclosure & Android VPN prompt
  4. Tunnel reaching `CONNECTED` with the persistent notification visible.

### D. Data Safety Form
- **Does your app collect or share any of the required user data types?** → **No** (traffic is encrypted end-to-end only to the user's self-hosted server; no analytics or third-party SDKs are included).

---

## 3. Store Listing Assets Needed
- **App Icon:** `512 × 512` px PNG
- **Feature Graphic:** `1024 × 500` px PNG
- **Phone Screenshots:** Minimum 2 screenshots (e.g., Connected screen & Profile Import screen)
- **Short Description (≤ 80 chars):** `Encrypted AeroTUN v3 VPN client for self-hosted DebTik & AeroHUB servers.`
