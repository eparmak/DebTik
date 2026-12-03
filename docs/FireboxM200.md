# WatchGuard Firebox M200 (`ppc64`) Installation Guide

DebTik includes experimental **PowerPC 64-bit big-endian (`ppc64`)** support for the **WatchGuard Firebox M200** (NXP / Freescale QorIQ T1042, e5500 cores).

> **Important Hardware Note:** Unlike x86 WatchGuard models (e.g. XTM 5xx/8xx, M270/M370/M470), the Firebox M200 uses U-Boot, an internal MicroSD card, and NXP DPAA/FMan Ethernet hardware. You must provide a compatible PowerPC64 kernel, M200 Device Tree (`.dtb`), and NXP FMan microcode so the NICs initialize at boot.

---

## 1. Cross-Compile DebTik for `ppc64`

On any Linux/x86_64 machine with Go installed:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=ppc64 go build -trimpath -ldflags="-s -w" -o bin/debtik-ppc64 ./cmd/server
CGO_ENABLED=0 GOOS=linux GOARCH=ppc64 go build -trimpath -ldflags="-s -w" -o bin/debtik-cli-ppc64 ./cmd/debtik-cli
```

---

## 2. Prepare the Debian Ports (`ppc64`) MicroSD RootFS

On an x86_64 Debian/Ubuntu host:

```sh
sudo apt-get update
sudo apt-get install -y debootstrap qemu-user-static debian-ports-archive-keyring
```

Mount your formatted MicroSD root partition (e.g. `/mnt/m200`) and run the helper script:

```sh
sudo ./scripts/prepare-m200-rootfs.sh /mnt/m200
sudo chroot /mnt/m200 passwd
```

`prepare-m200-rootfs.sh` bootstraps a minimal Debian Ports (`sid`, `http://deb.debian.org/debian-ports`) `ppc64` system, enables `serial-getty@ttyS0.service` (115200 8N1), and stages the DebTik repository + prebuilt `ppc64` binaries into `/opt/debtik-src`.

---

## 3. Cross-Compile the M200 Kernel (`corenet64_smp` + DPAA + Watchdog)

On your x86_64 Debian/Ubuntu build host:

```sh
sudo apt-get install -y build-essential bc bison flex libssl-dev libelf-dev \
  gcc-powerpc64-linux-gnu u-boot-tools curl xz-utils
sudo ./scripts/build-m200-kernel.sh 6.6.63 /mnt/m200
```

This applies `scripts/m200-kernel.config` (`CONFIG_FSL_DPAA_ETH`, `CONFIG_BOOKE_WDT`, `CONFIG_CRYPTO_DEV_FSL_CAAM`, `CONFIG_NF_TABLES`, `CONFIG_IP_NF_IPTABLES`, `CONFIG_WIREGUARD`, `CONFIG_BRIDGE`, `CONFIG_VLAN_8021Q`, etc.), outputs `dist/m200-kernel-6.6.63/uImage`, and installs kernel modules into `/mnt/m200/lib/modules/`.

1. Copy `uImage`, your extracted **stock WatchGuard M200 `.dtb`** (preferred over reference `t1042rdb.dtb`), and the **NXP FMan microcode** (`fsl_fman_ucode_t1040_*.bin`) to the MicroSD boot partition.
2. Connect via serial console (`115200 8N1`) and configure U-Boot `bootargs`:

```text
root=/dev/mmcblk0p2 rw rootwait console=ttyS0,115200
```

---

## 4. Install DebTik on the Booted M200

Once booted into Debian `ppc64` on the Firebox M200:

```sh
sudo /opt/debtik-src/install.sh
```

- `install.sh` and `scripts/install-dependencies.sh` automatically detect `ppc64`, install the required Debian networking packages (`bird2`, `nftables`/`iptables`, `wireguard-tools`, `dnsmasq`, `strongswan`, `lldpd`, `mstpd`, `ulogd2`, etc.), and install the prebuilt `bin/debtik-ppc64` & `bin/debtik-cli-ppc64` binaries without requiring a Go compiler on the appliance.
- Future OTA updates via `debtik-update` also use prebuilt `ppc64` binaries when present in the cloned release tag.
