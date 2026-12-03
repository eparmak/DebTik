#!/usr/bin/env bash
set -euo pipefail

# Prepare a minimal Debian Ports (ppc64) rootfs with prebuilt DebTik binaries
# for WatchGuard Firebox M200 (NXP QorIQ T1042, PowerPC64 big-endian).
#
# Usage: sudo ./scripts/prepare-m200-rootfs.sh /mnt/m200-root

if [[ $EUID -ne 0 ]]; then
  echo "Run as root" >&2
  exit 1
fi

target=${1:-}
if [[ -z $target ]]; then
  echo "Usage: $0 <mounted-rootfs-dir>" >&2
  echo "Example: $0 /mnt/m200" >&2
  exit 2
fi

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
for cmd in debootstrap chroot; do
  command -v "$cmd" >/dev/null || { echo "Missing command: $cmd (install debootstrap & qemu-user-static)" >&2; exit 1; }
done

keyring=/usr/share/keyrings/debian-ports-archive-keyring.gpg
[[ -f $keyring ]] || { echo "Missing $keyring (apt install debian-ports-archive-keyring)" >&2; exit 1; }

if [[ ! -x "$repo_root/bin/debtik-ppc64" || ! -x "$repo_root/bin/debtik-cli-ppc64" ]]; then
  echo "Building DebTik ppc64 binaries..."
  CGO_ENABLED=0 GOOS=linux GOARCH=ppc64 go build -trimpath -ldflags="-s -w" -o "$repo_root/bin/debtik-ppc64" "$repo_root/cmd/server"
  CGO_ENABLED=0 GOOS=linux GOARCH=ppc64 go build -trimpath -ldflags="-s -w" -o "$repo_root/bin/debtik-cli-ppc64" "$repo_root/cmd/debtik-cli"
fi

mkdir -p "$target"
echo "Bootstrapping Debian Ports (ppc64 sid) into $target..."
debootstrap --arch=ppc64 \
  --variant=minbase \
  --keyring="$keyring" \
  --include=systemd-sysv,udev,openssh-server,iproute2,isc-dhcp-client,kmod,nano,ca-certificates,curl,watchdog \
  sid "$target" http://deb.debian.org/debian-ports

echo "Configuring Firebox M200 serial console, watchdog & hostname..."
echo "firebox-m200" > "$target/etc/hostname"
chroot "$target" systemctl enable serial-getty@ttyS0.service || true
if [[ -f "$target/etc/watchdog.conf" ]]; then
  sed -i 's|^#watchdog-device[[:space:]]*=.*|watchdog-device = /dev/watchdog|' "$target/etc/watchdog.conf" || true
fi
chroot "$target" systemctl enable watchdog.service || true

echo "Staging DebTik source + ppc64 binaries into $target/opt/debtik-src..."
mkdir -p "$target/opt/debtik-src/bin"
cp -a "$repo_root/install.sh" "$repo_root/VERSION" "$repo_root/go.mod" "$repo_root/go.sum" "$target/opt/debtik-src/"
cp -a "$repo_root/scripts" "$repo_root/systemd" "$target/opt/debtik-src/"
cp -a "$repo_root/bin/debtik-ppc64" "$repo_root/bin/debtik-cli-ppc64" "$target/opt/debtik-src/bin/"

cat <<'EOF'

[OK] Firebox M200 Debian ppc64 rootfs staged!
Next steps:
  1. Set root password inside chroot:
       sudo chroot <target> passwd
  2. Copy your M200-compatible PowerPC64 kernel (uImage/Image), M200 .dtb, and NXP FMan microcode
     to the boot partition, and install kernel modules into <target>/lib/modules/.
  3. Boot the M200 via serial (115200 8N1) with U-Boot bootargs:
       root=/dev/mmcblk0p2 rw rootwait console=ttyS0,115200
  4. Once booted on the M200, run:
       sudo /opt/debtik-src/install.sh
EOF
