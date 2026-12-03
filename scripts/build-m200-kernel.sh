#!/usr/bin/env bash
set -euo pipefail

# Cross-compile a Linux kernel (corenet64_smp + DPAA + Watchdog + DebTik netfilter/VPN)
# for WatchGuard Firebox M200 (NXP QorIQ T1042, ppc64 big-endian).
#
# Prerequisites on x86_64 Debian/Ubuntu:
#   sudo apt install -y build-essential bc bison flex libssl-dev libelf-dev \
#     gcc-powerpc64-linux-gnu u-boot-tools curl xz-utils
#
# Usage:
#   ./scripts/build-m200-kernel.sh [KERNEL_VERSION] [ROOTFS_DIR]
#   Example: sudo ./scripts/build-m200-kernel.sh 6.6.63 /mnt/m200

kver=${1:-6.6.63}
rootfs_dir=${2:-}
repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
out_dir="$repo_root/dist/m200-kernel-$kver"

for cmd in powerpc64-linux-gnu-gcc mkimage make curl tar; do
  command -v "$cmd" >/dev/null || { echo "Missing command: $cmd" >&2; exit 1; }
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

major=${kver%%.*}
tarball="linux-${kver}.tar.xz"
url="https://cdn.kernel.org/pub/linux/kernel/v${major}.x/${tarball}"

echo "Downloading Linux $kver from $url..."
curl --fail --location --retry 3 "$url" -o "$work/$tarball"
tar -C "$work" -xf "$work/$tarball"
ksrc="$work/linux-$kver"

cd "$ksrc"
echo "Configuring corenet64_smp_defconfig + m200-kernel.config..."
make ARCH=powerpc CROSS_COMPILE=powerpc64-linux-gnu- corenet64_smp_defconfig
./scripts/kconfig/merge_config.sh -m .config "$repo_root/scripts/m200-kernel.config"
make ARCH=powerpc CROSS_COMPILE=powerpc64-linux-gnu- olddefconfig

jobs=$(nproc 2>/dev/null || echo 4)
echo "Building kernel, modules, and reference DTB (-j$jobs)..."
make -j"$jobs" ARCH=powerpc CROSS_COMPILE=powerpc64-linux-gnu- uImage modules fsl/t1042rdb.dtb

mkdir -p "$out_dir"
cp -a arch/powerpc/boot/uImage "$out_dir/uImage"
cp -a arch/powerpc/boot/dts/fsl/t1042rdb.dtb "$out_dir/t1042rdb.dtb"
cp -a .config "$out_dir/kernel.config"

if [[ -n $rootfs_dir ]]; then
  echo "Installing kernel modules into $rootfs_dir..."
  make ARCH=powerpc CROSS_COMPILE=powerpc64-linux-gnu- INSTALL_MOD_PATH="$rootfs_dir" modules_install
fi

cat <<EOF

[OK] M200 kernel artifacts ready in: $out_dir
  - uImage       (PowerPC64 Book-E kernel for U-Boot)
  - t1042rdb.dtb (Reference DTB; prefer your stock WatchGuard M200 .dtb if extracted)
  - kernel.config

Remember to also copy your extracted WatchGuard M200 .dtb and NXP FMan microcode
(fsl_fman_ucode_t1040_*.bin) to the boot partition before booting!
EOF
