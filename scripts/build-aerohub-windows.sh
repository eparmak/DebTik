#!/usr/bin/env bash
set -euo pipefail

root_dir=$(cd "$(dirname "$0")/.." && pwd)
version=$(tr -d '\r\n' < "$root_dir/VERSION")
work_dir=$(mktemp -d)
trap 'rm -rf "$work_dir"' EXIT
package_dir="$root_dir/dist/aerohub-client-windows-amd64"
archive="$root_dir/dist/aerohub-client-windows-amd64.zip"
mkdir -p "$package_dir"

# Wintun 0.14.1 from the official project distribution. SHA-256 is pinned to
# the value used by the upstream WireGuard for Windows build source.
wintun_zip="$work_dir/wintun-0.14.1.zip"
curl -fL --retry 2 --max-time 90 https://www.wintun.net/builds/wintun-0.14.1.zip -o "$wintun_zip"
echo '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51  '"$wintun_zip" | sha256sum --check --status

(cd "$root_dir" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags='-s -w -H=windowsgui' -o "$package_dir/aerohub-client.exe" ./cmd/aerohub-client)
python3 - "$wintun_zip" "$package_dir" <<'PY'
import pathlib, sys, zipfile
source = zipfile.ZipFile(sys.argv[1])
target = pathlib.Path(sys.argv[2])
for name in ("wintun/bin/amd64/wintun.dll", "wintun/LICENSE.txt"):
    (target / pathlib.Path(name).name).write_bytes(source.read(name))
PY
cat > "$package_dir/README.txt" <<TXT
AeroHUB Windows Client ($version)

1. Extract this folder and keep aerohub-client.exe beside wintun.dll.
2. Run aerohub-client.exe as Administrator (required to create the secure tunnel adapter).
3. Use the tray icon > Import client profile and select the JSON downloaded from DebTik > AeroHUB.
4. Click Connect. Route and DNS policy changes are checked every 20 seconds and applied automatically.
5. To use the HTTPS policy sync endpoint, trust the router's internal CA in Windows first.

The JSON profile contains private tunnel credentials and the client enrollment token.
Keep it private. Revoking/deleting the client in AeroHUB disables its tunnel endpoint
and policy token. Disconnect restores the Windows routes and DNS settings captured
when the tunnel started.

The bundled wintun.dll is the official Wintun 0.14.1 x64 userspace DLL. Its license
is included as LICENSE.txt. The Wintun kernel driver is installed by Windows when
the adapter is created; no WireGuard application is required.
TXT
python3 - "$package_dir" "$archive" <<'PY'
import pathlib, sys, zipfile
source, target = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
target.parent.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
    for item in sorted(source.iterdir()):
        archive.write(item, item.name)
PY
printf 'Built %s\n' "$archive"
cp "$archive" "$root_dir/internal/web/static/aerohub-client-windows-amd64.zip"
printf 'Embedded Windows client at internal/web/static/aerohub-client-windows-amd64.zip\n'
