#!/usr/bin/env bash
set -euo pipefail

root_dir=$(cd "$(dirname "$0")/.." && pwd)
android_dir="$root_dir/android"
app_dir="$android_dir/app"
build_dir="$root_dir/build/android"
dist_dir="$root_dir/dist"
sdk_jar="/opt/android-sdk/android.jar"
r8_jar="/opt/android-sdk/r8.jar"
keystore="/opt/android-sdk/aerohub.keystore"

mkdir -p "$build_dir/gen" "$build_dir/classes" "$build_dir/dex" "$dist_dir"

printf "==> 1. Generating R.java with aapt...\n"
aapt package -f -m \
    -J "$build_dir/gen" \
    -M "$app_dir/src/main/AndroidManifest.xml" \
    -S "$app_dir/src/main/res" \
    -I "$sdk_jar" \
    --min-sdk-version 24 \
    --target-sdk-version 34 \
    --version-code 2 \
    --version-name "1.1.0"

printf "==> 2. Compiling Java sources with javac...\n"
javac -source 8 -target 8 \
    -cp "$sdk_jar" \
    -d "$build_dir/classes" \
    $(find "$build_dir/gen" "$app_dir/src/main/java" -name "*.java")

printf "==> 3. Converting bytecode to Dalvik DEX with D8...\n"
java -cp "$r8_jar" com.android.tools.r8.D8 \
    --lib "$sdk_jar" \
    --min-api 24 \
    --output "$build_dir/dex" \
    $(find "$build_dir/classes" -name "*.class")

printf "==> 4. Packaging initial APK with aapt...\n"
aapt package -f \
    -M "$app_dir/src/main/AndroidManifest.xml" \
    -S "$app_dir/src/main/res" \
    -I "$sdk_jar" \
    -F "$build_dir/unaligned.apk" \
    --min-sdk-version 24 \
    --target-sdk-version 34 \
    --version-code 2 \
    --version-name "1.1.0"

printf "==> 5. Adding classes.dex to APK...\n"
python3 - "$build_dir/unaligned.apk" "$build_dir/dex/classes.dex" <<'PY'
import sys, zipfile
apk_path, dex_path = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(apk_path, "a") as apk:
    with open(dex_path, "rb") as f:
        apk.writestr("classes.dex", f.read())
PY

printf "==> 6. Aligning APK with zipalign...\n"
zipalign -f -p 4 "$build_dir/unaligned.apk" "$build_dir/aligned.apk"

printf "==> 7. Signing APK with apksigner...\n"
output_apk="$dist_dir/aerohub-client-android.apk"
apksigner sign \
    --ks "$keystore" \
    --ks-pass pass:aerohub123 \
    --ks-key-alias aerohub \
    --key-pass pass:aerohub123 \
    --v1-signing-enabled true \
    --v2-signing-enabled true \
    --v3-signing-enabled true \
    --out "$output_apk" \
    "$build_dir/aligned.apk"

printf "==> 8. Verifying APK signature...\n"
apksigner verify -v "$output_apk"

printf "==> 9. Embedding Android APK into web static assets...\n"
cp "$output_apk" "$root_dir/internal/web/static/aerohub-client-android.apk"

printf "==> 10. Packaging Android source bundle...\n"
python3 - "$android_dir" "$dist_dir/aerohub-android-src.zip" <<'PY'
import pathlib, sys, zipfile
src_dir, target = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
    for item in src_dir.rglob("*"):
        if item.is_file() and not item.name.startswith("."):
            archive.write(item, item.relative_to(src_dir.parent))
PY

printf "Successfully built AeroHUB Android APK: %s (%d bytes)\n" "$output_apk" "$(stat -c%s "$output_apk")"
