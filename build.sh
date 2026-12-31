#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
NDK=${ANDROID_NDK_HOME:-/opt/android-sdk/ndk-bundle}
NDK_BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
LINKER="$NDK_BIN/aarch64-linux-android34-clang"
if [ ! -x "$LINKER" ]; then
    echo "NDK linker not found: $LINKER" >&2
    exit 1
fi
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$LINKER"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_AR="$NDK_BIN/llvm-ar"
TARGET=aarch64-linux-android
STAGE="$ROOT/build/stage"
mkdir -p "$ROOT/build"

cd "$ROOT"
cargo build --release --target "$TARGET" -p stealth-payload -p stealth-watchdog
PAYLOAD_SO="$ROOT/target/$TARGET/release/libstealth_payload.so" \
    cargo build --release --target "$TARGET" -p stealth-loader

rm -rf "$STAGE"
mkdir -p "$STAGE/zygisk"
for f in module.prop post-fs-data.sh service.sh uninstall.sh; do
    cp "$ROOT/module/$f" "$STAGE/$f"
done
cp "$ROOT/target/$TARGET/release/libstealth_payload.so" "$ROOT/build/libpayload.so"
cp "$ROOT/target/$TARGET/release/libstealth_loader.so" "$STAGE/zygisk/arm64-v8a.so"
cp "$ROOT/target/$TARGET/release/stealth-watchdog" "$STAGE/stealth-watchdog"
chmod 0755 "$STAGE/stealth-watchdog" "$STAGE/zygisk/arm64-v8a.so" "$STAGE/"*.sh
chmod 0644 "$STAGE/module.prop"

VERSION=$(sed -n 's/^version=//p' "$ROOT/module/module.prop" | head -1)
if [ -z "$VERSION" ]; then
    echo "version missing in module/module.prop" >&2
    exit 1
fi
ZIP="$ROOT/build/stealth-$VERSION.zip"
rm -f "$ZIP"
python3 - "$STAGE" "$ZIP" <<'PY'
import sys
import zipfile

stage_dir, zip_path = sys.argv[1], sys.argv[2]
entries = [
    ("module.prop", 0o644),
    ("post-fs-data.sh", 0o755),
    ("service.sh", 0o755),
    ("uninstall.sh", 0o755),
    ("stealth-watchdog", 0o755),
    ("zygisk/arm64-v8a.so", 0o755),
]
with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
    for rel, mode in entries:
        zi = zipfile.ZipInfo(rel)
        zi.external_attr = (0o100000 | mode) << 16
        zi.compress_type = zipfile.ZIP_DEFLATED
        with open(f"{stage_dir}/{rel}", "rb") as handle:
            zf.writestr(zi, handle.read())
PY
readelf -d "$STAGE/zygisk/arm64-v8a.so" | grep NEEDED
ls -la "$STAGE/zygisk/arm64-v8a.so" "$STAGE/stealth-watchdog" "$ZIP"
