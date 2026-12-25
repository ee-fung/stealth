#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
NDK=${ANDROID_NDK_HOME:-/opt/android-sdk/ndk-bundle}
CXX="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android34-clang++"
CFLAGS=(-shared -fPIC -O2 -std=c++20 -Wall -Wextra -fno-exceptions -fno-rtti -nostdlib++ -I"$ROOT/src")
mkdir -p "$ROOT/build" "$ROOT/module/zygisk"
"$CXX" "${CFLAGS[@]}" "$ROOT/src/payload.cpp" -o "$ROOT/build/libpayload.so" -llog -ldl
python3 - "$ROOT/build/libpayload.so" "$ROOT/src/payload_blob.h" <<'PY'
import sys, hashlib
data=open(sys.argv[1],'rb').read()
tag=hashlib.sha256(data).hexdigest()[:8]
with open(sys.argv[2],'w') as f:
    f.write('#pragma once\n#include <cstddef>\n#define PAYLOAD_TAG "%s"\n' % tag)
    f.write('static const unsigned char payload_so[] = {\n')
    for i in range(0,len(data),16):
        f.write('  '+','.join(str(b) for b in data[i:i+16])+',\n')
    f.write('};\nstatic const size_t payload_so_len = sizeof(payload_so);\n')
PY
"$CXX" "${CFLAGS[@]}" "$ROOT/src/loader.cpp" -o "$ROOT/module/zygisk/arm64-v8a.so" -llog -ldl
readelf -d "$ROOT/module/zygisk/arm64-v8a.so" | grep NEEDED
ls -la "$ROOT/module/zygisk/arm64-v8a.so" "$ROOT/build/libpayload.so"
