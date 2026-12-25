#!/system/bin/sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'p=$(cat "$TMP/stealth/watchdog.pid" 2>/dev/null || true); [ -n "$p" ] && kill "$p" 2>/dev/null || true; rm -rf "$TMP"' EXIT
mkdir -p "$TMP/stealth"
cp "$ROOT/module/service.sh" "$TMP/stealth/service.sh"
mkdir -p "$TMP/bin"
printf '#!/bin/sh\necho 0\n' > "$TMP/bin/getprop"
chmod +x "$TMP/bin/getprop"
PATH="$TMP/bin:$PATH" sh "$TMP/stealth/service.sh"
sleep 0.3
PID1=$(cat "$TMP/stealth/watchdog.pid")
kill -0 "$PID1"
PATH="$TMP/bin:$PATH" sh "$TMP/stealth/service.sh"
sleep 0.3
PID2=$(cat "$TMP/stealth/watchdog.pid")
[ "$PID1" = "$PID2" ]
echo "service_pid_test: ok"
