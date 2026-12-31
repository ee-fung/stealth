#!/system/bin/sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d)
LEGACY_PID=""
cleanup() {
    p=$(cat "$TMP/stealth/watchdog.pid" 2>/dev/null || true)
    if [ -n "$p" ]; then
        for child in $(pgrep -P "$p" 2>/dev/null || true); do kill "$child" 2>/dev/null || true; done
        kill "$p" 2>/dev/null || true
    fi
    [ -n "$LEGACY_PID" ] && kill "$LEGACY_PID" 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT

count_watchdogs() {
    n=0
    for c in /proc/[0-9]*/comm; do
        name=""
        read -r name < "$c" 2>/dev/null || continue
        case "$name" in
            stealth-watchdo*) n=$((n + 1)) ;;
        esac
    done
    echo "$n"
}

wait_for_exit() {
    i=0
    while kill -0 "$1" 2>/dev/null && [ "$i" -lt 50 ]; do
        sleep 0.05
        i=$((i + 1))
    done
}

mkdir -p "$TMP/stealth"
cp "$ROOT/module/service.sh" "$TMP/stealth/service.sh"
printf '#!/bin/sh\nsleep 300\n' > "$TMP/stealth/stealth-watchdog"
# Mimic KernelSU extractor leaving files 0644; service.sh must restore +x itself.
chmod 0644 "$TMP/stealth/stealth-watchdog"
sh "$TMP/stealth/service.sh"
sleep 0.3
[ -x "$TMP/stealth/stealth-watchdog" ]
PID1=$(cat "$TMP/stealth/watchdog.pid")
kill -0 "$PID1"
cmd=$(tr '\0' ' ' < "/proc/$PID1/cmdline")
case "$cmd" in
    *stealth-watchdog*) ;;
    *) echo "unexpected cmdline: $cmd" >&2; exit 1 ;;
esac
[ "$(count_watchdogs)" = "1" ]

# Second launch with valid pidfile keeps the same watchdog.
sh "$TMP/stealth/service.sh"
sleep 0.2
PID2=$(cat "$TMP/stealth/watchdog.pid")
[ "$PID1" = "$PID2" ]
[ "$(count_watchdogs)" = "1" ]

# Module update can drop watchdog.pid; stale instances must be replaced by the new binary.
rm -f "$TMP/stealth/watchdog.pid"
sh "$TMP/stealth/service.sh"
sleep 0.3
PID3=$(cat "$TMP/stealth/watchdog.pid")
[ "$PID3" != "$PID1" ]
wait_for_exit "$PID1"
[ "$(count_watchdogs)" = "1" ]

# Legacy 0.1.0 shell watchdog (cmdline contains */stealth/service.sh*) is replaced by native binary.
kill "$PID3" 2>/dev/null || true
wait_for_exit "$PID3"
bash -c 'exec -a /data/adb/modules/stealth/service.sh sleep 30' &
LEGACY_PID=$!
sleep 0.2
echo "$LEGACY_PID" > "$TMP/stealth/watchdog.pid"
sh "$TMP/stealth/service.sh"
sleep 0.3
PID4=$(cat "$TMP/stealth/watchdog.pid")
[ "$PID4" != "$LEGACY_PID" ]
wait_for_exit "$LEGACY_PID"
kill -0 "$PID4" 2>/dev/null
[ "$(count_watchdogs)" = "1" ]
echo "service_pid_test: ok"
