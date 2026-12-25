#!/system/bin/sh
MODDIR=${0%/*}
case "$MODDIR" in
    /*) ;;
    *) MODDIR=$(cd "$MODDIR" 2>/dev/null && pwd) ;;
esac
PIDFILE="$MODDIR/watchdog.pid"
if [ -f "$PIDFILE" ]; then
    old=$(cat "$PIDFILE" 2>/dev/null)
    if [ -n "$old" ] && kill -0 "$old" 2>/dev/null; then
        cmd=$(tr '\0' ' ' < "/proc/$old/cmdline" 2>/dev/null)
        case "$cmd" in
            */stealth/service.sh*) exit 0 ;;
        esac
    fi
fi
(
    exec </dev/null >/dev/null 2>&1
    while true; do
        if [ "$(getprop sys.boot_completed)" = "1" ] && [ "$(getprop persist.sys.usb.config)" != "mtp" ]; then
            /data/adb/ksud resetprop -n persist.sys.usb.config mtp >/dev/null 2>&1
        fi
        sleep 30
    done
) &
echo $! > "$PIDFILE"
exit 0
