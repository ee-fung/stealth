#!/system/bin/sh
MODDIR=${0%/*}
PIDFILE="$MODDIR/watchdog.pid"
if [ -f "$PIDFILE" ]; then
    old=$(cat "$PIDFILE" 2>/dev/null)
    [ -n "$old" ] && kill "$old" 2>/dev/null
    rm -f "$PIDFILE"
fi
for base in /data/user/*/* /data/data/*; do
    rm -f "$base/files"/libpshield_*.so "$base/cache"/libpshield_*.so 2>/dev/null
done
exit 0
