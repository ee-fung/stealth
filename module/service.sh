#!/system/bin/sh
MODDIR=${0%/*}
case "$MODDIR" in
    /*) ;;
    *) MODDIR=$(cd "$MODDIR" 2>/dev/null && pwd) ;;
esac
PIDFILE="$MODDIR/watchdog.pid"

kill_others() {
    keep=$1
    for c in /proc/[0-9]*/comm; do
        name=""
        read -r name < "$c" 2>/dev/null || continue
        pid=${c#/proc/}
        pid=${pid%/comm}
        [ "$pid" = "$$" ] && continue
        case "$name" in
            stealth-watchdo*)
                [ "$pid" = "$keep" ] || kill "$pid" 2>/dev/null
                ;;
            busybox|sh)
                cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)
                case "$cmd" in
                    *"busybox sh "*"/stealth/service.sh"*)
                        [ "$pid" = "$keep" ] || kill "$pid" 2>/dev/null
                        ;;
                esac
                ;;
        esac
    done
}

old=""
if [ -f "$PIDFILE" ]; then
    old=$(cat "$PIDFILE" 2>/dev/null)
fi
if [ -n "$old" ] && kill -0 "$old" 2>/dev/null; then
    cmd=$(tr '\0' ' ' < "/proc/$old/cmdline" 2>/dev/null)
    case "$cmd" in
        */stealth-watchdog*)
            kill_others "$old"
            exit 0
            ;;
        */stealth/service.sh*)
            kill "$old" 2>/dev/null
            ;;
    esac
fi

# pidfile missing or stale (for example replaced during a module update): replace old instances.
kill_others ""

[ -x "$MODDIR/stealth-watchdog" ] || chmod 0755 "$MODDIR/stealth-watchdog" 2>/dev/null
[ -x "$MODDIR/stealth-watchdog" ] || exit 0
(
    exec </dev/null >/dev/null 2>&1
    exec "$MODDIR/stealth-watchdog"
) &
echo $! > "$PIDFILE"
exit 0
