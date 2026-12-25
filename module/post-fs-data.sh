#!/system/bin/sh
if [ -x /data/adb/ksud ]; then
    /data/adb/ksud resetprop -n persist.sys.usb.config adb >/dev/null 2>&1
fi
exit 0
