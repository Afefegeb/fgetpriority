#!/system/bin/sh
PATH=/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/system/bin:/vendor/bin:$PATH

if [ "$KSU_LATE_LOAD" = "1" ]; then
	(lsmod 2>/dev/null | grep -qw fgetpriority && rmmod fgetpriority) >/dev/null 2>&1 &
fi

# Clean up runtime config directory
rm -rf /data/adb/fgetpriority 2>/dev/null

# EOF
