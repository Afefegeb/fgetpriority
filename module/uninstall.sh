#!/system/bin/sh
PATH=/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/system/bin:/vendor/bin:$PATH

if [ "$KSU_LATE_LOAD" = "1" ]; then
	(lsmod 2>/dev/null | grep -qw fgetpriority && rmmod fgetpriority) >/dev/null 2>&1 &
fi

# Stop HMA-OSS auto-sync watcher before removing runtime directory
WATCH_PID_FILE="/data/adb/fgetpriority/.watch.pid"
if [ -r "$WATCH_PID_FILE" ]; then
	_wpid="$(cat "$WATCH_PID_FILE" 2>/dev/null | tr -dc '0-9')"
	if [ -n "$_wpid" ] && [ -r "/proc/$_wpid/cmdline" ] &&
	   tr '\0' ' ' < "/proc/$_wpid/cmdline" 2>/dev/null | grep -q fgp_sync; then
		kill "$_wpid" 2>/dev/null
		_i=0
		while kill -0 "$_wpid" 2>/dev/null && [ "$_i" -lt 10 ]; do
			sleep 0.1 2>/dev/null || sleep 1
			_i=$((_i + 1))
		done
		if [ -r "/proc/$_wpid/cmdline" ] &&
		   tr '\0' ' ' < "/proc/$_wpid/cmdline" 2>/dev/null | grep -q fgp_sync; then
			kill -9 "$_wpid" 2>/dev/null || true
		fi
	fi
fi

# Clean up runtime config directory
rm -rf /data/adb/fgetpriority 2>/dev/null

# EOF
