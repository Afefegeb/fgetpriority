#!/system/bin/sh
PATH=/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/system/bin:/vendor/bin:$PATH
MODDIR=${0%/*}
KO="$MODDIR/ko/fgetpriority.ko"
SYNC="$MODDIR/scripts/sync.sh"

FORCE_RELOAD=0
if [ "$1" = "--no-bg" ] || [ "$1" = "--reload" ]; then
	FORCE_RELOAD=1
fi

NEED_LOAD=1
if lsmod 2>/dev/null | grep -qw fgetpriority; then
	if [ "$FORCE_RELOAD" = "1" ]; then
		rmmod fgetpriority 2>/dev/null
	else
		# Already loaded early in post-fs-data.sh: keep live iso_host table intact
		NEED_LOAD=0
	fi
fi

if [ "$NEED_LOAD" = "1" ]; then
	kptr_set=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null)
	echo 1 > /proc/sys/kernel/kptr_restrict 2>/dev/null
	addr=$(grep " kallsyms_lookup_name$" /proc/kallsyms 2>/dev/null | awk '{print "0x"$1}')
	[ -n "$kptr_set" ] && echo "$kptr_set" > /proc/sys/kernel/kptr_restrict 2>/dev/null

	if [ -n "$addr" ] && [ "$addr" != "0x" ]; then
		if ! insmod "$KO" kallsyms_lookup_name_fn="$addr" 2>/dev/null; then
			ksud insmod "$KO" kallsyms_lookup_name_fn="$addr" 2>/dev/null
		fi
	else
		if ! insmod "$KO" 2>/dev/null; then
			ksud insmod "$KO" 2>/dev/null
		fi
	fi
fi

# Apply initial configuration right away using packages.list fallback
if [ -x "$SYNC" ]; then
	if [ "$1" = "--no-bg" ] || [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
		sh "$SYNC" apply >/dev/null 2>&1
	else
		sh "$SYNC" --early >/dev/null 2>&1
		(
			_wait=0
			while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ "$_wait" -lt 120 ]; do
				sleep 2
				_wait=$((_wait + 2))
			done
			sleep 3
			sh "$SYNC" apply >/dev/null 2>&1
		) &
	fi
fi
