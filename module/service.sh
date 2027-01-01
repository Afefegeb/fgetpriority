#!/system/bin/sh
PATH=/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/system/bin:/vendor/bin:$PATH
MODDIR=${0%/*}
KO="$MODDIR/ko/fgetpriority.ko"
SYNC="$MODDIR/scripts/sync.sh"
KSH_BOOT="$MODDIR/scripts/kshunt_boot.sh"

MARKER="/dev/.fgp_pfd_loaded"
CUR_VC=$(grep '^versionCode=' "$MODDIR/module.prop" 2>/dev/null)
FORCE_RELOAD=0
if [ "$1" = "--no-bg" ] || [ "$1" = "--reload" ]; then
	FORCE_RELOAD=1
fi

NEED_LOAD=1
if [ -x "$MODDIR/bin/fgpctl" ] && "$MODDIR/bin/fgpctl" status 2>/dev/null | grep -q '"backend":"kpm"'; then
	# KernelPatch KPM driver is active; keep it untouched and skip LKM insmod/rmmod
	NEED_LOAD=0
elif lsmod 2>/dev/null | grep -qw fgetpriority; then
	if [ "$FORCE_RELOAD" = "0" ] && [ -f "$MARKER" ] && [ "$(cat "$MARKER" 2>/dev/null)" = "$CUR_VC" ]; then
		# Freshly loaded by post-fs-data.sh for this exact module version: keep live .ko
		rm -f "$MARKER" 2>/dev/null
		NEED_LOAD=0
	else
		# Hot-install upgrade (temp root) or explicit WebUI reload: swap leaf .ko only
		# (NEVER rmmod shared kshunt.ko here — sibling plugins like FuseVeil may hold it)
		rm -f "$MARKER" 2>/dev/null
		rmmod fgetpriority 2>/dev/null
	fi
elif [ ! -f "$KO" ]; then
	# Non-GKI install without a matching .ko (e.g. using KernelPatch KPM)
	NEED_LOAD=0
fi

if [ "$NEED_LOAD" = "1" ]; then
	if [ -r "$KSH_BOOT" ]; then
		. "$KSH_BOOT"
		kshunt_load_module "$MODDIR" "fgetpriority"
	else
		kptr_set=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null)
		echo 1 > /proc/sys/kernel/kptr_restrict 2>/dev/null
		addr=$(grep -m1 " [tT] kallsyms_lookup_name$" /proc/kallsyms 2>/dev/null | awk '{print "0x"$1}')
		[ -n "$kptr_set" ] && echo "$kptr_set" > /proc/sys/kernel/kptr_restrict 2>/dev/null

		case "$addr" in
			""|0x|0x0|0x00000000|0x0000000000000000) addr="" ;;
		esac
		if [ -n "$addr" ]; then
			if ! insmod "$KO" kallsyms_lookup_name_fn="$addr" 2>/dev/null; then
				ksud insmod "$KO" kallsyms_lookup_name_fn="$addr" 2>/dev/null
			fi
		else
			if ! insmod "$KO" 2>/dev/null; then
				ksud insmod "$KO" 2>/dev/null
			fi
		fi
	fi
fi

# Apply initial configuration right away using packages.list fallback,
# then catch up HMA-OSS auto-sync and (re)start the single-instance inotify watcher.
if [ -x "$SYNC" ]; then
	if [ "$1" = "--no-bg" ] || [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
		sh "$SYNC" apply >/dev/null 2>&1
		sh "$SYNC" hma-sync boot >/dev/null 2>&1
		sh "$SYNC" watch-restart >/dev/null 2>&1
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
			sh "$SYNC" hma-sync boot >/dev/null 2>&1
			sh "$SYNC" watch-restart >/dev/null 2>&1
		) &
	fi
fi
