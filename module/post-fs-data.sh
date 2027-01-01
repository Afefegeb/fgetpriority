#!/system/bin/sh
# Load KShunt Hub (highest version across modules) + fgetpriority.ko early in
# post-fs-data (before zygote64 & system_server) via unified flock + .boot_guard.
PATH=/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/system/bin:/vendor/bin:$PATH
MODDIR=${0%/*}
KO="$MODDIR/ko/fgetpriority.ko"
KSH_BOOT="$MODDIR/scripts/kshunt_boot.sh"
MARKER="/dev/.fgp_pfd_loaded"

[ -f "$KO" ] || exit 0
if lsmod 2>/dev/null | grep -qw fgetpriority ||
   ([ -x "$MODDIR/bin/fgpctl" ] && "$MODDIR/bin/fgpctl" ping >/dev/null 2>&1); then
	exit 0
fi

_loaded=0
if [ -r "$KSH_BOOT" ]; then
	. "$KSH_BOOT"
	if kshunt_load_module "$MODDIR" "fgetpriority"; then
		_loaded=1
	fi
else
	kptr_set=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null)
	echo 1 > /proc/sys/kernel/kptr_restrict 2>/dev/null
	addr=$(grep -m1 " [tT] kallsyms_lookup_name$" /proc/kallsyms 2>/dev/null | awk '{print "0x"$1}')
	[ -n "$kptr_set" ] && echo "$kptr_set" > /proc/sys/kernel/kptr_restrict 2>/dev/null

	case "$addr" in
		""|0x|0x0|0x00000000|0x0000000000000000) addr="" ;;
	esac
	if [ -n "$addr" ]; then
		if insmod "$KO" kallsyms_lookup_name_fn="$addr" 2>/dev/null ||
		   ksud insmod "$KO" kallsyms_lookup_name_fn="$addr" 2>/dev/null; then
			_loaded=1
		fi
	else
		if insmod "$KO" 2>/dev/null || ksud insmod "$KO" 2>/dev/null; then
			_loaded=1
		fi
	fi
fi

# One-shot handoff marker for service.sh so normal boot keeps this live .ko
# without re-entering .boot_guard, while hot-install upgrades still reload cleanly.
if [ "$_loaded" = "1" ]; then
	grep '^versionCode=' "$MODDIR/module.prop" 2>/dev/null > "$MARKER"
fi
