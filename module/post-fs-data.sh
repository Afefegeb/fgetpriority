#!/system/bin/sh
# Load fgetpriority.ko early in post-fs-data (before zygote64 & system_server)
# so early isolatedProcess / AppZygote host mappings are never dropped.
PATH=/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/system/bin:/vendor/bin:$PATH
MODDIR=${0%/*}
KO="$MODDIR/ko/fgetpriority.ko"

[ -f "$KO" ] || exit 0
lsmod 2>/dev/null | grep -qw fgetpriority && exit 0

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
