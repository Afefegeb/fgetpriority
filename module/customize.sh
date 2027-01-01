#!/system/bin/sh
SKIPUNZIP=0

# This file is adapted from the uidfake project

export MODULE_HOT_INSTALL_REQUEST="true"
export MODULE_HOT_RUN_SCRIPT="service.sh"

ui_print "- Installing the LKM driver"

# 6.1.138-android14-11-g0c3559bcd85-ab14529892 -> android14-6.1
# The branch and the kernel version are two different things: the "11" in "android14-11" is a KMI
# generation, not a kernel version, and a 5.15 kernel from the android14 branches reports
# "android14-...". It is the branch that decides between two KMIs sharing a kernel version
# (android13-5.15 and android14-5.15), so both parts are read here.
kmi_from_uname() {
  _r="$(uname -r)"
  _branch="$(echo "$_r" | grep -oE 'android[0-9]+' | head -n1)"
  _ver="$(echo "$_r" | grep -oE '^[0-9]+\.[0-9]+' | head -n1)"

  if [ -n "$_branch" ]; then
    # The device names its branch, so only that branch's module will do: one from another branch
    # has a different vermagic and the kernel would refuse it anyway.
    echo "${_branch}-${_ver}"
    return
  fi

  # No branch in the string (a vendor kernel): fall back to the kernel version alone, and say so
  # when more than one KMI matches it.
  _cands=""
  for _c in $(ls "$MODPATH/ko" 2>/dev/null | sed 's/_arm64_fgetpriority\.ko$//' | sort -u); do
    [ "${_c#*-}" = "$_ver" ] && _cands="$_cands $_c"
  done
  _cands="${_cands# }"
  [ "$(echo "$_cands" | wc -w)" -gt 1 ] && ui_print "! $(uname -r) fits $_cands; taking the first"
  echo "${_cands%% *}"
}

KMI="$(kmi_from_uname)"
if [ -z "$KMI" ] && command -v ksud >/dev/null; then
    KMI=$(ksud boot-info current-kmi 2>/dev/null)
fi

SRC=""
[ -n "$KMI" ] && [ -f "$MODPATH/ko/${KMI}_arm64_fgetpriority.ko" ] && SRC="$MODPATH/ko/${KMI}_arm64_fgetpriority.ko"

if [ -n "$SRC" ]; then
  cp -f "$SRC" "$MODPATH/ko/fgetpriority.ko"
  for f in "$MODPATH"/ko/*_arm64_fgetpriority.ko; do
    [ -e "$f" ] && rm -f "$f"
  done
  ui_print "- $(uname -r) -> $(basename "$SRC")"
  # Trim non-matching KShunt hub .ko builds while keeping kshunt.ver + matching KMI
  if [ -f "$MODPATH/kshunt/kshunt-${KMI}.ko" ]; then
    for f in "$MODPATH"/kshunt/kshunt-*.ko; do
      [ -e "$f" ] || continue
      [ "$f" = "$MODPATH/kshunt/kshunt-${KMI}.ko" ] && continue
      rm -f "$f"
    done
    ui_print "- KShunt Hub ready: kshunt-${KMI}.ko (ver $(cat "$MODPATH/kshunt/kshunt.ver" 2>/dev/null | tr -dc '0-9'))"
  fi
  # GKI LKM uses pure-kernel isolatedProcess attribution (via KShunt Hub);
  # disable the legacy Zygisk bridge by default so Zygisk never loads or lists
  # this module unless explicitly opted in.
  if [ ! -f /data/adb/fgetpriority/enable_zygisk ] && [ -d "$MODPATH/zygisk" ]; then
    rm -rf "$MODPATH/zygisk.disabled" 2>/dev/null
    mv "$MODPATH/zygisk" "$MODPATH/zygisk.disabled"
    ui_print "- Pure-kernel isolatedProcess active; Zygisk bridge disabled by default"
  fi
else
  # Nothing here can load: the kernel refuses another KMI's vermagic, and the structures this
  # module reads differ between them. Keep the closest build for anyone who wants to try it.
  _want_ver="$(uname -r | grep -oE '^[0-9]+\.[0-9]+' | head -n1)"
  for _f in "$MODPATH"/ko/*-"$_want_ver"_arm64_fgetpriority.ko; do
    [ -e "$_f" ] || continue
    cp -f "$_f" "$MODPATH/ko/fgetpriority.ko.try"
    break
  done
  if [ -f /data/adb/fgetpriority/disable_zygisk ] && [ -d "$MODPATH/zygisk" ]; then
    rm -rf "$MODPATH/zygisk.disabled" 2>/dev/null
    mv "$MODPATH/zygisk" "$MODPATH/zygisk.disabled"
  fi
  ui_print "! No ko for $(uname -r) (KMI ${KMI:-unknown}). ko/ has: $(ls "$MODPATH/ko" | tr '\n' ' ')"
  ui_print "! On non-GKI kernels with KernelPatch (APatch / SukiSU-Ultra), download fgetpriority.kpm"
  ui_print "!   from GitHub Actions (Build KPM) or build kpm/ (see kpm/README.md) and embed/load it in KPM tab."
  ui_print "! Otherwise, build your own .ko (kernel/README.md & kernel/build_ddk.sh) or report your uname -r."
  ui_print "! To try the closest GKI .ko anyway (unsupported, at your own risk):"
  ui_print "!   su -c 'mv $MODPATH/ko/fgetpriority.ko.try $MODPATH/ko/fgetpriority.ko && reboot'"
fi

set_perm_recursive "$MODPATH" 0 0 0755 0644
for f in "$MODPATH"/*.sh "$MODPATH"/scripts/*.sh; do
  [ -e "$f" ] && chmod 0755 "$f"
done
[ -f "$MODPATH/bin/fgpctl" ] && chmod 0755 "$MODPATH/bin/fgpctl"
[ -f "$MODPATH/bin/fgp_sync" ] && chmod 0755 "$MODPATH/bin/fgp_sync"
[ -f "$MODPATH/ko/fgetpriority.ko" ] && chmod 0644 "$MODPATH/ko/fgetpriority.ko"
for f in "$MODPATH"/kshunt/*.ko; do
  [ -e "$f" ] && chmod 0644 "$f"
done
if [ -z "$SRC" ] && [ -x "$MODPATH/bin/fgpctl" ] && "$MODPATH/bin/fgpctl" status 2>/dev/null | grep -q '"backend":"kpm"'; then
  ui_print "- Detected active KernelPatch (KPM) driver; userspace/WebUI/Zygisk ready."
fi
