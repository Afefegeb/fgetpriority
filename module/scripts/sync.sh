#!/system/bin/sh
# fgetpriority configuration resolver, HMA-OSS helper & kernel sync script

PATH=/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/system/bin:/vendor/bin:$PATH

SCRIPT_DIR="${0%/*}"
MODDIR="${SCRIPT_DIR%/*}"
FGPCTL="$MODDIR/bin/fgpctl"
CONF_DIR="/data/adb/fgetpriority"
CONF_FILE="$CONF_DIR/config.conf"
RUNTIME_FILE="$CONF_DIR/runtime.conf"
TMP_APPS="$CONF_DIR/.apps.tsv"

# Common root / hook / detector / debugging packages for quick preset selection
SENSITIVE_PATTERNS='
me.weishu.kernelsu
com.rifsxd.ksunext
com.sukisu.ultra
me.bmax.apatch
com.topjohnwu.magisk
io.github.huskydg.magisk
io.github.vvb2060.magisk
org.lsposed.manager
io.github.lsposed.manager
org.frknkrc44.hma_oss
com.tsng.hidemyapplist
icu.nullptr.hidemyapplist
icu.nullptr.applistdetector
io.github.vvb2060.keyattestation
com.termux
com.dergoogler.mmrl
com.sanmer.mrepo
bin.mt.plus
bin.mt.plus.canary
'

mkdir -p "$CONF_DIR" 2>/dev/null
chmod 0700 "$CONF_DIR" 2>/dev/null

find_hma_dir() {
	for _d in /data/misc/hide_my_applist* /data/system/hide_my_applist*; do
		if [ -d "$_d" ]; then
			printf '%s\n' "$_d"
			return 0
		fi
	done
	return 1
}

# Dump installed regular apps (10000..19999) as TSV: pkg<TAB>appid<TAB>is_system
dump_apps_tsv() {
	_early="$1"
	_out="$2"
	: > "$_out"

	if [ "$_early" != "1" ] && command -v pm >/dev/null 2>&1; then
		_sys_tmp="$CONF_DIR/.pm_sys.tmp"
		_usr_tmp="$CONF_DIR/.pm_usr.tmp"
		pm list packages -U -s 2>/dev/null > "$_sys_tmp"
		pm list packages -U -3 2>/dev/null > "$_usr_tmp"

		if [ -s "$_sys_tmp" ] || [ -s "$_usr_tmp" ]; then
			awk '
				function emit(line, is_sys,    pkg, uid_s, a, appid) {
					if (index(line, "package:") != 1) return
					pkg = line
					sub(/^package:/, "", pkg)
					sub(/[[:space:]].*$/, "", pkg)
					uid_s = line
					if (index(uid_s, "uid:") == 0) return
					sub(/^.*uid:/, "", uid_s)
					sub(/[[:space:]].*$/, "", uid_s)
					split(uid_s, a, ",")
					appid = (a[1] + 0) % 100000
					if (appid >= 10000 && appid <= 19999 && pkg != "") {
						if (!(pkg in seen)) {
							seen[pkg] = 1
							printf "%s\t%d\t%d\n", pkg, appid, is_sys
						}
					}
				}
				FILENAME == ARGV[1] { emit($0, 1); next }
				FILENAME == ARGV[2] { emit($0, 0); next }
			' "$_sys_tmp" "$_usr_tmp" | sort -t '	' -k1,1 > "$_out"
			rm -f "$_sys_tmp" "$_usr_tmp"
			if [ -s "$_out" ]; then
				return 0
			fi
		fi
		rm -f "$_sys_tmp" "$_usr_tmp"
	fi

	# Fallback for early boot before PackageManagerService is ready
	if [ -r /data/system/packages.list ]; then
		awk '
			{
				pkg = $1
				appid = ($2 + 0) % 100000
				seinfo = $5
				if (appid < 10000 || appid > 19999 || pkg == "") next
				is_sys = 0
				if (seinfo != "" && index(seinfo, "default:") != 1 && seinfo != "default") {
					is_sys = 1
				} else if (pkg ~ /^(com\.android\.|android\.|com\.google\.android\.(gms|gsf|webview|ext\.|providers\.|permissioncontroller|inputmethod|packageinstaller|setupwizard|apps\.nexuslauncher))/) {
					is_sys = 1
				}
				if (!(pkg in seen)) {
					seen[pkg] = 1
					printf "%s\t%d\t%d\n", pkg, appid, is_sys
				}
			}
		' /data/system/packages.list | sort -t '	' -k1,1 > "$_out"
		return 0
	fi
	return 1
}

init_default_config() {
	if [ -f "$CONF_FILE" ]; then
		return 0
	fi

	cat > "$CONF_FILE" << 'EOF'
# fgetpriority persistent configuration
enabled=1
mode=allowlist
caller_mode=all
filter_isolated=1
filter_sandbox=1
hide_cross_user=1
require_seccomp=1
auto_allow_system=1
EOF

	if [ -s "$TMP_APPS" ]; then
		for _p in $SENSITIVE_PATTERNS; do
			[ -z "$_p" ] && continue
			if awk -F '\t' -v p="$_p" '$1 == p { found=1; exit } END { exit !found }' "$TMP_APPS"; then
				printf 'hide_pkg=%s\n' "$_p" >> "$CONF_FILE"
			fi
		done
	fi
	chmod 0600 "$CONF_FILE" 2>/dev/null
}

compile_and_apply() {
	_early="$1"
	dump_apps_tsv "$_early" "$TMP_APPS"
	init_default_config

	enabled=1
	mode="allowlist"
	caller_mode="all"
	filter_isolated=1
	filter_sandbox=1
	hide_cross_user=1
	require_seccomp=1
	auto_allow_system=1

	while IFS= read -r line; do
		case "$line" in
			""|\#*) continue ;;
			enabled=*) enabled="${line#enabled=}" ;;
			mode=*) mode="${line#mode=}" ;;
			caller_mode=*) caller_mode="${line#caller_mode=}" ;;
			filter_isolated=*) filter_isolated="${line#filter_isolated=}" ;;
			filter_sandbox=*) filter_sandbox="${line#filter_sandbox=}" ;;
			hide_cross_user=*) hide_cross_user="${line#hide_cross_user=}" ;;
			require_seccomp=*) require_seccomp="${line#require_seccomp=}" ;;
			auto_allow_system=*) auto_allow_system="${line#auto_allow_system=}" ;;
		esac
	done < "$CONF_FILE"

	flags=0
	[ "$enabled" = "1" ] && flags=$((flags | 1))
	[ "$filter_isolated" = "1" ] && flags=$((flags | 2))
	[ "$filter_sandbox" = "1" ] && flags=$((flags | 4))
	[ "$hide_cross_user" = "1" ] && flags=$((flags | 8))
	[ "$require_seccomp" = "1" ] && flags=$((flags | 16))

	# Resolve packages -> appIds for both global rules and per-caller profiles (1..32)
	awk -F '\t' \
		-v mode="$mode" \
		-v caller_mode="$caller_mode" \
		-v flags="$flags" \
		-v auto_allow_system="$auto_allow_system" '
		FILENAME == ARGV[1] {
			pkg = $1
			uid = $2 + 0
			is_sys = $3 + 0
			if (pkg != "" && uid >= 10000 && uid <= 19999) {
				pkg2uid[pkg] = uid
				if (is_sys == 1) sys_uids[uid] = 1
			}
			next
		}
		FILENAME == ARGV[2] {
			line = $0
			sub(/\r$/, "", line)
			if (line == "" || substr(line, 1, 1) == "#") next
			eq = index(line, "=")
			if (eq == 0) next
			k = substr(line, 1, eq - 1)
			v = substr(line, eq + 1)

			if (k == "hide_pkg" && (v in pkg2uid)) hide_uids[pkg2uid[v]] = 1
			else if (k == "allow_pkg" && (v in pkg2uid)) allow_uids[pkg2uid[v]] = 1
			else if (k == "scope_pkg" && (v in pkg2uid)) scope_uids[pkg2uid[v]] = 1
			else if (k == "exempt_pkg" && (v in pkg2uid)) exempt_uids[pkg2uid[v]] = 1
			else if (k == "hide_uid") { u = (v + 0) % 100000; if (u >= 10000 && u <= 19999) hide_uids[u] = 1 }
			else if (k == "allow_uid") { u = (v + 0) % 100000; if (u >= 10000 && u <= 19999) allow_uids[u] = 1 }
			else if (k == "scope_uid") { u = (v + 0) % 100000; if (u >= 10000 && u <= 19999) scope_uids[u] = 1 }
			else if (k == "exempt_uid") { u = (v + 0) % 100000; if (u >= 10000 && u <= 19999) exempt_uids[u] = 1 }
			else if (k == "prof_mode") {
				c = index(v, ":")
				if (c > 0) {
					s = substr(v, 1, c - 1) + 0
					m = substr(v, c + 1)
					if (s >= 1 && s <= 32) {
						prof_used[s] = 1
						prof_mode[s] = m
					}
				}
			} else if (k == "prof_sys") {
				c = index(v, ":")
				if (c > 0) {
					s = substr(v, 1, c - 1) + 0
					fl = substr(v, c + 1) + 0
					if (s >= 1 && s <= 32) {
						prof_used[s] = 1
						prof_sys[s] = fl
					}
				}
			} else if (k == "prof_hide_pkg") {
				c = index(v, ":")
				if (c > 0) {
					s = substr(v, 1, c - 1) + 0
					p = substr(v, c + 1)
					if (s >= 1 && s <= 32 && (p in pkg2uid)) {
						prof_used[s] = 1
						prof_hide[s SUBSEP pkg2uid[p]] = 1
					}
				}
			} else if (k == "prof_allow_pkg") {
				c = index(v, ":")
				if (c > 0) {
					s = substr(v, 1, c - 1) + 0
					p = substr(v, c + 1)
					if (s >= 1 && s <= 32 && (p in pkg2uid)) {
						prof_used[s] = 1
						prof_allow[s SUBSEP pkg2uid[p]] = 1
					}
				}
			} else if (k == "prof_hide_uid") {
				c = index(v, ":")
				if (c > 0) {
					s = substr(v, 1, c - 1) + 0
					u = (substr(v, c + 1) + 0) % 100000
					if (s >= 1 && s <= 32 && u >= 10000 && u <= 19999) {
						prof_used[s] = 1
						prof_hide[s SUBSEP u] = 1
					}
				}
			} else if (k == "prof_allow_uid") {
				c = index(v, ":")
				if (c > 0) {
					s = substr(v, 1, c - 1) + 0
					u = (substr(v, c + 1) + 0) % 100000
					if (s >= 1 && s <= 32 && u >= 10000 && u <= 19999) {
						prof_used[s] = 1
						prof_allow[s SUBSEP u] = 1
					}
				}
			} else if (k == "bind_pkg") {
				c = index(v, ":")
				if (c > 0) {
					p = substr(v, 1, c - 1)
					s = substr(v, c + 1) + 0
					if (s >= 1 && s <= 32 && (p in pkg2uid)) {
						prof_used[s] = 1
						bind_slot[s SUBSEP pkg2uid[p]] = 1
					}
				}
			} else if (k == "bind_uid") {
				c = index(v, ":")
				if (c > 0) {
					u = (substr(v, 1, c - 1) + 0) % 100000
					s = substr(v, c + 1) + 0
					if (s >= 1 && s <= 32 && u >= 10000 && u <= 19999) {
						prof_used[s] = 1
						bind_slot[s SUBSEP u] = 1
					}
				}
			}
		}
		END {
			print "reset"
			print "profile 0"
			print "mode " mode
			print "caller_mode " caller_mode
			print "flags " flags
			if (auto_allow_system == "1") {
				for (u in sys_uids) allow_uids[u] = 1
			}
			for (u in allow_uids) print "allow " u
			for (u in hide_uids) print "hide " u
			for (u in scope_uids) print "scope " u
			for (u in exempt_uids) print "exempt " u

			for (s = 1; s <= 32; s++) {
				if (!(s in prof_used)) continue
				pm = (s in prof_mode) ? prof_mode[s] : "blacklist"
				print "profile " s
				print "mode " pm
				if (prof_sys[s] == 1) {
					for (u in sys_uids) prof_allow[s SUBSEP u] = 1
				}
				for (key in prof_allow) {
					split(key, parts, SUBSEP)
					if (parts[1] + 0 == s) print "allow " parts[2]
				}
				for (key in prof_hide) {
					split(key, parts, SUBSEP)
					if (parts[1] + 0 == s) print "hide " parts[2]
				}
				for (key in bind_slot) {
					split(key, parts, SUBSEP)
					if (parts[1] + 0 == s) print "bind " parts[2]
				}
			}
			print "profile 0"
		}
	' "$TMP_APPS" "$CONF_FILE" > "$RUNTIME_FILE"
	chmod 0600 "$RUNTIME_FILE" 2>/dev/null
	rm -f "$TMP_APPS" 2>/dev/null

	if [ -x "$FGPCTL" ]; then
		"$FGPCTL" apply "$RUNTIME_FILE"
		return $?
	fi
	return 1
}

cmd_list_apps() {
	dump_apps_tsv 0 "$TMP_APPS"
	cat "$TMP_APPS"
	rm -f "$TMP_APPS" 2>/dev/null
}

cmd_preset_sensitive() {
	dump_apps_tsv 0 "$TMP_APPS"
	for _p in $SENSITIVE_PATTERNS; do
		[ -z "$_p" ] && continue
		if awk -F '\t' -v p="$_p" '$1 == p { found=1; exit } END { exit !found }' "$TMP_APPS"; then
			printf '%s\n' "$_p"
		fi
	done
	rm -f "$TMP_APPS" 2>/dev/null
}

cmd_find_hma() {
	_d="$(find_hma_dir)"
	if [ -n "$_d" ]; then
		_hc="false"
		_hp="false"
		[ -r "$_d/config.json" ] && _hc="true"
		if [ -r "$_d/preset_cache_v2.json" ] || [ -r "$_d/preset_cache.json" ]; then
			_hp="true"
		fi
		printf '{"found":true,"dir":"%s","hasConfig":%s,"hasPresetCache":%s}\n' "$_d" "$_hc" "$_hp"
	else
		printf '{"found":false,"dir":"","hasConfig":false,"hasPresetCache":false}\n'
	fi
}

cmd_read_hma_config() {
	_d="$(find_hma_dir)"
	if [ -n "$_d" ] && [ -r "$_d/config.json" ]; then
		cat "$_d/config.json"
		return 0
	fi
	return 1
}

cmd_read_hma_cache() {
	_d="$(find_hma_dir)"
	if [ -n "$_d" ]; then
		if [ -r "$_d/preset_cache_v2.json" ]; then
			cat "$_d/preset_cache_v2.json"
			return 0
		elif [ -r "$_d/preset_cache.json" ]; then
			cat "$_d/preset_cache.json"
			return 0
		fi
	fi
	return 1
}

cmd_status() {
	if [ -x "$FGPCTL" ]; then
		kjson="$("$FGPCTL" status 2>/dev/null)"
	else
		kjson='{"active":false,"backend":"missing_fgpctl"}'
	fi
	[ -z "$kjson" ] && kjson='{"active":false,"backend":"none"}'

	hide_cnt=0
	allow_cnt=0
	scope_cnt=0
	exempt_cnt=0
	bind_cnt=0
	prof_cnt=0
	if [ -f "$RUNTIME_FILE" ]; then
		eval "$(awk '
			$1 == "profile" { p = $2 + 0; if (p > 0) profs[p] = 1; next }
			p == 0 && $1 == "hide" { h++ }
			p == 0 && $1 == "allow" { a++ }
			$1 == "scope" { s++ }
			$1 == "exempt" { e++ }
			$1 == "bind" { b++ }
			END {
				pc = 0
				for (k in profs) pc++
				printf "hide_cnt=%d allow_cnt=%d scope_cnt=%d exempt_cnt=%d bind_cnt=%d prof_cnt=%d\n", h+0, a+0, s+0, e+0, b+0, pc
			}
		' "$RUNTIME_FILE")"
	fi
	printf '{"kernel":%s,"counts":{"hide":%d,"allow":%d,"scope":%d,"exempt":%d,"bound":%d,"profiles":%d}}\n' \
		"$kjson" "$hide_cnt" "$allow_cnt" "$scope_cnt" "$exempt_cnt" "$bind_cnt" "$prof_cnt"
}

cmd_reload_ko() {
	sh "$MODDIR/service.sh" --no-bg
}

case "${1:-apply}" in
	apply)
		compile_and_apply 0
		;;
	--early|early)
		compile_and_apply 1
		;;
	status)
		cmd_status
		;;
	list-apps)
		cmd_list_apps
		;;
	preset-sensitive)
		cmd_preset_sensitive
		;;
	read-config)
		init_default_config
		cat "$CONF_FILE"
		;;
	find-hma)
		cmd_find_hma
		;;
	read-hma-config)
		cmd_read_hma_config
		;;
	read-hma-cache)
		cmd_read_hma_cache
		;;
	reload-ko)
		cmd_reload_ko
		;;
	*)
		echo "Usage: sync.sh [apply|--early|status|list-apps|preset-sensitive|read-config|find-hma|read-hma-config|read-hma-cache|reload-ko]" >&2
		exit 2
		;;
esac
