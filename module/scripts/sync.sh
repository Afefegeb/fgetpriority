#!/system/bin/sh
# fgetpriority configuration resolver, HMA-OSS helper & atomic kernel sync script

PATH=/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk:/system/bin:/vendor/bin:$PATH

SCRIPT_DIR="${0%/*}"
MODDIR="${SCRIPT_DIR%/*}"
FGPCTL="$MODDIR/bin/fgpctl"
FGPSYNC="$MODDIR/bin/fgp_sync"
CONF_DIR="/data/adb/fgetpriority"
CONF_FILE="$CONF_DIR/config.conf"
RUNTIME_FILE="$CONF_DIR/runtime.conf"
LOCK_DIR="$CONF_DIR/.apply.lock"
WATCH_PID_FILE="$CONF_DIR/.watch.pid"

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

find_hma_dir() {
	_first=""
	for _d in /data/misc/hide_my_applist* /data/system/hide_my_applist*; do
		if [ -d "$_d" ]; then
			[ -z "$_first" ] && _first="$_d"
			if [ -r "$_d/config.json" ]; then
				printf '%s\n' "$_d"
				return 0
			fi
		fi
	done
	if [ -n "$_first" ]; then
		printf '%s\n' "$_first"
		return 0
	fi
	return 1
}

# Stream installed regular apps (10000..19999) to stdout as TSV: pkg<TAB>appid<TAB>is_system
# Pure stdout pipeline: writes zero temporary files on disk.
stream_apps_tsv() {
	_early="$1"

	if [ "$_early" != "1" ] && command -v pm >/dev/null 2>&1; then
		# Merge user-0 pm output with /data/system/packages.list so apps installed only
		# in work profiles, dual apps, or Private Space are also visible and resolvable.
		_pm_out="$({
			pm list packages -U -s 2>/dev/null | sed 's/^/1	/'
			pm list packages -U -3 2>/dev/null | sed 's/^/0	/'
			[ -r /data/system/packages.list ] && sed 's/^/P	/' /data/system/packages.list 2>/dev/null
		} | awk -F '\t' '
			$1 == "1" || $1 == "0" {
				is_sys = $1 + 0
				line = $2
				if (index(line, "package:") != 1) next
				pkg = line
				sub(/^package:/, "", pkg)
				sub(/[[:space:]].*$/, "", pkg)
				uid_s = line
				if (index(uid_s, "uid:") == 0) next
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
				next
			}
			$1 == "P" {
				n = split($2, f, /[[:space:]]+/)
				if (n < 2) next
				pkg = f[1]
				appid = (f[2] + 0) % 100000
				seinfo = (n >= 5) ? f[5] : ""
				if (appid < 10000 || appid > 19999 || pkg == "" || (pkg in seen)) next
				is_sys = 0
				if (seinfo != "" && index(seinfo, "default:") != 1 && seinfo != "default") {
					is_sys = 1
				} else if (pkg ~ /^(com\.android\.|android\.|com\.google\.android\.(gms|gsf|webview|ext\.|providers\.|permissioncontroller|inputmethod|packageinstaller|setupwizard|apps\.nexuslauncher))/) {
					is_sys = 1
				}
				seen[pkg] = 1
				printf "%s\t%d\t%d\n", pkg, appid, is_sys
			}
		' | sort -t '	' -k1,1)"

		if [ -n "$_pm_out" ]; then
			printf '%s\n' "$_pm_out"
			return 0
		fi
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
		' /data/system/packages.list | sort -t '	' -k1,1
		return 0
	fi
	return 1
}

print_default_config() {
	_auto="${1:-0}"
	cat << EOF
# fgetpriority persistent configuration
enabled=1
mode=blacklist
caller_mode=all
filter_isolated=1
filter_sandbox=1
hide_cross_user=0
require_seccomp=1
hide_cgroup=1
hide_data=1
auto_allow_system=1
hma_auto_sync=$_auto
EOF
}

ensure_default_config_on_disk() {
	_apps_file="$1"
	if [ -f "$CONF_FILE" ]; then
		return 0
	fi

	_tmp_cfg="$CONF_FILE.$$"
	_hma_d="$(find_hma_dir 2>/dev/null)"
	if [ -n "$_hma_d" ] && [ -r "$_hma_d/config.json" ]; then
		print_default_config 1 > "$_tmp_cfg"
	else
		print_default_config 0 > "$_tmp_cfg"
		if [ -s "$_apps_file" ]; then
			for _p in $SENSITIVE_PATTERNS; do
				[ -z "$_p" ] && continue
				if awk -F '\t' -v p="$_p" '$1 == p { found=1; exit } END { exit !found }' "$_apps_file"; then
					printf 'hide_pkg=%s\n' "$_p" >> "$_tmp_cfg"
				fi
			done
		fi
	fi
	chmod 0600 "$_tmp_cfg" 2>/dev/null
	mv -f "$_tmp_cfg" "$CONF_FILE"
}

acquire_apply_lock() {
	_tries=0
	while ! mkdir "$LOCK_DIR" 2>/dev/null; do
		_tries=$((_tries + 1))
		if [ "$_tries" -ge 50 ]; then
			# Break stale lock left by a killed process
			rmdir "$LOCK_DIR" 2>/dev/null || rm -rf "$LOCK_DIR" 2>/dev/null
			mkdir "$LOCK_DIR" 2>/dev/null && break
			return 1
		fi
		sleep 0.2 2>/dev/null || sleep 1
	done
	return 0
}

compile_and_apply() {
	_early="$1"
	mkdir -p "$CONF_DIR" 2>/dev/null
	chmod 0700 "$CONF_DIR" 2>/dev/null

	acquire_apply_lock || return 1

	_apps_tmp="$CONF_DIR/.apps.$$.tsv"
	_rt_tmp="$RUNTIME_FILE.$$"
	trap 'rm -f "$_apps_tmp" "$_rt_tmp" 2>/dev/null; rmdir "$LOCK_DIR" 2>/dev/null' EXIT INT TERM

	stream_apps_tsv "$_early" > "$_apps_tmp"
	ensure_default_config_on_disk "$_apps_tmp"

	enabled=1
	mode="blacklist"
	caller_mode="all"
	filter_isolated=1
	filter_sandbox=1
	hide_cross_user=0
	require_seccomp=1
	hide_cgroup=1
	hide_data=1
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
			hide_cgroup=*) hide_cgroup="${line#hide_cgroup=}" ;;
			hide_data=*) hide_data="${line#hide_data=}" ;;
			auto_allow_system=*) auto_allow_system="${line#auto_allow_system=}" ;;
		esac
	done < "$CONF_FILE"

	flags=0
	[ "$enabled" = "1" ] && flags=$((flags | 1))
	[ "$filter_isolated" = "1" ] && flags=$((flags | 2))
	[ "$filter_sandbox" = "1" ] && flags=$((flags | 4))
	[ "$hide_cross_user" = "1" ] && flags=$((flags | 8))
	[ "$require_seccomp" = "1" ] && flags=$((flags | 16))
	[ "$hide_cgroup" = "1" ] && flags=$((flags | 32))
	[ "$hide_data" = "1" ] && flags=$((flags | 64))

	# Resolve packages -> appIds for both global rules and dynamic per-caller profiles (1..10000)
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
					if (s >= 1 && s <= 10000) {
						prof_used[s] = 1
						if (s > max_slot) max_slot = s
						prof_mode[s] = m
					}
				}
			} else if (k == "prof_sys") {
				c = index(v, ":")
				if (c > 0) {
					s = substr(v, 1, c - 1) + 0
					fl = substr(v, c + 1) + 0
					if (s >= 1 && s <= 10000) {
						prof_used[s] = 1
						if (s > max_slot) max_slot = s
						prof_sys[s] = fl
					}
				}
			} else if (k == "prof_hide_pkg") {
				c = index(v, ":")
				if (c > 0) {
					s = substr(v, 1, c - 1) + 0
					p = substr(v, c + 1)
					if (s >= 1 && s <= 10000 && (p in pkg2uid)) {
						u = pkg2uid[p]
						prof_used[s] = 1
						if (s > max_slot) max_slot = s
						if (!((s SUBSEP u) in prof_hide)) {
							prof_hide[s SUBSEP u] = 1
							prof_hide_list[s SUBSEP (++prof_hide_cnt[s])] = u
						}
					}
				}
			} else if (k == "prof_allow_pkg") {
				c = index(v, ":")
				if (c > 0) {
					s = substr(v, 1, c - 1) + 0
					p = substr(v, c + 1)
					if (s >= 1 && s <= 10000 && (p in pkg2uid)) {
						u = pkg2uid[p]
						prof_used[s] = 1
						if (s > max_slot) max_slot = s
						if (!((s SUBSEP u) in prof_allow)) {
							prof_allow[s SUBSEP u] = 1
							prof_allow_list[s SUBSEP (++prof_allow_cnt[s])] = u
						}
					}
				}
			} else if (k == "prof_hide_uid") {
				c = index(v, ":")
				if (c > 0) {
					s = substr(v, 1, c - 1) + 0
					u = (substr(v, c + 1) + 0) % 100000
					if (s >= 1 && s <= 10000 && u >= 10000 && u <= 19999) {
						prof_used[s] = 1
						if (s > max_slot) max_slot = s
						if (!((s SUBSEP u) in prof_hide)) {
							prof_hide[s SUBSEP u] = 1
							prof_hide_list[s SUBSEP (++prof_hide_cnt[s])] = u
						}
					}
				}
			} else if (k == "prof_allow_uid") {
				c = index(v, ":")
				if (c > 0) {
					s = substr(v, 1, c - 1) + 0
					u = (substr(v, c + 1) + 0) % 100000
					if (s >= 1 && s <= 10000 && u >= 10000 && u <= 19999) {
						prof_used[s] = 1
						if (s > max_slot) max_slot = s
						if (!((s SUBSEP u) in prof_allow)) {
							prof_allow[s SUBSEP u] = 1
							prof_allow_list[s SUBSEP (++prof_allow_cnt[s])] = u
						}
					}
				}
			} else if (k == "bind_pkg") {
				c = index(v, ":")
				if (c > 0) {
					p = substr(v, 1, c - 1)
					s = substr(v, c + 1) + 0
					if (s >= 1 && s <= 10000 && (p in pkg2uid)) {
						u = pkg2uid[p]
						prof_used[s] = 1
						if (s > max_slot) max_slot = s
						if (!((s SUBSEP u) in bind_slot)) {
							bind_slot[s SUBSEP u] = 1
							bind_list[s SUBSEP (++bind_cnt[s])] = u
						}
					}
				}
			} else if (k == "bind_uid") {
				c = index(v, ":")
				if (c > 0) {
					u = (substr(v, 1, c - 1) + 0) % 100000
					s = substr(v, c + 1) + 0
					if (s >= 1 && s <= 10000 && u >= 10000 && u <= 19999) {
						prof_used[s] = 1
						if (s > max_slot) max_slot = s
						if (!((s SUBSEP u) in bind_slot)) {
							bind_slot[s SUBSEP u] = 1
							bind_list[s SUBSEP (++bind_cnt[s])] = u
						}
					}
				}
			}
		}
		END {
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

			for (s = 1; s <= max_slot; s++) {
				if (!(s in prof_used)) continue
				pm = (s in prof_mode) ? prof_mode[s] : "blacklist"
				print "profile " s
				print "mode " pm
				if (prof_sys[s] == 1) {
					for (u in sys_uids) {
						if (!((s SUBSEP u) in prof_allow)) {
							prof_allow[s SUBSEP u] = 1
							prof_allow_list[s SUBSEP (++prof_allow_cnt[s])] = u
						}
					}
				}
				for (u in hide_uids) {
					if (!((s SUBSEP u) in prof_hide)) {
						prof_hide[s SUBSEP u] = 1
						prof_hide_list[s SUBSEP (++prof_hide_cnt[s])] = u
					}
				}
				na = prof_allow_cnt[s] + 0
				for (i = 1; i <= na; i++) print "allow " prof_allow_list[s SUBSEP i]
				nh = prof_hide_cnt[s] + 0
				for (i = 1; i <= nh; i++) print "hide " prof_hide_list[s SUBSEP i]
				nb = bind_cnt[s] + 0
				for (i = 1; i <= nb; i++) print "bind " bind_list[s SUBSEP i]
			}
			print "profile 0"
		}
	' "$_apps_tmp" "$CONF_FILE" > "$_rt_tmp"
	chmod 0600 "$_rt_tmp" 2>/dev/null
	mv -f "$_rt_tmp" "$RUNTIME_FILE"

	_rc=1
	if [ -x "$FGPCTL" ]; then
		"$FGPCTL" apply "$RUNTIME_FILE"
		_rc=$?
		"$FGPCTL" iso sync-pkgs "$_apps_tmp" >/dev/null 2>&1 || true
		_ss_pid="$(pidof system_server 2>/dev/null | awk '{print $1}')"
		case "$_ss_pid" in
			""|*[!0-9]*) ;;
			*) "$FGPCTL" iso ss-pid "$_ss_pid" >/dev/null 2>&1 || true ;;
		esac
	fi
	return "$_rc"
}

cmd_list_apps() {
	stream_apps_tsv 0
}

cmd_preset_sensitive() {
	stream_apps_tsv 0 | awk -F '\t' -v pats="$SENSITIVE_PATTERNS" '
		BEGIN {
			n = split(pats, arr, /[ \t\r\n]+/)
			for (i = 1; i <= n; i++) if (arr[i] != "") want[arr[i]] = 1
		}
		($1 in want) { print $1 }
	'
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
	if [ -r "$RUNTIME_FILE" ]; then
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

is_hma_auto_sync_enabled() {
	[ -r "$CONF_FILE" ] || return 1
	grep -q '^hma_auto_sync=1$' "$CONF_FILE" 2>/dev/null
}

cmd_watch_stop() {
	if [ -r "$WATCH_PID_FILE" ]; then
		_wpid="$(cat "$WATCH_PID_FILE" 2>/dev/null | tr -dc '0-9')"
		if [ -n "$_wpid" ] && [ -r "/proc/$_wpid/cmdline" ] &&
		   tr '\0' ' ' < "/proc/$_wpid/cmdline" 2>/dev/null | grep -q fgp_sync; then
			kill "$_wpid" 2>/dev/null
			_i=0
			while kill -0 "$_wpid" 2>/dev/null && [ "$_i" -lt 15 ]; do
				sleep 0.1 2>/dev/null || sleep 1
				_i=$((_i + 1))
			done
			if [ -r "/proc/$_wpid/cmdline" ] &&
			   tr '\0' ' ' < "/proc/$_wpid/cmdline" 2>/dev/null | grep -q fgp_sync; then
				kill -9 "$_wpid" 2>/dev/null || true
			fi
		fi
		rm -f "$WATCH_PID_FILE" 2>/dev/null
	fi
	return 0
}

cmd_watch_ensure() {
	if ! is_hma_auto_sync_enabled; then
		cmd_watch_stop
		return 0
	fi
	[ -x "$FGPSYNC" ] || return 0
	# Use flock-backed status check (immune to PID reuse after SIGKILL)
	if "$FGPSYNC" status 2>/dev/null | grep -q '"running":true'; then
		return 0
	fi
	# fgp_sync ignores SIGHUP internally, avoiding any dependency on nohup
	"$FGPSYNC" watch </dev/null >/dev/null 2>&1 &
	return 0
}

cmd_watch_restart() {
	cmd_watch_stop
	cmd_watch_ensure
}

cmd_hma_sync() {
	[ -x "$FGPSYNC" ] || return 127
	_force_arg=""
	_early_arg=""
	_trig="manual"
	for _a in "$@"; do
		case "$_a" in
			--force) _force_arg="--force" ;;
			--early) _early_arg="--early" ;;
			boot|startup|manual) _trig="$_a" ;;
		esac
	done
	"$FGPSYNC" sync $_early_arg $_force_arg --trigger "$_trig"
	_rc=$?
	if [ "$_rc" = "0" ] && is_hma_auto_sync_enabled; then
		cmd_watch_ensure
	fi
	return "$_rc"
}

cmd_hma_status() {
	if [ -x "$FGPSYNC" ]; then
		"$FGPSYNC" status 2>/dev/null && return 0
	fi
	_en="false"
	is_hma_auto_sync_enabled && _en="true"
	printf '{"running":false,"pid":0,"auto_sync":%s,"state":null}\n' "$_en"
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
		if [ -r "$CONF_FILE" ]; then
			cat "$CONF_FILE"
		else
			print_default_config
		fi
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
	hma-sync)
		shift
		cmd_hma_sync "$@"
		;;
	hma-status)
		cmd_hma_status
		;;
	watch-ensure)
		cmd_watch_ensure
		;;
	watch-restart)
		cmd_watch_restart
		;;
	watch-stop)
		cmd_watch_stop
		;;
	reload-ko)
		cmd_reload_ko
		;;
	*)
		echo "Usage: sync.sh [apply|--early|status|list-apps|preset-sensitive|read-config|find-hma|read-hma-config|read-hma-cache|hma-sync|hma-status|watch-ensure|watch-restart|watch-stop|reload-ko]" >&2
		exit 2
		;;
esac
