# fgetpriority

English | [简体中文](README_zh-CN.md)

A lightweight ARM64 Linux kernel module (LKM) and KernelSU module for per-caller UID visibility filtering on `getpriority`, `setpriority`, `ioprio_get`, and `ioprio_set`.

## Key Features

- **Per-Caller UID Policy Engine**:
  - **Blacklist Mode (Default / Recommended)**: hides only explicitly selected applications while keeping all other UIDs untouched.
  - **Whitelist Mode**: hides third-party applications except preinstalled system apps (optional) and explicitly allowed applications.
  - **Hide All Mode**: legacy full `[10000, 19999]` hiding for non-self targets.
  - Supports dynamic unlimited per-caller policy slots (`O(1)` lock-free 2D-compacted bitmap lookup) so every caller can use independent blacklist or whitelist rules with minimal memory overhead.
- **Consistency & Safe Defaults**:
  - **SDK Sandbox Exact Host Attribution (`20000..29999`, enabled by default)**: maps SDK sandbox callers directly to their host app (`host_app = appId - 10000`), inheriting the host's exact profile slot / exemption while always allowing queries to the host itself.
  - **Isolated Process Host Attribution (`90000..99999`, enabled by default, zero-Zygisk on GKI)**: combines a multi-user-safe lock-free kernel host table (`app_zygote` live-parent inheritance + fail-safe pass-through for unmapped callers), a pure-kernel passive Zygote `AF_UNIX` socket sniffer (`security_socket_sendmsg` with `sock_sendmsg` fallback, 4-slot stateful `StreamParser`, 4-stage `inflight` safe unload), and a sleepable VMA + `cmdline` catch-up scan for already-running isolated services—requiring **zero Zygisk** and **no soft reboot** on GKI (the legacy `zygisk/` bridge is disabled by default on GKI so it never appears in Zygisk's loaded module list; create `/data/adb/fgetpriority/enable_zygisk` before installing if you ever need it on Kprobe fallback, while non-GKI/KPM installs keep it active automatically).
  - Cross-user (`userId !=`) filtering remains opt-in (off by default), and non-app targets stay visible.
  - Double-buffered shadow state with atomic `TX_BEGIN` / `TX_COMMIT` publishing avoids intermediate states during configuration updates.
- **Low-Overhead Kernel Hooks**:
  - **Raw Branch Patching (Primary)**: replaces `bl find_user` inside the four priority syscalls with a single atomic 4-byte branch, unwraps Clang CFI/BTI `.cfi_jt` jump-table stubs, supports LTO-outlined wrappers, and performs cache-line-aligned constant-access lookup before delegating to `find_user()`.
  - **Core `.text` Alignment Veneer (`raw-veneer`, Automatic Tier-2)**: when excessive vendor LKMs push `fgetpriority.ko` outside ARM64's `±128MB` direct branch range, automatically places a 24-byte pure-instruction veneer (`bti c; movz/movk×3 x16; br x16`, BTI + XOM safe, zero extra `/proc/vmallocinfo` RX pages) in verified dead linker alignment padding inside `[_stext, _etext)` while keeping all syscall hooks single-instruction atomic `BL`s with `synchronize_rcu_tasks()` safe unloading.
  - **Kprobe Fallback (Tier-3)**: automatically falls back to a syscall-scoped `find_user` kprobe (covering both native ARM64 and compat ARM32 syscalls) if neither direct `BL` nor veneer patching is available (note: Kprobe BRK traps introduce a measurable latency difference vs `PRIO_USER=0`; WebUI displays a clickable warning icon when running in Kprobe mode).
- **HMA-OSS Config Synchronization & Auto-Sync**:
  - Native `fgp_sync` compiler + zero-polling `inotify` watcher automatically keeps kernel profiles synced whenever local [HMA-OSS](https://github.com/frknkrc44/HMA-OSS) rules (`config.json` / `preset_cache_v2.json`) or installed app UIDs (`/data/system/packages.list`) change, while preserving user manual flags and global hidden overlays (toggleable in WebUI).
  - Built-in WebUI also supports offline JSON import/paste and live auto-sync status.
  - Entries manually added to the global **Apps to Hide** list (`hide_pkg` / `hide_uid`) automatically overlay onto all HMA-OSS policy slots.
- **Clean Control Channel & WebUI**:
  - Runtime configuration is applied via a root-only register-backed `fgpctl` utility without creating `/proc`, `/sys`, or `/dev` control nodes.
  - Offline light-theme KernelSU WebUI (`module/webroot/`) with app/UID management, rule simulator, and official KernelSU `updateJson` update checks.

## Kernel Support

| Kernel Type | Architecture | Support Level | Notes |
| --- | --- | --- | --- |
| **GKI (`android12-5.10` ~ `android17-6.18`)** | ARM64 | Official (Prebuilt `.ko` in Releases) | Covers `android12-5.10`, `android13-5.10`, `android13-5.15`, `android14-5.15`, `android14-6.1`, `android15-6.6`, `android16-6.12`, `android17-6.18` |
| **Custom / Self-Built non-GKI** | ARM64 | Supported (DIY) | Build as LKM (`kernel/README.md` / `kernel/build_ddk.sh`) or built-in into your kernel source |
| **non-GKI with KernelPatch (APatch / SukiSU-Ultra)** | ARM64 | Experimental (CI Artifact only) | Standalone `.kpm` driver (not in Releases); see [kpm/README.md](kpm/README.md) |

## Usage

1. Download the module ZIP from [Releases](https://github.com/Afefegeb/fgetpriority/releases) and install in KernelSU / Magisk / APatch (reboot, or hot-install directly on temporary root—GKI pure-kernel `isolatedProcess` attribution activates immediately without Zygisk or soft reboot).
2. Open the module WebUI.
3. If you use **HMA-OSS**, tap **Read Local HMA-OSS** (or import your exported JSON) to automatically generate per-caller kernel profiles; otherwise select applications directly in **Apps & UIDs** and save.
4. For **non-GKI KernelPatch (`.kpm`)** users, refer to [kpm/README.md](kpm/README.md).

> **Note on OS Privacy Space / Built-in App Hiding**:
> Applications hidden solely by the operating system's built-in privacy space or system app-hide feature are not recorded in HMA-OSS's `config.json`. If a running app hidden by the system still appears in UID priority queries after importing HMA-OSS, either add it to your HMA-OSS template and re-import, or simply add that app/UID in the WebUI **Apps & UIDs -> Apps to Hide** list—global hidden entries automatically overlay onto all HMA-OSS policy slots.

## Companion Project

- **[FuseVeil](https://github.com/Afefegeb/FuseVeil)** — A companion kernel-level VFS/FUSE shared-storage visibility module for Android 12+ GKI (`5.10 – 6.18`), providing per-UID hiding for custom `/sdcard` paths (e.g. `MT2`, nested paths like `Download/private`), external `XXXX-XXXX` volumes, Unicode 12.1 `Default_Ignorable_Code_Point` (`Android/data` & `Android/obb`) spoofing defense, and mutation semantics consistency.
  - `fgetpriority` focuses strictly on **UID priority syscalls** (`getpriority` / `setpriority` / `ioprio_*`), while `FuseVeil` focuses strictly on **shared-storage visibility**. Their control channels, hook points, and Tier-2 `raw-veneer` slots are completely orthogonal and designed to run side-by-side with **HMA-OSS** with zero conflict.

## Credits

- [backslashxx](https://github.com/backslashxx) - Initial project owner
- [KodateMitsuru](https://github.com/KodateMitsuru) - LKM installation script and other indirect contributions
- [frknkrc44/HMA-OSS](https://github.com/frknkrc44/HMA-OSS) - HMA-OSS preset and configuration reference
