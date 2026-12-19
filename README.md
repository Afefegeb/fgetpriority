# fgetpriority

English | [简体中文](README_zh-CN.md)

A lightweight ARM64 Linux kernel module (LKM) and KernelSU module for per-caller UID visibility filtering on `getpriority`, `setpriority`, `ioprio_get`, and `ioprio_set`.

## Key Features

- **Per-Caller UID Policy Engine**:
  - **Blacklist Mode (Default / Recommended)**: hides only explicitly selected applications while keeping all other UIDs untouched.
  - **Whitelist Mode**: hides third-party applications except preinstalled system apps (optional) and explicitly allowed applications.
  - **Hide All Mode**: legacy full `[10000, 19999]` hiding for non-self targets.
  - Supports up to 32 deduplicated per-caller policy slots (`O(1)` lock-free lookup) so different callers can use independent blacklist or whitelist rules.
- **Consistency & Safe Defaults**:
  - Isolated (`90000..99999`), SDK sandbox (`20000..29999`), and cross-user (`userId !=`) filtering are opt-in (off by default), while non-app targets stay visible.
  - Double-buffered shadow state with atomic `TX_BEGIN` / `TX_COMMIT` publishing avoids intermediate states during configuration updates.
- **Low-Overhead Kernel Hooks**:
  - **Raw Branch Patching (Primary)**: replaces `bl find_user` inside the four priority syscalls with a zero-exception hook, unwraps Clang CFI/BTI `.cfi_jt` jump-table stubs, supports LTO-outlined wrappers, and performs cache-line-aligned constant-access lookup before delegating to `find_user()`.
  - **Kprobe Fallback**: automatically falls back to a syscall-scoped `find_user` kprobe (covering both native ARM64 and compat ARM32 syscalls) if raw patching is out of range or unavailable.
- **HMA-OSS Config Synchronization**:
  - Built-in WebUI importer reads local [HMA-OSS](https://github.com/frknkrc44/HMA-OSS) configuration (`/data/misc/hide_my_applist_*/config.json`) or exported JSON backups, automatically resolving built-in presets and local preset cache (`preset_cache_v2.json`) into per-caller kernel slots.
  - Entries manually added to the global **Apps to Hide** list (`hide_pkg` / `hide_uid`) automatically overlay onto all HMA-OSS policy slots.
- **Clean Control Channel & WebUI**:
  - Runtime configuration is applied via a root-only register-backed `fgpctl` utility without creating `/proc`, `/sys`, or `/dev` control nodes.
  - Offline light-theme KernelSU WebUI (`module/webroot/`) with app/UID management, rule simulator, and official KernelSU `updateJson` update checks.

## Usage

1. Download the module ZIP from [Releases](https://github.com/Afefegeb/fgetpriority/releases) (covers ARM64 GKI `android12-5.10` through `android17-6.18`), install in KernelSU, and reboot.
2. Open the module WebUI in KernelSU.
3. If you use **HMA-OSS**, tap **Read Local HMA-OSS** (or import your exported JSON) to automatically generate per-caller kernel profiles; otherwise select applications directly in **Apps & UIDs** and save.

> **Note on OS Privacy Space / Built-in App Hiding**:
> Applications hidden solely by the operating system's built-in privacy space or system app-hide feature are not recorded in HMA-OSS's `config.json`. If a running app hidden by the system still appears in UID priority queries after importing HMA-OSS, either add it to your HMA-OSS template and re-import, or simply add that app/UID in the WebUI **Apps & UIDs -> Apps to Hide** list—global hidden entries automatically overlay onto all HMA-OSS policy slots.

## Credits

- [backslashxx](https://github.com/backslashxx) - Initial project owner
- [KodateMitsuru](https://github.com/KodateMitsuru) - LKM installation script and other indirect contributions
- [frknkrc44/HMA-OSS](https://github.com/frknkrc44/HMA-OSS) - HMA-OSS preset and configuration reference
