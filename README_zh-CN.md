# fgetpriority

[English](README.md) | 简体中文

面向 ARM64 GKI 内核的轻量级 LKM 与 KernelSU 模块，基于共享内核基础设施 **[KShunt](https://github.com/Afefegeb/KShunt)** 构建，用于对 `getpriority` / `setpriority` / `ioprio_get` / `ioprio_set`、`/sys/fs/cgroup/uid_<n>` 及 `/data` 父目录元数据与内部包目录可见性进行按调用者精细过滤。

## 核心特性

- **按调用者独立 UID 策略引擎**：
  - **黑名单模式（默认推荐）**：仅隐藏「要隐藏的应用」列表中的目标，其余应用完全保持正常可见。
  - **白名单模式**：隐藏第三方应用，仅放行系统应用（可选）与白名单列表中的应用。
  - **全部隐藏模式**：兼容旧版全量隐藏除自身外的 `[10000, 19999]` 常规应用 UID。
  - 内核支持动态无上限去重策略槽位（二维压缩位图、`O(1)` 无锁查表），不同调用者可独立使用各自的黑/白名单规则且内存极省。
- **一致性与安全默认项**：
  - **SDK 沙盒精准归属（`20000..29999`，默认开启）**：内核按 AOSP 固定偏移（`host_app = appId - 10000`）直接继承宿主应用对应的策略槽与免过滤状态，并始终放行对宿主自身的查询，避免主进程与沙盒反差。
  - **隔离进程宿主归属（`90000..99999`，默认开启，GKI 零 Zygisk）**：由随包内置的 **[KShunt](https://github.com/Afefegeb/KShunt)** 内核底座统一驱动——结合多用户隔离无锁宿主表（优先实时 `app_zygote` 父进程继承，未映射安全直通）、被动 Zygote `AF_UNIX` 嗅探（`security_socket_sendmsg` / `sock_sendmsg` + 4 槽有状态 `StreamParser` + 4 阶段 `inflight` 安全热卸载）与异步 VMA + `cmdline` 存量补扫——**无需 Zygisk、热加载免软重启**，且 GKI 安装时默认移除 `zygisk/` 目录不出现在 Zygisk 模块列表（非 GKI/KPM 保持自动保留 Zygisk 桥兜底）。
  - **cgroup UID 目录隐藏（`/sys/fs/cgroup/uid_*`，GKI 默认开启）**：通过 KShunt 共享 6 钩子 VFS 链（`iterate_dir`、`filename_lookup`、`do_filp_open`、`path_openat`、`user_path_at`、`vfs_getattr`）叠加 superblock 魔数快筛（非 cgroupfs 约 `1 ns` 放行）、纯 `d_parent` 回溯、`-EACCES`/`-ENOENT` 存在性侧信道封堵与动态 0↔1 钩子生命周期（关闭时彻底摘链零侵入），沿用完全一致的按调用者 UID 策略隐藏 `/sys/fs/cgroup/uid_<n>` 目录及其子项，并与 `FuseVeil` 零冲突共存。
  - **`/data` 父目录元数据对齐与内部包目录隐藏（GKI 默认开启）**：与 `cgroup_hide` 共用 KShunt 共享 VFS 链上的**单个槽位**（`priority=20`，绝不篡改 `inode->i_op`、不长期持有 `igrab()`/`dget()`，100% 保持热卸载且与 SuSFS 零冲突），对 `/data/app`、`/data/user/<n>`（`/data/data`）、`/data/user_de/<n>` 做精确按包计数（兼容 `sharedUserId` 双包与多用户共享 `/data/app`）与块对齐 `st_nlink`/`st_size`/`st_blocks` 缩放，并将隐藏包目录（含 `/data/misc/profiles/*`）的 Native 探测（`-EACCES`/`-EPERM`/`..` 穿越）统一洗为 `-ENOENT`，直接复用现有 HMA 策略表与 `pkg_map`。
  - 跨用户过滤（`userId !=`）默认关闭，按需在 WebUI 开启；非应用目标 UID 保持正常可见。
  - 双缓冲影子状态 + 原子事务提交（`TX_BEGIN` / `TX_COMMIT`），重载或保存配置期间不会产生临时全隐藏或半更新状态。
- **KShunt 共享 Hook 引擎与低开销内核钩子**：
  - **随包内置 [KShunt](https://github.com/Afefegeb/KShunt) 底座（`kshunt.ko`）**：无需额外刷入第三方底座 zip，启动脚本 `kshunt_boot.sh` 通过全局 `flock` 串行加载并自动在已装模块间优选最高版本 `kshunt.ko`（内置 `.boot_guard` 防循环重启熔断）；`fgetpriority.ko` 在运行时通过 `kallsyms` 无链接绑定（零 `CONFIG_MODVERSIONS` 跨模块符号依赖、全 `__nocfi` 兼容 kCFI）。
  - **Raw 分支热补丁 + 共享 64 槽 Veneer 与 BTI 返回中继（首选）**：仅原地改写 4 个优先级系统调用内的单条 4 字节 `bl find_user` 指令；超出 `±128MB` 时自动经由 KShunt 在核心 `[_stext, _etext)` 死区对齐填充内维护的 32B 纯指令跳板 + BTI 安全返回中继完成零异常跳转与 4 阶段安全热卸载。
  - **Kprobe 自动兜底**：若未加载 `kshunt.ko` 或 Raw 补丁不可用，自动降级为独立限定优先级系统调用（含原生 64 位与 32 位 compat）的 `find_user` kprobe（回退时 WebUI 状态栏会显示可点击的警示图标说明）。
- **HMA-OSS 规则同步与自动监听**：
  - 内置原生 `fgp_sync` 编译器与零轮询 `inotify` 事件监听，当本机 [HMA-OSS](https://github.com/frknkrc44/HMA-OSS) 配置（`config.json` / `preset_cache_v2.json`）或已安装应用 UID（`/data/system/packages.list`）变化时自动同步内核规则，同时完整保留用户手动开关与全局叠加隐藏项（可在 WebUI 随时开关）。
  - WebUI 同时支持一键读取本机配置、离线导入/粘贴 JSON 与实时同步状态展示。
  - 在 WebUI「要隐藏的应用」中手动添加的包名或 UID，会**自动叠加生效到所有 HMA-OSS 策略槽**。
- **无节点控制与离线 WebUI**：
  - 通过静态无 libc 工具 `fgpctl` 经 root 寄存器协议下发配置，不创建任何 `/proc`、`/sys`、`/dev` 控制节点。
  - 内置类白色离线 KernelSU WebUI（`module/webroot/`），支持应用/UID 管理、规则模拟与 KernelSU 官方在线更新检测（`updateJson`）。

## 内核版本支持情况

| 内核类型 | 架构 | 支持级别 | 说明 |
| --- | --- | --- | --- |
| **GKI（`android12-5.10` ~ `android17-6.18`）** | ARM64 | 官方正式支持（Release 预编译 `.ko`） | 覆盖 `android12-5.10`、`android13-5.10`、`android13-5.15`、`android14-5.15`、`android14-6.1`、`android15-6.6`、`android16-6.12`、`android17-6.18` |
| **自编内核 / 自定义 non-GKI** | ARM64 | 支持自编译 | 可参考 `kernel/README.md` 与 `kernel/build_ddk.sh` 编译 `.ko` 或直接 built-in 编入内核 |
| **non-GKI + KernelPatch（APatch / SukiSU-Ultra）** | ARM64 | 实验性支持（仅 CI Artifact） | 独立 `.kpm` 驱动（不随 Release 分发），详见 [kpm/README.md](kpm/README.md) |

## 使用方法

1. 从 [Releases](https://github.com/Afefegeb/fgetpriority/releases) 下载模块压缩包，在 KernelSU / Magisk / APatch 中刷入并重启（临时 Root 可直接热安装生效，GKI 纯内核隔离进程归属无需 Zygisk 也无需软重启）。
2. 打开本模块 WebUI。
3. 若配合 **HMA-OSS** 使用，点击 **「一键读取本机 HMA-OSS」**（或导入导出的 JSON 文件）即可自动生成分应用规则并生效；也可直接在「应用与 UID」页面手动勾选配置并保存。
4. **non-GKI KernelPatch（`.kpm`）用户**请参阅 [kpm/README.md](kpm/README.md)。

> **关于系统隐私空间 / 自带应用隐藏的提示**：
> 如果某些应用仅通过手机系统自带的**隐私空间**或**应用隐藏**功能进行了隐藏，而没有加入 HMA-OSS 的模板或配置中，HMA-OSS 的 `config.json` 并不会记录这些应用。导入 HMA-OSS 后，若这些正在后台运行的应用仍在 UID 优先级查询中被扫到，你可以：
> 1. 在 HMA-OSS 对应模板中补充勾选这些应用后，回到本模块 WebUI 重新点击「一键读取本机 HMA-OSS」；或
> 2. 直接在本模块 WebUI 的 **「应用与 UID → 要隐藏的应用」** 中手动勾选对应应用（或添加其 UID）并保存——全局隐藏列表会自动叠加生效到所有 HMA-OSS 策略槽中，无需改动 HMA-OSS 原配置。

## 生态与姊妹项目

- **[KShunt](https://github.com/Afefegeb/KShunt)** — 共享 ARM64 GKI 2.0 内核钩子底座（以 `core/` 子模块集成并自动随发行版单包分发），提供全局 64 槽 BTI 安全 Veneer 池、动态扩容 6 钩子 RCU VFS 链 + 通用动态符号链、纯内核 `isolatedProcess` 归属服务与串行化版本优选加载器。
- **[FuseVeil](https://github.com/Afefegeb/FuseVeil)** — 姊妹内核级 VFS/FUSE 共享存储可见性模块（面向 Android 12+ GKI `5.10 – 6.18`），支持 `/sdcard` 自定义目录（如 `MT2`、嵌套路径 `Download/private`）与外置卷 `XXXX-XXXX` 的按 UID 隐藏、Unicode 12.1 零宽/可忽略字符（`Android/data` 与 `Android/obb`）防绕过及目录变更语义一致化。
  - 无论单装还是双装，`fgetpriority` 与 `FuseVeil` 行为完全一致；双装时在运行期共享同一份 `kshunt.ko`，零 VFS 钩子冲突、零重复 Patch、支持任意顺序独立热重载/卸载，并可与 **HMA-OSS** 无缝组合使用。

## 致谢

- [backslashxx](https://github.com/backslashxx) - 原项目作者
- [KodateMitsuru](https://github.com/KodateMitsuru) - LKM 安装脚本与相关贡献
- [frknkrc44/HMA-OSS](https://github.com/frknkrc44/HMA-OSS) - HMA-OSS 预设与配置结构参考
