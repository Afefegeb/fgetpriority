# fgetpriority

[English](README.md) | 简体中文

面向 ARM64 GKI 内核的轻量级 LKM 与 KernelSU 模块，用于对 `getpriority` / `setpriority` / `ioprio_get` / `ioprio_set` 的 UID 可见性进行按调用者精细过滤。

## 核心特性

- **按调用者独立 UID 策略引擎**：
  - **黑名单模式（默认推荐）**：仅隐藏「要隐藏的应用」列表中的目标，其余应用完全保持正常可见。
  - **白名单模式**：隐藏第三方应用，仅放行系统应用（可选）与白名单列表中的应用。
  - **全部隐藏模式**：兼容旧版全量隐藏除自身外的 `[10000, 19999]` 常规应用 UID。
  - 内核支持动态无上限去重策略槽位（二维压缩位图、`O(1)` 无锁查表），不同调用者可独立使用各自的黑/白名单规则且内存极省。
- **一致性与安全默认项**：
  - **SDK 沙盒精准归属（`20000..29999`，默认开启）**：内核按 AOSP 固定偏移（`host_app = appId - 10000`）直接继承宿主应用对应的策略槽与免过滤状态，并始终放行对宿主自身的查询，避免主进程与沙盒反差。
  - **隔离进程宿主归属（`90000..99999`，默认开启，GKI 零 Zygisk）**：内核维护支持多用户隔离的无锁宿主映射表（优先实时 `app_zygote` 父进程继承，未映射时安全直通不误杀），GKI 下通过纯内核被动监听 Zygote `AF_UNIX` 通道（`security_socket_sendmsg` / `sock_sendmsg` 双保险 + 4 槽有状态 `StreamParser` + 4 阶段 `inflight` 安全热卸载）与异步 VMA + `cmdline` 存量补扫实现零竞态归属——**无需 Zygisk、热加载免软重启**，且 GKI 安装时默认关闭并移除 `zygisk/` 目录，不会出现在 Zygisk 已加载模块列表中（若在 Kprobe 回退等场景需要旧版 Zygisk 桥，可先创建 `/data/adb/fgetpriority/enable_zygisk` 后重刷；非 GKI/KPM 安装默认保留 Zygisk 桥兜底）。
  - 跨用户过滤（`userId !=`）默认关闭，按需在 WebUI 开启；非应用目标 UID 保持正常可见。
  - 双缓冲影子状态 + 原子事务提交（`TX_BEGIN` / `TX_COMMIT`），重载或保存配置期间不会产生临时全隐藏或半更新状态。
- **低开销内核 Hook**：
  - **Raw 分支热补丁（Tier-1 优先）**：仅原地改写 4 个优先级系统调用内的单条 4 字节 `bl find_user` 指令，零异常开销；支持解包 Clang CFI/BTI `.cfi_jt` 跳表桩与 LTO 薄包装函数，热路径采用 64 字节缓存行对齐与无分支算术查表。
  - **核心 `.text` 对齐尾隙跳板（Tier-2 `raw-veneer`）**：当因其他内核模块过多导致 `.ko` 超出 ARM64 `BL` ±128MB 范围时，自动在 `[_stext, _etext)` 经严格符号与禁区校验的死区对齐填充内写入 24 字节纯指令跳板（`bti c; movz/movk×3 x16; br x16`，BTI + XOM 双兼容、零 `/proc/vmallocinfo` 孤儿 RX 页），仍保持全部系统调用点为单条 4 字节原子 `BL`，并配合 `synchronize_rcu_tasks()` 实现安全热卸载。
  - **Kprobe 自动兜底（Tier-3）**：仅在直跳与跳板均不可用时，回退到限定优先级系统调用（含原生 64 位与 32 位 compat）的 `find_user` kprobe（注意：Kprobe 的 BRK 异常陷入可能带来耗时侧信道差异，回退时 WebUI 状态栏会显示可点击的警示图标说明）。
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

## 姊妹项目

- **[FuseVeil](https://github.com/Afefegeb/FuseVeil)** — 同架构的内核级 VFS/FUSE 共享存储可见性模块（面向 Android 12+ GKI `5.10 – 6.18`），支持 `/sdcard` 自定义目录（如 `MT2`、嵌套路径 `Download/private`）与外置卷 `XXXX-XXXX` 的按 UID 隐藏、Unicode 12.1 零宽/可忽略字符（`Android/data` 与 `Android/obb`）防绕过及目录变更语义一致化。
  - `fgetpriority` 专注 **UID 优先级系统调用**（`getpriority` / `setpriority` / `ioprio_*`），`FuseVeil` 专注 **共享存储可见性**，二者控制通道、Hook 点与 Tier-2 `raw-veneer` 跳板槽位完全正交，可与 **HMA-OSS** 无冲突组合使用。

## 致谢

- [backslashxx](https://github.com/backslashxx) - 原项目作者
- [KodateMitsuru](https://github.com/KodateMitsuru) - LKM 安装脚本与相关贡献
- [frknkrc44/HMA-OSS](https://github.com/frknkrc44/HMA-OSS) - HMA-OSS 预设与配置结构参考
