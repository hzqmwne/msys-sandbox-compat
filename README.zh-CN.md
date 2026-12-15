# MSYS Sandbox Compat

[English](README.md) | 简体中文

[Git for Windows 已加入 Windows AppContainer 支持](https://github.com/git-for-windows/msys2-runtime/pull/148)，适用于 [MXC ProcessContainer](https://github.com/microsoft/mxc/issues/1061) 等沙箱。相关修复已包含在 [2.98.0 候选版本](https://github.com/git-for-windows/git/releases/tag/v2.98.0-rc1.windows.1)中。[MSYS2 的相关改进](https://github.com/msys2/msys2-runtime/pull/403)仍在评审中。如果上游运行时已满足你的需求，建议优先使用上游的原生支持。

MSYS Sandbox Compat 为旧版运行时和仍在等待上游修复的安装环境提供兼容层，也记录了在 Windows x64 和 Arm64 沙箱中运行 MSYS 程序的实验与实现经验，涵盖 AppContainer、受限令牌（Restricted Token）环境、MXC ProcessContainer 和原生 PSEC。

## 使用

从 [0.2.0 发行包](https://github.com/hzqmwne/msys-sandbox-compat/releases)中按 Windows 宿主架构选择 x64 或 ARM64。即使 Bash 是 x64，在 Windows on Arm 上也可选 ARM64 包。每个 ZIP 都包含独立的 shim 和用于创建原生 PSEC 环境的 `psec-run.exe`。

也可在本地构建这两个程序。构建需要 Visual Studio C++ x64 工具和 Windows SDK，可用 Windows PowerShell 5.1 或 PowerShell 7 执行。

```powershell
.\build.ps1 -Configuration Release -Tools -Install
```

将 `msys-sandbox-compat-shim.exe` 放到沙箱已允许读取和执行的位置。本地构建的安装目录是 `build\package\bin`。在沙箱中，从 shim 所在目录执行以下命令。

```powershell
.\msys-sandbox-compat-shim.exe -- 'C:\Program Files\Git\usr\bin\bash.exe' --noprofile --norc -c 'echo ready; (echo fork-ok)'
```

发行版 shim 内嵌 x64、ARM64 和 ARM64EC agent。本地默认构建只内嵌当前构建架构的 agent。用 `-h` 查看选项，用 `--version` 查看版本。日志默认关闭。需要目标直接继承 stdin、stdout 和 stderr 时，使用 `--terminal=inherit`。

## 工作原理

| 兼容项 | 处理方式 |
| --- | --- |
| 运行时识别与启动 | 识别普通导入表直接声明 `msys-2.0.dll` 的 AMD64 EXE。子进程挂起时准备 agent，由 agent 在子进程首次进入 `LdrInitializeThunk` 时安装适用的 hook。 |
| 栈与堆的布局 | 创建进程时暂留 MSYS 栈和堆的地址窗口，让 Windows 把初始分配放到其他位置。父进程在子进程运行前释放窗口，MSYS 自行分配所需的堆。 |
| EXE 与 DLL 选址 | fork 子进程可以按父进程的实载地址重映射主 EXE。冷启动和 exec 期间，未启用 `DYNAMIC_BASE` 的 MSYS EXE 可尝试 PE 首选地址。符合条件的 DLL 在映射 section 时尝试首选地址，失败后回退到原 Windows 请求。 |
| 命名 IPC 与显式 DACL | 将 MSYS 命名 IPC 导向 AppContainer 命名空间，或为非 AppContainer 受限进程树使用私有目录。对可适配的显式 DACL，只补原用户或已启用组已有、受限 SID 缺少的权限，也覆盖调用者在创建时传入的进程和线程 DACL。 |
| 默认与启动期 DACL | 适配 MSYS 设置的主令牌 `TokenDefaultDacl` 和当前进程对象 DACL。各进程自行确定所用的受限 SID。 |
| 原生进程链 | 默认经受支持的原生和模拟进程传播。原生进程只安装进程创建 hook，便于后续 MSYS 子进程接入其所需的完整兼容处理。 |
| 交互终端 | 为低完整性下的读屏幕和写控制台输入按需启动内层 ConPTY。控制台流走桥接，重定向的流直接交给目标。外层终端继续管理自己的会话。 |

hook 位于 `ntdll` 入口，指令搬迁和跳板基于 Detours。文件和资源访问仍由原沙箱策略决定，MSYS 安装文件保持原样。各 hook 的适用范围和回退规则见[设计](docs/zh-CN/design.md)。

## 兼容性与限制

- 已测环境包括 Windows x64 和 Windows on Arm、原生 PSEC 1.0 和 1.1、普通 AppContainer 及两种受限令牌配置。不同负载的配置需求见[策略指南](docs/zh-CN/policy.md)。
- 提前识别覆盖直接导入 `msys-2.0.dll` 或 `cygwin1.dll` 的 AMD64 EXE。采用不同 ASLR 设置的运行时版本需要单独验收 fork 和会话并存。
- 在受测 PSEC 配置中，Bash 继承磁盘文件 stdout 或 stderr 时可能在启动阶段崩溃。无包身份的父进程启动 Microsoft Store 版 PowerShell 也受到限制。

参阅[已验收配置和已知限制](docs/zh-CN/compatibility.md)、[使用说明](docs/zh-CN/getting-started.md)、[文档索引](docs/zh-CN/README.md)和[变更记录](CHANGELOG.zh-CN.md)。
