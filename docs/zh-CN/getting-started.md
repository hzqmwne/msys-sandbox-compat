# 使用说明

## 构建

在 Windows AMD64 上，用 Windows PowerShell 5.1 或 PowerShell 7 运行构建脚本。构建需要 Visual Studio C++ AMD64 工具和 Windows SDK。

```powershell
.\build.ps1
.\build.ps1 -Configuration Release -Install
.\build.ps1 -Tools  # 本地 PSEC 演示工具
.\build.ps1 -Tests  # 包含开发工具、测试程序和夹具
```

CMake 缓存、中间文件和二进制都在 `build`。构建保留开发 EXE/DLL，默认只把当前构建架构通过校验的 agent DLL 嵌入 `msys-sandbox-compat-shim.exe`。`-Install` 将单文件 shim和许可整理到 `build/package`。`-Tools` 构建 `build/tools/psec-run.exe`。同时指定 `-Tools -Install` 时，`build/package/bin` 包含发布 ZIP 中的两个独立程序。`-Tests` 为回归构建启动器和 `build/tests/bin` 下的夹具。手动 CMake 对应 `-DMSYS_SANDBOX_COMPAT_BUILD_TOOLS=ON` 和 `-DBUILD_TESTING=ON`，二者默认关闭。

发行 CI 通过 `MSYS_SANDBOX_COMPAT_AGENT_SET` 在每个宿主程序中嵌入三种架构的 agent。

`build.ps1` 的 NMake 构建使用 CMake 自身的依赖扫描，避免遗漏本地化 MSVC 输出中的头文件记录。升级 Windows SDK 或 Visual C++ 工具集后请从空目录重新构建。直接使用 CMake 时保留生成器默认的依赖跟踪方式。

## 示例入口

先执行 `build.ps1 -Tools`，然后用 Windows PowerShell 5.1 或 PowerShell 7 运行 `run.ps1`。演示每次创建独立的 PSEC 策略文件，将 Windows 与所选 Git 根目录设为只读，项目根目录设为可写，进程工作目录继承调用者，并明确拒绝测试 canary。演示使用独立的 HOME 和临时目录。

Windows PowerShell 5.1 和 PowerShell 7.0–7.2 下，演示程序直接继承调用进程的标准句柄。用 PowerShell 脚本管道捕获 `run.ps1` 的输出时，使用 PowerShell 7.3 或更新版本。

```powershell
.\run.ps1 -GitRoot 'C:\Program Files\Git'
.\run.ps1 -ConPty
.\run.ps1 -NoConPty
.\run.ps1 -ConPty -TerminalSize '120x40'
.\run.ps1 -NoNativeRelay
.\run.ps1 -Raw  # 不启用兼容层，用于失败基线对照
```

默认目标是 Git 的 `usr/bin/bash.exe`。不要将 Git 根目录或 `bin` 中的外层 Bash 壳启动器当作真实 MSYS 目标。

`run.ps1` 默认用 Bash 执行一次启动、fork 和 `uname` 检查，随后退出。它仍按标准句柄自动选择是否启用 ConPTY。`run.ps1 -ConPty` 显式启用 ConPTY，默认 Bash 入口初始化 `/usr/bin:/bin`、`TERM=xterm-256color` 和 UTF-8 locale，然后进入交互会话。显式传入 `-CommandArguments` 时使用调用者的参数。其他 `-Program` 使用其自身默认参数。其他构建目录可通过 `-BinaryDirectory` 指定该构建的 `bin` 目录。

通过 `-Program` 启动交互式 `powershell.exe` 或 `pwsh.exe`，且参数仅含 `-NoProfile`、`-NoLogo`、`-NoExit` 时，演示在首次交互读取前将 PSReadLine 历史指向演示自己的可写文件。含显式 `-Command`、`-File` 等参数的调用沿用其自定义初始化。默认用户历史文件仍受 PSEC 文件策略约束。

## 低层入口

```text
psec-run.exe --policy=FILE [OPTIONS] -- COMMAND [ARGUMENTS...]
psec-run.exe -h | --help
psec-run.exe -V | --version
msys-sandbox-compat-shim.exe [OPTIONS] -- COMMAND [ARGUMENTS...]
msys-sandbox-compat-shim.exe -h | --help
msys-sandbox-compat-shim.exe -V | --version
```

按 Windows 宿主架构选择 x64 或 ARM64 发行包。配置示例、版本选择和未知字段警告见 [PSEC 策略指南](policy.md)。

`psec-run.exe` 根据包含 MXC 风格的文件、枚举和直接网络规则的策略，创建原生 PSEC 1.0 或 1.1 环境。用 `--policy=FILE` 指定策略，把目标命令放在 `--` 后。相对可执行文件路径按工作目录解析，裸命令名使用 Windows 可执行文件搜索。

用 `--psec-version=auto|1.0|1.1` 选择策略契约。指定 `--psec-trace=FILE` 后，Windows 在目标运行期间记录 Learning Mode 拒绝事件，在目标退出后交付原始 ETL。主机报告支持网络采集时，启动器请求访问和网络事件。其余支持采集的主机记录访问事件。相对路径按工作目录解析，父目录必须存在，已有目标文件会保留。采集成功时返回目标的原始退出码。请求采集但失败时返回 `1`，并将错误写到配置的日志文件或 stderr。

可用 `Get-WinEvent -Path .\denials.etl -Oldest` 或 Windows Performance Analyzer 查看 ETL。事件覆盖取决于 Windows 版本和具体策略。结构化拒绝报告及更完整的策略诊断见 [MXC Learning Mode](https://github.com/microsoft/mxc/blob/main/docs/learning-mode.md)。

shim 可用普通令牌或在既有受限上下文中调用。`--` 后的原生命令行交给目标，相对路径按工作目录解析，裸命令名使用 Windows 可执行文件搜索。

两个启动器的日志级别默认都是 `off`。用 `--log-level=error|warning|info|trace` 启用后默认写 stderr，`--log-file=FILE` 将诊断追加到独立文件。`info` 提供启动和退出摘要。shim 的 `trace` 还包括模块、子进程和映射诊断。见 [DLL 映射范围](design.md#dll-映射范围)。

### 兼容模块对照

使用 `--modules=NAME:MODE[,NAME:MODE...]` 设置模块模式。`auto` 按模块的适用条件决定是否启用。在 x64 主机上，`auto` 不启用 `loader-heap` 和 `serial-loader`。`--modules=dll-placement:off,exe-placement:off` 关闭映像定址，演示脚本对应 `-Modules dll-placement:off,exe-placement:off`。每个已准备的进程按原始选项重新选择。省略的模块采用各自的默认模式，目前均为 `auto`。显式指定 `auto` 会覆盖该模块的默认模式，ConPTY 内层会话也会保留这一选择。`on` 跳过默认主机、运行时或创建 ABI 筛选，也可用于 relay 已进入的受支持原生进程。传播范围和具体操作的前提不变。`off` 禁止该模块执行操作，其他模块仍可使用共享 hook。

| 模块名 | 行为 |
| --- | --- |
| `heap-window` | 创建期尝试预留 `[4,64) GiB`，启动前释放 |
| `loader-heap` | 加载期间占用 `[8,64) GiB` 内的空闲区间，按固定地址请求局部交还。`auto` 适用于 Arm 主机上的 MSYS 和 Cygwin |
| `exe-placement` | 同路径 EXE 可借用父进程基址提示，固定映像也可尝试自身首选基址 |
| `dll-placement` | 在两个 section 映射入口为符合条件的映像尝试首选基址 |
| `named-objects` | 适配运行时所用的命名对象路径和 ACL |
| `process-dacl` | 适配进程、线程的显式 ACL 和当前进程的 ACL 设置 |
| `token-dacl` | 适配主 token 默认 ACL 的设置 |
| `serial-loader` | 调用者保留零值时请求单线程初始加载。Arm 主机上的 `auto` 适用于 ARM64EC 创建路径 |

`--propagation=off` 只准备显式指定的目标。`--native-relay=off` 保留 MSYS 和 Cygwin 内的传播，原生中转进程交由 Windows 处理。显式嵌套的 shim 使用自己的设置准备目标。

接入受限令牌启动器时，使用固定前缀 `msys-sandbox-compat-shim.exe --`。将单文件 shim 和目标程序放在原策略允许读取和执行的位置。需要强制继承三路标准句柄时，使用 `msys-sandbox-compat-shim.exe --terminal=inherit --`。已验收配置见[兼容范围](compatibility.md)。

在实际 harness 内可直接执行 `tests/conpty.ps1 -Environment Existing` 验证继承的上下文。它不创建新的隔离环境或配置文件 ACL；初始策略与拒绝边界的验收要求见 [测试说明](testing.md)。

兼容宿主通过 job 等待进程树退出并返回根进程退出码。`--terminal=auto` 分别检查 stdin、stdout 和 stderr。外层控制台可用且至少一路是控制台句柄时，启动内层 ConPTY。目标程序的控制台流接到内层，文件、管道和 `NUL` 的原句柄直接继承。三路都重定向或没有可用的外层控制台时，自动模式走直连。`--terminal=inherit` 强制直连，`--terminal=conpty` 强制启用桥。演示脚本对应 `-NoConPty` 和 `-ConPty`。见[八种组合](decisions/0014-conpty-preserve-redirected-stdio.md)。

ConPTY 模式收发 VT 字节流。自动模式按外层控制台窗口尺寸启动并跟随变化，包括部分标准流重定向的情况。`--conpty-size=COLSxROWS`（演示脚本中的 `-TerminalSize`）在启用桥时固定尺寸。列数和行数各使用 `1` 至 `32767` 的十进制整数，以小写 `x` 分隔，例如 `120x40`。无法查询控制台尺寸时默认使用 `100x30`。

`--terminal=conpty` 可以从重定向的 stdin 接收 VT 输入，目标从自己的控制台句柄读取。外部文件或管道耗尽后，桥保留终端连接，以便目标继续运行。依赖 stdin EOF 的批处理可以使用 `--terminal=inherit`。ConPTY 的下游输出写入失败时，宿主结束该会话并返回 `1`。

连接真实控制台时，终端桥启用原始 VT 输入和 VT 输出，并为相应方向设置 UTF-8 代码页。当前光标能用内层尺寸表示时，内层继承光标并保留外层已显示的内容。应用发出的清屏指令照常转发。输出排空后恢复原模式和代码页。原生等待宿主处理自身收到的 Ctrl+C 通知，前台目标继续按其控制台处理规则响应按键。

native relay 默认开启，覆盖 AMD64 和 WoW64 原生首进程及中间进程。两种位数可在同一启动链交替，后续 AMD64 MSYS 自动接入。用 `--native-relay=off` 或 `run.ps1 -NoNativeRelay` 关闭该功能。见[兼容范围](compatibility.md)和[当前设计](design.md#原生-relay)。

## 创建环境失败

若调用者已经处于禁止创建新 PSEC 的环境，创建 API 可能失败，例如返回 `0x800706d9`。这时应从允许该 API 的宿主执行测试，或在已经创建的 PSEC 内使用兼容入口。工具不会切换到普通非隔离进程。

其他集成边界见 [兼容范围](compatibility.md)。
