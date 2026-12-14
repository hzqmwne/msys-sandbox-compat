# MXC ProcessContainer 中的 MSYS 兼容性

优先使用已包含 [AppContainer 修复](https://github.com/git-for-windows/msys2-runtime/pull/148)的 Git for Windows。独立 MSYS2 的[相关改进](https://github.com/msys2/msys2-runtime/pull/403)仍在评审。对于旧版运行时，可在 MXC 内直接启动 shim。复用策略字段时请查看 [PSEC 策略指南](policy.md)。

## 实测命令

在宿主上运行以下命令。ProcessContainer 策略需允许读取和执行 shim 与 MSYS 安装中的相关文件。

```powershell
.\wxc-exec.exe --config .\policy.json -- 'C:\tools\msys-sandbox-compat-shim.exe' -- 'C:\msys64\usr\bin\bash.exe' --noprofile --norc -c 'echo ready; (echo fork-ok); echo pipe-ok | /usr/bin/tr a-z A-Z'
```

实测环境为 Windows 11 x64 `26300.9974`，`wxc-exec.exe 1.1.0+6a89e69c` 使用原生 `base-container` 模式。直接启动官方 MSYS2 `3.6.12-1` 时，`NtCreateDirectoryObject` 返回 `STATUS_ACCESS_DENIED`（`0xC0000022`），进程以 `0xC0000142` 退出。使用同一份只读策略，经 v0.1.0 shim 启动后，示例输出 `ready`、`fork-ok` 和 `PIPE-OK`，退出码为 `0`。 [MXC 原始报告](https://github.com/microsoft/mxc/issues/1061)

## 0.2.0 的兼容范围

上面的 v0.1.0 实测保留作历史对照。0.2.0 按目标进程架构选择内置 agent。创建阶段的地址预留与加载阶段的占位分别控制。具名事件根据显式运行时父目录处理，管道客户端和服务端采用一致的路径规则。详见[设计](design.md)与[兼容范围](compatibility.md)。

### 当前 shim 的普通 AppContainer 支持

当前 shim 在创建和打开匹配的 AppContainer 管道时均使用 `LOCAL\`。受测 Windows 版本中的原生 PSEC 会把无前缀名称解析到同一个包内路径，而普通 AppContainer 会拒绝用无前缀名称创建管道。[当前兼容结果](compatibility.md#普通-appcontainer) · [管道处理](design.md#hook-的职责)

## v0.1.0 的已知问题

- **共享 DLL 状态与命名对象。** BaseNamedObjects（BNO）重定向把命名对象放到各自的 IPC 命名空间后，加载同一个 MSYS DLL 文件的进程仍可能共用它的可写 `.cygwin_` 段。对齐 DLL 基址可以避免这类 `wincap.caps` 指针失效。运行时还需要让 Winsock 事件表和保护它的互斥对象使用相同的共享范围。上游系列提议把事件表和序列号计数器移入与这些互斥对象同目录的命名共享区段。 [共享映像节](compatibility.md#msys-运行时的共享映像节) · [运行时 PR #403](https://github.com/msys2/msys2-runtime/pull/403)
- **继承磁盘文件 stdout 或 stderr。** 在受测的 Git for Windows MSYS 3.6.10 组合里，重建描述符时 `QueryDosDeviceW` 被 PSEC 拒绝，Bash 启动时可能在 `fstat` 崩溃。运行时需要正确处理这次拒绝。BaseContainer 里的 DOS 卷路径查询也在 Windows/MXC 侧另有跟踪。 [磁盘文件重定向](compatibility.md#psec-下的磁盘文件重定向) · [MXC #1464](https://github.com/microsoft/mxc/issues/1464)
- **商店版 PowerShell。** 在受测的 PSEC 环境中，容器内无包身份的父进程无法启动 Microsoft Store 版 PowerShell，Windows 包激活请求被拒绝。这条激活路径仍需 Windows/PSEC 侧处理。 [商店版 PowerShell 测试结果](compatibility.md#psec-下的-microsoft-store-powershell) · [MXC #1758](https://github.com/microsoft/mxc/issues/1758)
- **缩放后输入。** 在受测的 Windows Terminal Git Bash 会话中，调整窗口大小后立即输入，偶尔会丢失第一个字符。 [兼容性说明](compatibility.md)
