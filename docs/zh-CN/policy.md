# PSEC 策略指南

[使用说明](getting-started.md) · [MXC ProcessContainer](mxc-compatibility.md) · [微软 MXC 策略定义](https://github.com/microsoft/mxc/blob/main/docs/schema.md)

用 `psec-run.exe` 创建原生 PSEC 环境。如果 MXC 等启动器已经创建环境，在原启动器中配置授权，将 shim 放在目标程序前即可。文件和网络访问仍受原策略约束。

## 从工作区开始

以 Git Bash 为例，将下面的 JSON 保存为不带 BOM 的 UTF-8 文件。替换为实际存在的 Windows 绝对路径。从工作区启动，将 HOME、临时文件和构建输出放在可写子目录。策略只控制访问，环境变量需另行设置。

```json
{
  "filesystem": {
    "readonlyPaths": ["C:\\Windows", "C:\\Program Files\\Git", "C:\\Tools\\Compat"],
    "readwritePaths": ["C:\\Work\\Demo"],
    "deniedPaths": ["C:\\Work\\Demo\\private"]
  }
}
```

用 `psec-run.exe --policy=policy.json -- msys-sandbox-compat-shim.exe -- COMMAND` 启动。验证目标程序能在工作区创建临时文件，且无法打开拒绝目录中的已知文件。[演示脚本](getting-started.md)会准备独立的用户目录和临时目录。

## 与 MXC 复用配置

可复用 MXC 策略中下列字段。传给启动器的文件从策略对象本身开始。外层配置包装、代理和后端选择不会通过该工具生效。

| 字段 | 行为 |
| --- | --- |
| `filesystem.readonlyPaths`、`readwritePaths`、`deniedPaths` | 使用绝对路径，工作区之外还要考虑工具和运行时文件。 |
| `processContainer.filesystem.enumeratePaths` | 需要 PSEC 1.1。遍历、列举和切换目录分别验证。 |
| `network.egress.default`、`allow`、`deny` | 直接出站规则，支持数字形式的 CIDR 目标和端口。 |
| `network.ingress.default`、`hostLoopback` | 普通入站和宿主回环独立控制。允许任一项都需要 1.1。 |

`--psec-version=auto` 选择策略所需的最低合约。在支持的主机上可用 `--psec-version=1.1` 固定测试版本。启动器对未知字段向 stderr 发出警告并忽略该字段。拼错的限制可能不生效，使用前应检查警告并实测预期的拒绝行为。已知字段的非法值仍会导致校验失败。非空网络规则如果只含未知键，启动器会跳过整条规则。若指定的目标或端口列表内所有条目均无法识别，也会跳过该规则。部分可识别的规则只按受支持字段生效。

## 联网构建

网络动作默认拒绝。只测试本地套接字时，可按需单独允许 `network.ingress.hostLoopback`。该授权也能让程序接触宿主服务。启动器拒绝将宿主回环授权与非空的出站允许或拒绝规则列表组合使用。

以下片段还允许出站访问。只有同时需要两项能力时，才把它合并到前面的文件策略。例如一次性 CI 安装既要下载依赖，又要运行套接字测试。这项授权允许访问的范围超过软件包镜像。

```json
{
  "network": {
    "egress": { "default": "allow" },
    "ingress": { "default": "deny", "hostLoopback": "allow" }
  }
}
```

## 排查实际负载

保持运行时、命令、工作目录和输入一致，对照宿主、单独 PSEC 和 PSEC 加 shim。比较退出码前，确认 shell 已经执行到目标用例。每次只改变一项授权，记录最早失败的操作。环境支持时可用[学习模式](getting-started.md)辅助定位。

- **能列目录却无法进入。** [Arm 对照](https://github.com/hzqmwne/msys-sandbox-compat/actions/runs/49342662211)中，请求目录遍历句柄成功，带与不带 shim 的 `SetCurrentDirectoryW` 均返回错误 5。仅给该目录追加写权限后切换成功。另一台 x64 主机只读即可。检查实际进入的路径，包括 libtoolize 内部切换的辅助目录。
- **打包时绝对路径失败。** [m4 实测](https://github.com/hzqmwne/msys-sandbox-compat/actions/runs/49248294489)中，增加盘根枚举权限后 `stat /c` 成功，`mkdir -p` 仍失败。可在一次性运行时中准备独立的可写构建子目录，共享安装保持只读。
- **POSIX IPC 失败。** 用 `cygpath -aw /dev/shm` 核对实际安装路径。受测 MSYS2 的命名信号量和共享内存会用到这个磁盘目录。分别验证该目录写入和套接字对所需的宿主回环。
- **构建停在下载阶段。** 将域名解析、依赖可用性与编译和 fork 分开验证。[Arm 联网测试](https://github.com/hzqmwne/msys-sandbox-compat/actions/runs/49368502996)中 keyring 通过，PyO3 0.27.2 也已下载，但它最高支持 Python 3.14，拒绝了 3.15。
- **runtime 组在路径测试后失败。** 同一轮的 144 项路径转换全部通过，随后[创建目录联接的命令](https://github.com/msys2/msys2-tests/blob/226d005ca5821c577e4a9c1c4dd167a69a1e6cb4/runtime/symlinks/make-menagerie.sh#L20)报拒绝访问。另一台 x64 主机上，即使工作区可写，原生 `cmd` 在 PSEC 内创建目录联接也失败。应将这个操作与普通文件创建分开验证。
