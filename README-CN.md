# Frida GUI Helper

[English](README.md) | 中文

一个面向 Windows 桌面的 Frida Android 工作台。2.0 使用 Tauri 2（Rust 后端）与
Vue 3 + TypeScript + Tailwind v4 + CodeMirror 6 前端，把设备扫描、
`frida-server` 管理、进程选择、脚本注入和实时日志收进同一个工作台，不再需要
在多个页签之间来回切换。

> 请仅在你拥有或已获得明确授权的设备和应用上使用本工具。
>
> **分支说明：** 2.0 活跃开发分支为 `v2.0`（Tauri 2 + Rust + Vue 3），旧版 `v1.0.x`（Go + Wails）已归档且不再维护。

## 功能特性

- **内置 Frida MCP 服务（32 个工具、4 个资源、2 个提示模板）**：打开软件自动在本地回环（`http://127.0.0.1:27045/mcp`，Bearer Token 鉴权，Streamable HTTP）启动，支持 Claude Code、Cursor、Codex 等外部 Agent 完整接管预检、设备与 `frida-server` 管理、APK 加固探测、脚本编写入库、注入运行、会话内 RPC/Eval、正则/聚合日志读取与崩溃自动取证，并与桌面端实时共享状态。
- **非 REPL 结构化 Python 桥接引擎**：自动绑定与 `frida` CLI 同环境的 Python 解释器，绕过 `frida-tools` 交互式 REPL，彻底解决 Windows cp936 崩溃、中文乱码与 11 行 CLI Banner 噪声，输出结构化 `send()` 载荷、真实目标 PID 及会话内 `call_rpc` / `eval_in_session`（无匹配解释器时自动降级回 UTF-8 CLI 模式）。
- 通过 ADB 发现 USB / Wi-Fi 设备，并展示 Root、ABI、SELinux 和
  `frida-server` 状态，内置 APK 加固/反调试识别与崩溃证据自动采集。
- 展示 App 和进程列表，支持 Attach 与 Spawn。
- 一键推送、启动、重启和停止 `frida-server`，并精确比对电脑端与设备端版本。
- **系统优先的工具链**：`adb` 与 `frida` 默认从 `PATH`、已激活的 venv、conda、
  pipx 或自定义路径解析。环境齐全的开发者无需下载任何东西。
- 可选的受管模式适合离线或锁定版本：按已连接设备的 ABI 只下载一个
  `frida-server`，支持自定义镜像/代理并强制校验 SHA-256。不内置 Python，也不
  再捆绑四架构全家桶。
- 注入前 7 项检查与一键修复。默认手动触发，也可持久化开启“每次注入前自动检查”。
- 多会话并发隔离：stdout/stderr 有界缓冲、退出码、退出原因和运行时长，并支持
  一键重注入与终止子进程树。
- `@frida-gui` 元数据声明类型化参数，界面自动生成表单，并按安全 JavaScript
  字面量渲染，绝不使用 `eval`。
- 运行配置 Profiles 保存设备、目标、Attach/Spawn、脚本快照、参数和 server 路径，
  支持一键运行上次配置。
- 智能错误分类器覆盖常见 Frida 报错并给出可操作恢复入口，诊断包导出前自动脱敏。
- CodeShare 脚本先进入编辑器审查，仅在运行时按 SHA-256 源码指纹确认信任。
- 内置 Script Hub 对齐现代 Frida 16/17 API，包含 `hookNowOrOnLoad`、DEX Dump、
  SSL Pinning、Native Trace/Patch 等模板。
- `Ctrl+K` 命令面板收口 18 项诊断/运维动作；底部终端抽屉支持多会话标签与过滤；
  内置 Dark（默认）/ Light / System 三态主题。

## 内置脚本模板

诊断与信息：

- 连接探针
- Java Runtime 探针
- 已加载类枚举
- Intent 传递监控

Java：

- Java method hook（Java 方法 Hook）
- 使用 `Java.registerClass` 动态创建 Java 类

Native：

- Deferred native hook（使用 `hookNowOrOnLoad` 延迟挂载 Native 导出）
- 使用 `Memory.scan` 进行内存扫描和补丁
- DEX 内存扫描与 Dump
- 使用 `NativeFunction` 和 `rpc.exports` 进行 Native 调用与 RPC

追踪与替换：

- 使用 `Stalker` 追踪 Native 执行流
- 使用 `Interceptor.replace` 和 `Arm64Writer` 替换 Native 函数

安全：

- Crypto monitor（JCA `Cipher` 与 `MessageDigest` 监控）
- SSL Pinning 绕过（Conscrypt、OkHttp、`SSLContext.init`）

以上为 Script Hub 随包提供的全部 14 个模板。所有模板在注入前都可以编辑；常用参数
会显示为表单，不再需要直接修改 `packageName`、`moduleName` 等源码变量，不适合表单
表达的 patch 字节等内容仍可在编辑器中调整。

自定义脚本也可以声明参数表单。占位符不要额外添加引号，运行时会按参数类型生成
安全的 JavaScript 字面量：

```javascript
/*
@frida-gui
{"name":"模块检查","parameters":[{"name":"moduleName","label":"模块名","type":"string","required":true,"default":"libfoo.so"}]}
*/
const moduleName = {{moduleName}};
```

## 环境要求

- Windows 10 / 11 x64，且具备 WebView2（当前系统通常已自带，缺失时安装器会引导）
- 仅从源码构建时需要 Node.js 22.12+ 与 Rust 1.77+
- 通过 USB 连接并开启 USB 调试的 Android 设备
- 使用 `frida-server` 工作流时，Android 设备通常需要 Root
- 电脑端 Frida CLI 与 Android 端 `frida-server` 版本必须完全一致

## 分发形态

每次发布都基于同一次构建提供两个 Windows x64 产物，并附带双条目 `SHA256SUMS`：

| 产物            | 文件                                                | 用途                                                                                                         |
| --------------- | --------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| NSIS 安装包     | `Frida-GUI-Helper-v2.0.0-windows-x64-setup.exe`     | 为当前用户安装并提供开始菜单入口；系统缺少 WebView2 时下载并安装其引导程序。                                  |
| Portable 便携包 | `Frida-GUI-Helper-v2.0.0-windows-x64-portable.zip`  | 解压即运行 `Frida-GUI-Helper.exe`，无需安装；`LICENSE`、`README.md`、`README-CN.md` 随包携带。                 |

`SHA256SUMS` 采用 `sha256sum -c` 格式（`<小写摘要> *<文件名>`），两种工具都能校验：

```powershell
# Windows PowerShell：把打印出的摘要与 SHA256SUMS 中对应行对比
gc .\SHA256SUMS
get-filehash .\Frida-GUI-Helper-v2.0.0-windows-x64-setup.exe -Algorithm SHA256
```

```bash
# Linux、macOS 或 Git Bash，在产物所在目录执行
sha256sum -c SHA256SUMS
```

发布工作流对两个产物均强制 15 MB 上限，超标即失败，不会带着超限体积发布。

### 轻量化指标

| 指标                          | 目标        | 卡点                              |
| ----------------------------- | ----------- | --------------------------------- |
| NSIS 安装包与便携 ZIP         | 低于 15 MB  | `release.yml`，生成 Release 之前  |
| `frontend/dist` 全部产物      | 低于 1.5 MB | `ci.yml` 与 `release.yml`         |
| 首屏 JS（gzip，不含编辑器）   | 低于 250 KB | 编辑迭代时人工核对                |
| 不内置 Python / Monaco        | 零字节      | 依赖评审                          |

本次发布对标的 Frida 版本固定写在 [FRIDA_VERSION](FRIDA_VERSION)（`17.16.4`），并在发布
说明中同步，因此设备端 server 与电脑端 CLI 始终只有一个可比的权威值。

## 快速开始

1. 从 Release 下载 NSIS 安装包或 Portable 便携包，并按上文用 `SHA256SUMS` 校验。
2. 启动 Frida GUI Helper，在左侧设备切换器中选择设备。
3. 查看底部工具链状态。若 `adb` 或 `frida` 缺失，在设置中填写路径覆盖，或按设备
   ABI 拉取单个受管文件。
4. 运行 Pre-flight 并修复报告的问题。
5. 推送并启动 `frida-server`。
6. 选择 App 或进程，切换 Attach/Spawn，然后注入。
7. 将当前配置保存为 Profile，下次一键运行。

## 工具链解析顺序

`adb` 与 `frida` 按以下顺序解析：

1. 设置中保存的自定义路径覆盖。覆盖无效时直接报错，不会回落到后续来源。
2. 系统 `PATH`。
3. 当前激活的 Python 虚拟环境（`VIRTUAL_ENV`）。
4. 当前激活的 conda 环境（`CONDA_PREFIX`）。
5. pipx 二进制目录（`PIPX_HOME`、`PIPX_BIN_DIR`，再回落到用户级 pipx 目录）。
6. 可选的受管目录，仅在已开启受管模式或显式配置受管目录时参与。
7. 全部未命中：返回类型化的 `toolchain_missing` 错误，包含工具名、已尝试的探测点和
   恢复入口。

受管模式是可选能力：使用独立目录，每个下载都校验 SHA-256，缺少摘要时直接失败。
`frida-server` 按 ABI 缓存在应用缓存目录，绝不写入源码仓库。

## 开发构建

前置条件：Node.js 22.12+、带 `clippy` 与 `rustfmt` 的 Rust 1.77+、Windows 上的
[Tauri 2 依赖](https://v2.tauri.app/start/prerequisites/)，以及用于安装包的 NSIS。

```powershell
# 前端依赖
npm --prefix frontend ci

# 前端单测、类型检查、生产构建
npm --prefix frontend test
npm --prefix frontend run build

# Rust 格式化、静态检查、测试
cargo fmt --manifest-path src-tauri/Cargo.toml --all -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml

# 版本单一真相源：VERSION、package.json、tauri.conf.json、Cargo.toml
pwsh tools/check-version.ps1 -SelfTest
pwsh tools/check-version.ps1
```

启动开发模式：

```powershell
cargo install tauri-cli --version "^2" --locked
cd src-tauri
cargo tauri dev
```

构建 Windows 安装包：

```powershell
cd src-tauri
cargo tauri build --bundles nsis
```

产物位于
`src-tauri/target/release/bundle/nsis/Frida GUI Helper_<version>_x64-setup.exe`。
CI 与发布工作流执行相同的前端、Rust 和版本门禁；发布时会同时提供安装包、便携
ZIP 以及覆盖两者的双条目 `SHA256SUMS`。

### 本地 release 验证

执行 `cargo tauri build --bundles nsis` 后，可在本地复现发布体积卡点：

```powershell
$ceiling = 15MB
$distBudget = 1572864  # 1.5 MB：frontend/dist 会被嵌进可执行文件

$artifacts = @(Get-ChildItem -Path src-tauri/target/release/frida-gui-helper.exe,
  src-tauri/target/release/bundle/nsis/*-setup.exe -ErrorAction SilentlyContinue)
foreach ($file in $artifacts) {
  "{0,-46} {1,10:N2} MB" -f $file.Name, ($file.Length / 1MB)
  if ($file.Length -ge $ceiling) { Write-Error "$($file.Name) reached the 15 MB ceiling" }
}

$dist = (Get-ChildItem frontend/dist -Recurse -File | Measure-Object Length -Sum).Sum
"frontend/dist {0:N0} bytes (budget {1:N0})" -f $dist, $distBudget
```

## 常见问题排查

如果 Spawn 或 Attach 失败，请先验证 Frida 基础链路：

1. 工具链状态：确认 `adb` 与 `frida` 来自路径覆盖、Python 环境还是 `PATH`。
2. 检查 `frida-server`：确认进程存在。
3. 检查 server 身份：确认以 `root` 运行。
4. 检查 server 版本：确认与电脑端 Frida CLI 完全一致。
5. 官方 smoke test：确认 `frida-ps -U` 正常。

如果 `frida-ps -U` 失败，脚本注入通常也会失败。请把电脑端与设备端升级到同一个
Frida 官方版本后重试。

## 安全说明

- 不要提交私钥、`.env` 文件、证书、Android 签名文件或本地工具缓存。
- 不要提交个人机器路径、用户名或本地日志。
- ADB、Frida release、`frida-server` 等第三方二进制文件应通过 GitHub Release
  assets 发布，不建议直接提交到源码仓库。
- 诊断包导出前会脱敏：序列号、用户名、用户目录和 token 都会被移除。

## 参考资料

- Frida 官方文档：https://frida.re/docs/home/
- Android 配置说明：https://frida.re/docs/android/
- JavaScript API：https://frida.re/docs/javascript-api/
- Frida Releases：https://github.com/frida/frida/releases
- Tauri 2：https://v2.tauri.app/
- LinuxDo：https://linux.do/
- 吾爱破解 52pj：https://www.52pojie.cn/

## 许可证

本项目使用 MIT License。详见 [LICENSE](LICENSE)。
