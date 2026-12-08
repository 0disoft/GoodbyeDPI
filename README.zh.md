# GoodbyeDPI

[English](README.md) | [한국어](README.ko.md) | [Español](README.es.md) | **中文** | [Français](README.fr.md) | [हिन्दी](README.hi.md)

> [ValdikSS/GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) 的非官方分支。

用于绕过深度包检测（DPI）的 Windows 工具，支持被动 DPI（HTTP 重定向 / 伪造 TCP RST 注入）和主动在线 DPI。

提供 Windows x64 和 x86 构建版本。运行数据包引擎或管理 Windows 服务需要管理员权限以及 Windows PowerShell 5.1（尚未验证在 Windows 7/8/8.1 上的兼容性）。

## 快速开始

1. 从[最新发布页面](https://github.com/0disoft/GoodbyeDPI/releases/latest)下载对应架构的 ZIP 压缩包及其 `.zip.sha256` 文件。
2. 校验哈希值并将所有文件解压到同一个文件夹中（保持 `WinDivert` DLL 和驱动文件与可执行文件位于同一目录）：
   ```powershell
   Get-FileHash -Algorithm SHA256 PATH_TO_ZIP
   ```
3. 启动 `goodbyedpi-control.exe`：
   - 在全新的便携版压缩包中，**Setup** 会自动打开。使用 **Check settings** 验证配置，或点击 **Run once** 启动便携版引擎（显示 `Filters active. GoodbyeDPI is running.`；在控制台窗口按 `Ctrl+C` 停止）。
   - **Choose profile** 提供 **TCP compatibility**（`default`，即带 QUIC 阻断的 `-9` 预设）和 **Keep HTTP/3**（`keep-http3`，保持启用 QUIC）。
   - 可随时从系统托盘或运行 `goodbyedpi-control.exe --setup` 重新打开 Setup（脚本可使用 `--setup --json` / `--setup-run`）。

> [!NOTE]
> `v1.3.0` 版本提供未签名的可执行文件。要为未签名软件包安装服务，请使用 `.\manage.ps1 -Action Install -AllowUnsigned`（参见[Windows 服务与托盘](#windows-服务与托盘)）；对于已签名软件包，请在 Setup 中使用 **Install service**。

也可以直接从提权终端运行 `start.cmd` 和 `goodbyedpi.exe`。默认情况下，除非传入 DNS 重定向参数，否则不会修改 DNS 设置。

## CLI 用法与选项

无需打开驱动即可验证或检查实际生效的设置：

```sh
goodbyedpi.exe --version
goodbyedpi.exe --check-config -9
goodbyedpi.exe --preview-config -9 --keep-quic
goodbyedpi.exe --preview-config-json -9 --keep-quic
```

将 `--check-config`、`--preview-config` 或 `--preview-config-json` 放在最前面，后接需要评估的选项。`goodbyedpi-control.exe` 无需管理员权限即可使用 `--preview-config` 和 `--preview-config-json`。

### 支持的参数

运行 `goodbyedpi.exe --help` 查看当前构建版本支持的选项：

```text
Usage: goodbyedpi.exe [OPTION...]
 -h, --help               show usage
 --version                show the program version
 --check-config           validate settings without opening the driver
 --preview-config         put first to validate settings and explain their sources
 --preview-config-json    put first to validate and print effective settings as JSON
 -p          block passive DPI
 -q          block QUIC/HTTP3
 -r          replace Host with hoSt
 -s          remove space between host header and its value
 -m          mix Host header case (test.com -> tEsT.cOm)
 -f <value>  set HTTP fragmentation to value
 -k <value>  enable HTTP persistent (keep-alive) fragmentation and set it to value
 -n          do not wait for first segment ACK when -k is enabled
 -e <value>  set HTTPS fragmentation to value
 -a          additional space between Method and Request-URI (enables -s, may break sites)
 -w          try to find and parse HTTP traffic on all processed ports (not only on port 80)
 --port        <value>    additional TCP port to perform fragmentation on (and HTTP tricks with -w)
 --ip-id       <value>    handle additional IP ID (decimal, drop redirects and TCP RSTs with this ID).
                          This option can be supplied multiple times.
 --dns-addr    <value>    redirect UDPv4 DNS requests to the supplied IPv4 address (experimental)
 --dns-port    <value>    redirect UDPv4 DNS requests to the supplied port (53 by default)
 --dnsv6-addr  <value>    redirect UDPv6 DNS requests to the supplied IPv6 address (experimental)
 --dnsv6-port  <value>    redirect UDPv6 DNS requests to the supplied port (53 by default)
 --dns-verb               print verbose DNS redirection messages
 --blacklist   <txtfile>  perform circumvention tricks only to host names and subdomains from
                          supplied text file (HTTP Host/TLS SNI).
                          This option can be supplied multiple times.
 --config FILE            load a local versioned profile file.
 --profile NAME           choose a profile from that file (default: default).
 --print-builtin-profiles print the built-in profiles in profiles.ini format.
 --list-profiles          list names from the profile file without opening the driver.
 --include-domains FILE   apply HTTP Host/TLS SNI handling to listed domains.
 --exclude-domains FILE   skip listed domains before checking includes.
 --keep-quic              disable the separate QUIC blocking rule.
 --allow-no-sni           allow complete ClientHello messages without SNI when exclusions are empty.
 --observe-tls            report bounded ClientHello observation for captured TCP traffic.
 --frag-by-sni            if SNI is detected in TLS packet, fragment the packet right before SNI value.
 --set-ttl     <value>    activate Fake Request Mode and send it with supplied TTL value.
                          DANGEROUS! May break websites in unexpected ways. Use with care (or --blacklist).
 --auto-ttl    [a1-a2-m]  activate Fake Request Mode, automatically detect TTL and decrease
                          it based on a distance. If the distance is shorter than a2, TTL is decreased
                          by a2. If it's longer, (a1; a2) scale is used with the distance as a weight.
                          If the resulting TTL is more than m(ax), set it to m.
                          Default (if set): --auto-ttl 1-4-10. Also sets --min-ttl 3.
                          DANGEROUS! May break websites in unexpected ways. Use with care (or --blacklist).
 --min-ttl     <value>    minimum TTL distance (128/64 - TTL) for which to send Fake Request
                          in --set-ttl and --auto-ttl modes.
 --wrong-chksum           activate Fake Request Mode and send it with incorrect TCP checksum.
                          May not work in a VM or with some routers, but is safer than set-ttl.
 --wrong-seq              activate Fake Request Mode and send it with TCP SEQ/ACK in the past.
 --native-frag            fragment (split) the packets by sending them in smaller packets, without
                          shrinking the Window Size. Works faster (does not slow down the connection)
                          and better.
 --reverse-frag           fragment (split) the packets just as --native-frag, but send them in the
                          reversed order. Works with the websites which could not handle segmented
                          HTTPS TLS ClientHello (because they receive the TCP flow "combined").
 --fake-from-hex <value>  Load fake packets for Fake Request Mode from HEX values (like 1234abcDEF).
                          This option can be supplied multiple times, in this case each fake packet
                          would be sent on every request in the command line argument order.
 --fake-with-sni <value>  Generate fake packets for Fake Request Mode with given SNI domain name.
                          The packets mimic Mozilla Firefox 130 TLS ClientHello packet
                          (with random generated fake SessionID, key shares and ECH grease).
                          Can be supplied multiple times for multiple fake packets.
 --fake-gen <value>       Generate random-filled fake packets for Fake Request Mode, value of them
                          (up to 30).
 --fake-resend <value>    Send each fake packet value number of times.
                          Default: 1 (send each packet once).
 --max-payload [value]    packets with TCP payload data more than [value] won't be processed.
                          Use this option to reduce CPU usage by skipping huge amount of data
                          (like file transfers) in already established sessions.
                          May skip some huge HTTP requests from being processed.
                          Default (if set): --max-payload 1200.

LEGACY modesets:
 -1          -p -r -s -f 2 -k 2 -n -e 2 (most compatible mode)
 -2          -p -r -s -f 2 -k 2 -n -e 40 (better speed for HTTPS yet still compatible)
 -3          -p -r -s -e 40 (better speed for HTTP and HTTPS)
 -4          -p -r -s (best speed)

Modern modesets (more stable, more compatible, faster):
 -5          -f 2 -e 2 --auto-ttl --reverse-frag --max-payload
 -6          -f 2 -e 2 --wrong-seq --reverse-frag --max-payload
 -7          -f 2 -e 2 --wrong-chksum --reverse-frag --max-payload
 -8          -f 2 -e 2 --wrong-seq --wrong-chksum --reverse-frag --max-payload
 -9          -f 2 -e 2 --wrong-seq --wrong-chksum --reverse-frag --max-payload -q (this is the default)

 Note: combination of --wrong-seq and --wrong-chksum generates two different fake packets.
```

## 本地配置文件（`profiles.ini`）

创建 `version = 1` 的配置文件以复用选项组合和域名列表：

```ini
version = 1

[profile default]
arg = -8
include = domains.txt
exclude = exceptions.txt

[profile legacy]
arg = -4
```

验证或运行配置文件：

```sh
goodbyedpi.exe --check-config --config profiles.ini --profile default
goodbyedpi.exe --config profiles.ini --profile default
```

- 配置文件参数优先于 CLI 参数进行评估（例如在 `-9` 之后加上 `--keep-quic` 会禁用 QUIC 阻断）。
- 域名文件（`include`、`exclude` 或 `--blacklist`）每行一个 ASCII 域名（支持 `#` 注释和 UTF-8 BOM），不区分大小写且匹配子域名，排除列表优先。
- 域名规则仅在数据包包含可读的 HTTP `Host` 或 TLS ClientHello SNI 时生效。Encrypted ClientHello（ECH，[RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html)）会对基于 SNI 的规则隐藏主机名。
- `--observe-tls` 会将受限的 ClientHello 遥测数据（仅计数，最多 64 个流 / 5 秒）添加到控制台退出输出和托管版 `--status --json` / `--diagnose --json` 快照（`engine.tls_observation`）。

## Windows 服务与托盘

### 安装与管理服务（`manage.ps1`）

在已解压并完成校验的目录中，从提权的 Windows PowerShell 5.1 会话运行：

```powershell
# 已签名版本：
.\manage.ps1 -Action Install

# 未签名版本（例如 v1.3.0）：
.\manage.ps1 -Action Install -AllowUnsigned
```

- **升级与发布者固定**：已签名版本默认仅允许来自同一发布者的更新；可使用 `-ExpectedPublisher THUMBPRINT` 固定或轮换签名证书，或在更新未签名安装时使用 `-AllowUnsigned`。
- **从 0.x 迁移**：运行 `.\manage.ps1 -Action PreviewUpdate -Json`（若未签名则加 `-AllowUnsigned`），可将旧版 INI 配置复制到托管的 `imported-profile` 修订版本中。
- **恢复、回滚与卸载**：
  - `.\manage.ps1 -Action Recover -Json` — 检查并处理任何中断的服务变更（`none`、`restored`、`committed`）。
  - `.\manage.ps1 -Action Rollback` — 恢复上一版本的构建和策略。
  - `.\manage.ps1 -Action Uninstall` — 移除 Windows 服务注册（文件保留在 `Program Files\GoodbyeDPI` 中）。

### 控制器诊断与连接检查

运行 `goodbyedpi-control.exe` 打开托盘，或在命令行查询状态与连通性：

| 命令 | 用途 |
| --- | --- |
| `goodbyedpi-control.exe --status [--json]` | 服务状态、当前 `policy_generation`、驱动就绪状态、数据包计数器（托管 v1.x 为 schema 2；旧版使用 `--json-v1`） |
| `goodbyedpi-control.exe --diagnose [--json]` | 检查提权状态、架构、捆绑文件、BFE、WinDivert 与托管服务就绪情况（无需管理员权限） |
| `goodbyedpi-control.exe --probe URL [--json]` | 通过 TCP 直接执行 WinHTTP 检测，显示 DNS/TCP/TLS/HTTP 阶段（收到 HTTP 响应退出码 `0`，失败 `1`，参数无效 `87`） |
| `goodbyedpi-control.exe --compat-report URL` | 保存匿名化的本地兼容性 JSON（省略 URL、地址、路径和配置名称） |

### 托管策略（`policy.ini`）

通过 `-SettingsDirectory PATH` 指定包含 `policy.ini` 和相对路径 `.txt` 列表的策略目录，并使用 `goodbyedpi-control.exe --preview-policy-json PATH\policy.ini` 进行离线验证：

```ini
version = 2
preset = keep-http3
unmatched = pass
observe-tls = true

[policy local-http]
priority = 10
protocol = http
include = local.txt
mode = http-host-case

[policy keep-original]
priority = 5
protocol = both
include = exemptions.txt
mode = pass
```

- 出站 TCP 负载优先匹配 `priority` 数值最小的规则（`inherit`、`pass` 或 `http-host-case`）；未匹配的流量应用 `unmatched`。
- 通过热激活预览并应用仅限策略的更新（最多支持 16,384 个跟踪连接和 4 个策略槽位；当 `preset`、`observe-tls` 和捕获过滤器未变更时无需重启服务）：

```powershell
.\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -Json
.\manage.ps1 -Action ActivatePolicy -SettingsDirectory PATH -ExpectedReview TOKEN -ExpectedGeneration GENERATION
```

如果所有策略槽位均被活动连接占用，可添加 `-Restart` 强制重启服务。`--status --json` 会在 `policy_activation` 字段下报告结果。

### 手动注册服务

在提权的命令提示符中运行（请先用 `--check-config` 验证参数）：

```batch
sc.exe create GoodbyeDPI binPath= "\"C:\Tools\GoodbyeDPI\goodbyedpi.exe\" -9" start= demand
sc.exe start GoodbyeDPI
sc.exe query GoodbyeDPI
```

停止并删除服务请依次执行 `sc.exe stop GoodbyeDPI` 和 `sc.exe delete GoodbyeDPI`。

## 工作原理

- **被动 DPI**：丢弃 IP ID 为 `0x0000` / `0x0001` 的伪造 HTTP `302` 重定向和 TCP `RST` 数据包。
- **主动 DPI**：使用 TCP 分片（首包及持久 HTTP 连接）、`Host` 头大小写/空格调整（`-a` 会在请求行中添加空格，严格遵循 [RFC 9112 §3](https://www.rfc-editor.org/rfc/rfc9112.html#section-3) 的服务器可能会拒绝），以及伪造 HTTP/HTTPS 数据包（TTL、错误校验和或过往 TCP 序列号/ACK）。
- 数据包捕获与重注入通过 Windows 筛选平台（WFP）上的 [WinDivert](https://github.com/basil00/Divert) 运行。

## 从源码构建与测试

需要 C17、**GNU Make**、[MinGW-w64 GCC](https://mingw-w64.org) 和 Python 3。

```sh
# 1. 准备经过校验的 WinDivert 头文件与二进制文件
python3 tools/release.py prepare .windivert

# 2. 构建可执行文件（切换 x64 <-> x86 前请先运行 `make -C src clean`）
make -C src CPREFIX=x86_64-w64-mingw32- BIT64=1 WINDIVERTHEADERS="$PWD/.windivert/WinDivert-2.2.0-D/include"
make -C src CPREFIX=i686-w64-mingw32- WINDIVERTHEADERS="$PWD/.windivert/WinDivert-2.2.0-D/include"

# 3. 打包便携版 ZIP + SHA-256 + .build.json
python3 tools/release.py package .windivert src/goodbyedpi.exe x64 dist
```

- **主机解析器/跟踪器测试**：`make -C src core-test`
- **Windows 桩测试回归套件**：构建 `default test-exe`，将对应的 `WinDivert.dll` 放在二进制文件旁，然后运行 `python tests/smoke.py src/goodbyedpi-test.exe --control src/goodbyedpi-control.exe`。
- **一次性虚拟机发布与实时策略门控**：`.\tests\verify-release.ps1 -PreviousPackage ... -CurrentPackage ... -Architecture x64 -SourceCommit ...`、`tests/live-service.ps1`、`tests/live-policy.ps1` 和 `tests/live-reload.ps1`。
- **基准测试**：构建 `packet-benchmark` 并使用 `tests/compare-packet-benchmark.py` 或 `tests/compare-driver-tcp.ps1`。
- **已签名发布**：从匹配 `src/version.h` 的标签触发 **Sign and verify a GoodbyeDPI release**，或通过以下命令验证已签名的下载文件：
  ```sh
  gh attestation verify ZIP -R 0disoft/GoodbyeDPI --signer-workflow 0disoft/GoodbyeDPI/.github/workflows/signed-release.yml --source-ref refs/tags/TAG --deny-self-hosted-runners
  ```

## 已知问题

- **Intel/Qualcomm Killer 网卡**：在 Killer Control Center 中禁用 `Advanced Stream Detect`（[详情](https://github.com/ValdikSS/GoodbyeDPI/issues/541#issuecomment-2296038239)）。
- **QUIK 交易软件**：请在 GoodbyeDPI 之前启动 QUIK（[详情](https://github.com/ValdikSS/GoodbyeDPI/issues/677#issuecomment-2390595606)）。
- ~~部分 SSL/TLS 协议栈无法处理分片的 ClientHello 数据包（[#4](https://github.com/ValdikSS/GoodbyeDPI/issues/4)、[#64](https://github.com/ValdikSS/GoodbyeDPI/issues/64)）~~ — 已在 v0.1.7 中修复。
- ~~ESET 杀毒软件与 WinDivert 不兼容（[#91](https://github.com/ValdikSS/GoodbyeDPI/issues/91)）~~。

## 类似项目与致谢

- 类似工具：[zapret](https://github.com/bol-van/zapret) · [Green Tunnel](https://github.com/SadeghHayeri/GreenTunnel) · [DPI Tunnel (CLI](https://github.com/nomoresat/DPITunnel-cli) / [Android)](https://github.com/nomoresat/DPITunnel-android) · [PowerTunnel (Desktop](https://github.com/krlvm/PowerTunnel) / [Android)](https://github.com/krlvm/PowerTunnel-Android) · [SpoofDPI](https://github.com/xvzc/SpoofDPI) / [SpoofDPI-Platform](https://github.com/r3pr3ss10n/SpoofDPI-Platform) · [GhosTCP](https://github.com/macronut/ghostcp) · [ByeDPI](https://github.com/hufrea/byedpi) / [ByeDPIAndroid](https://github.com/dovecoteescapee/ByeDPIAndroid/) / [ByeByeDPI](https://github.com/romanvht/ByeByeDPI/) · [youtubeUnblock](https://github.com/Waujito/youtubeUnblock/)
- 致谢：@basil00 开发的 [WinDivert](https://github.com/basil00/Divert)，以及 [BlockCheck](https://github.com/ValdikSS/blockcheck) 的贡献者。
