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
> 除非通过 Authenticode 签名发布工作流构建，否则常规版本分发的均为未签名的可执行文件。要为未签名软件包安装服务，请使用 `.\manage.ps1 -Action Install -AllowUnsigned`（参见[Windows 服务与托盘](#windows-服务与托盘)）；对于已签名软件包，请在 Setup 中使用 **Install service**。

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
 -h, --help                 show usage
 --version                  show the program version
 --check-config             validate and print settings without opening the driver
 --preview-config           put first to validate settings and explain their sources
 --preview-config-json      put first to validate and print effective settings as JSON
 --explain-policy-json FILE http|tls [HOST]  evaluate a local policy for one host
 --config FILE             read named profiles from a local file
 --profile NAME            select a profile (default: default)
 --print-builtin-profiles  print the built-in profiles in profiles.ini format
 --list-profiles            show the names in --config FILE
 --include-domains FILE    apply hostname-based changes to listed domains
 --exclude-domains FILE    skip listed domains before checking includes
 --keep-quic               disable the separate QUIC blocking rule
 -p          block passive DPI
 -q          block QUIC/HTTP3
 -r          replace Host with hoSt
 -s          remove space between host header and its value
 -a          additional space between Method and Request-URI (enables -s, may break sites)
 -m          mix Host header case (test.com -> tEsT.cOm)
 -f <value>  set HTTP fragmentation to value
 -k <value>  enable HTTP persistent (keep-alive) fragmentation and set it to value
 -n          do not wait for first segment ACK when -k is enabled
 -e <value>  set HTTPS fragmentation to value
 -w          try to find and parse HTTP traffic on all processed ports (not only on port 80)
 --port        <value>    additional TCP port to perform fragmentation on (and HTTP tricks with -w)
 --ip-id       <value>    handle additional IP ID (decimal, drop redirects and TCP RSTs with this ID).
 --dns-addr    <value>    redirect UDPv4 DNS requests to the supplied IPv4 address (experimental)
 --dns-port    <value>    redirect UDPv4 DNS requests to the supplied port (53 by default)
 --dnsv6-addr  <value>    redirect UDPv6 DNS requests to the supplied IPv6 address (experimental)
 --dnsv6-port  <value>    redirect UDPv6 DNS requests to the supplied port (53 by default)
 --dns-verb               print verbose DNS redirection messages
 --blacklist FILE         alias for --include-domains (repeatable)
 --allow-no-sni           allow complete ClientHello messages without SNI when exclusions are empty.
 --observe-tls            report bounded ClientHello observation without changing packet handling.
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
                          Could be combined with --set-ttl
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

# 未签名版本：
.\manage.ps1 -Action Install -AllowUnsigned
```

- **升级与发布者固定**：已签名版本默认仅允许来自同一发布者的更新；可使用 `-ExpectedPublisher THUMBPRINT` 固定或轮换签名证书，或在更新未签名安装时使用 `-AllowUnsigned`。
- **从 0.x 迁移**：运行 `.\manage.ps1 -Action PreviewUpdate -Json`（若未签名则加 `-AllowUnsigned`），可将旧版 INI 配置复制到托管的 `imported-profile` 修订版本中。
- **恢复、回滚与卸载**：
  - `.\manage.ps1 -Action Recover -Json` — 检查并处理任何中断的服务变更（`none`、`restored`、`committed`）。
  - `.\manage.ps1 -Action PreviewRollback -Json` — 显示上一版本的构建和策略，以及恢复它们是否会重启托管 v3 服务。
  - `.\manage.ps1 -Action Rollback` — 恢复上一版本的构建和策略。
  - `.\manage.ps1 -Action Uninstall` — 移除 Windows 服务注册（文件保留在 `Program Files\GoodbyeDPI` 中）。

### 控制器诊断与连接检查

运行 `goodbyedpi-control.exe` 打开托盘。对于已安装的 v1.5.0 或更高版本服务，选择 **Review and apply policy…** 并选择包含 `policy.ini` 及其域名列表的文件夹。选择 **Review rollback…** 可检查上一版本的构建和策略。在管理员批准后，预览界面会显示变更内容以及是否需要重启服务。确认后，管理脚本会重新校验所审查的文件和当前活动世代。结果对话框会显示引擎确认的世代以及任何恢复结果。

在自动化场景中，可将 `PreviewPolicy -Json` 返回的 `-ExpectedGeneration` 和 `-ExpectedReview` 传给 `ActivatePolicy`，或将 `PreviewRollback -Json` 的对应字段传给 `Rollback`。如果服务或已审查文件发生变化，请重新审查。

控制器还提供命令行状态与连通性检查。

| 命令 | 用途 |
| --- | --- |
| `goodbyedpi-control.exe --status [--json]` | 服务状态、当前 `policy_generation`、驱动就绪状态、数据包计数器（托管 v2.x 为 schema 3；旧版使用 `--json-v1`） |
| `goodbyedpi-control.exe --diagnose [--json]` | 检查提权状态、架构、捆绑文件、BFE、WinDivert 与托管服务就绪情况（无需管理员权限） |
| `goodbyedpi-control.exe --probe URL [--json]` | 通过 TCP 直接执行 WinHTTP 检测，显示 DNS/TCP/TLS/HTTP 阶段（收到 HTTP 响应退出码 `0`，失败 `1`，参数无效 `87`） |
| `goodbyedpi-control.exe --compat-report URL` | 保存匿名化的本地兼容性 JSON（省略 URL、地址、路径和配置名称） |

在托盘中打开 **Check connection…**，在更改策略前后检测同一 URL。结果会显示服务的 WinDivert 就绪状态、最近一次策略激活结果，以及每次检测开始和结束时配置与实际生效的世代。如果检测期间服务进程或世代发生变化，或无法确认正在运行的服务身份，则无法进行比较。

**Save comparison** 会保存 URL，以便重新打开文件后继续测试同一目标。**Open comparison** 不会发起网络请求。使用 **Export report** 可生成包含两次结果及其对比状态的脱敏 JSON，其中会省略 URL、地址、路径、配置名称和进程标识符。

### 控制中心与选择性备份（v2.13）

**Overview** 显示当前窗口的部署状态、试用控制、连接检查、网络和近期活动。Closed 表示对话框或进程已结束，请查看操作回执和当前状态确认结果。**Policy editor** 会在切换界面时保留草稿。**Tools and recovery** 汇集了历史记录、回滚、备份、更新与修复功能。

在托管 v2.13+ 安装上选择 **Policy backups and restore**，或以管理员身份运行 `.\manage.ps1 Backups`。可选择 1–32 个原生 v3 世代，总大小不超过 16 MiB。请妥善保管该文件：它包含归一化后的策略及引用的域名列表，但不含二进制文件、网络绑定 ID 或注册表数据。恢复时请选择一个世代并与当前策略对比变更。现有单个配置包仍可在不指定世代的情况下使用。

```powershell
.\manage.ps1 History
.\manage.ps1 ExportBundle -BackupGeneration 3,5 -BundlePath .\backup.json
$plan = .\manage.ps1 PreviewImport -BundlePath .\backup.json -Generation 3
$plan | ConvertTo-Json -Depth 12
```

将示例编号替换为 History 中的实际世代号。审查无误后，运行 `.\manage.ps1 ImportBundle -BundlePath .\backup.json -Generation 3 -ExpectedGeneration $plan.ActiveGeneration -ExpectedReview $plan.ReviewToken` 进行应用。管理脚本会重新核验所选世代、内容与当前部署状态。恢复操作会基于已安装版本创建一个新的部署世代，不会导入其他快照。

`packaging/release-checks.json` 中的版本化校验要求已内置于管理脚本中。`optional_checks` 中的可选结果不能替代必选检查。更新对话框会区分显示 GitHub Latest、SHA-256、Authenticode 和构建来源，但不会自动验证 GitHub 证明（attestations）。要使用已登录的 GitHub CLI 从源码树验证已发布的 ZIP，请运行 `python tools/release.py verify-origin ARCHIVE.zip v2.13.0 COMMIT_SHA`，传入实际压缩包路径与独立核实过的完整标签提交哈希；对于签名发布工作流，请添加 `--workflow signed-release`。缺少证明或验证失败时，来源状态仍为未确认。

### 控制中心与规则编辑器（v2.5）

在托盘菜单中选择 **Control center** 或运行 `goodbyedpi-control.exe --dashboard`。可检查服务就绪状态、启动或停止服务、打开 Setup 或运行连接检查。**Deployment history** 会打开已安装的 v2.5+ 管理程序，选择已保存的世代并在确认前审查恢复内容。

**New** 新建本地草稿，**Open policy** 读取原生 v3 文件及其域名列表；导入的配置文件仍使用原有配置工具。添加或编辑规则时每行输入一个域名，使用 **Move up** 或 **Move down** 调整优先级顺序。同一规则内排除列表优先。警告不会自动移除规则，规则重叠可能是刻意配置；被前序规则完全遮蔽的规则没有剩余可匹配流量。

**Save copy** 会要求输入新文件夹名称，写入归一化列表并验证生成的策略。注释、原列表文件名和重复写法不会被保留，且绝不会覆盖现有目录。选择 **Try for 5 minutes** 或 **Review and apply** 前请先保存修改。激活需通过已安装的服务管理程序并经过管理员批准；未确认的试用将自动回退。

离线控制器命令（不激活驱动）：

```powershell
.\goodbyedpi-control.exe --analyze-policy-json .\source\policy.ini
.\goodbyedpi-control.exe --copy-policy .\source\policy.ini .\new-folder
```

### 安装诊断与管理 JSON 输出（v2.9）

从可信且完整解压的 v2.9+ 压缩包打开 **Control center → Diagnose**。授予管理员权限前请先核对显示的脚本路径。即使已安装的服务注册或引擎缺失，该入口仍可运行。检查过程只读取服务、部署与文件信息，不会创建安装文件、启动引擎或执行恢复。使用匹配的原始压缩包修复受损安装需要单独的审查和批准。

```powershell
$r = .\manage.ps1 Diagnose -JsonV2 | ConvertFrom-Json
$r.data.State
$r.data.Files
$r.next_action
```

检查成功可能返回 `damaged`、`registration_missing`、`not_installed`、`stopped` 或 `running`。`running` 状态仅描述服务与软件包文件，请使用连接检查测试网络行为。存在挂起部署时会建议执行 `Recover`。请求修复前请先结束任何临时策略。检查失败或锁被占用均不授权任何修改。

原有的 `-Json` 输出保持不变。对于非交互式操作，单独使用 `-JsonV2` 可返回包含 `schema_version`、`action`、`result`、`code`、`stage`、`retryable`、`next_action`、`message` 和 `data` 的统一封装结构，操作回执与预览详情嵌套在 `data` 中。进行进程自动化时，请分别读取 stdout 与 stderr 并检查退出码。审查被拒后需要重新预览并批准，切勿仅因 `retryable` 为 true 就重放写入操作。PowerShell 启动、提权及参数绑定阶段发生的错误会早于 JSON 输出。

### 更新与安装修复（v2.8）

打开 **Control center → Tools and recovery → Update and repair**，或在提权的 PowerShell 窗口中运行 `.\manage.ps1 Maintenance`。**Check for updates** 会从 `0disoft/GoodbyeDPI` 查询最新稳定版本。下载前请先查看更新说明。管理程序会校验 ZIP 校验和、GitHub 提供的资产摘要、构建标识、架构、清单及文件哈希，已发布的验证报告也必须与 ZIP 匹配。GitHub Latest、Authenticode 发布者与已报告的服务测试各自作为独立信号展示。未签名软件包在候选验证运行代码前需要明确授权；已签名安装无法切换到未签名软件包。

确认安装前请审查策略兼容性与重启要求。正在运行的服务必须报告就绪状态，否则管理程序会尝试恢复；已停止的服务保持停止状态。更新后请关闭并从新版本重新打开控制器。可使用 `CheckUpdate -Json` 进行自动轮询，它不会下载包或启动安装，默认也没有后台定时任务。

**Diagnose and repair** 会将已安装文件与本地清单比对并检查 v3 服务注册。如果控制面板不可用，请以管理员身份使用可信的原始解压软件包。

```powershell
.\manage.ps1 CheckUpdate -Json
$plan = .\manage.ps1 PreviewRepair -Json | ConvertFrom-Json
$plan | ConvertTo-Json -Depth 6
```

审查修复计划后，提供完全一致的原始软件包。关闭占用受影响文件的应用程序，并在必要时停止服务。

```powershell
.\manage.ps1 Repair -PackageDirectory .\original -ExpectedReview $plan.ReviewToken -Json
```

修复只会恢复缺失或被更改的清单成员，并可将缺失的服务重建为已停止的手动启动状态。每次文件替换都是原子操作；若被中断，请重新预览以完成剩余文件。策略文件、网络绑定与历史记录保持不变。清单缺失、服务命令冲突或激活历史不一致则需要人工排查。部署中断请使用 `Recover`。

从 v2.8 起，`.verification.json` schema 2 记录 15 项检查，包括试用延长、历史恢复、网络绑定、配置迁移和修复；旧版报告使用 schema 1，构建元数据 schema 仍为 1。

### 网络监控与便携配置（v2.10）

在 GoodbyeDPI 托盘菜单中选择 **Networks** 并批准运行已安装的管理程序。列表会显示已连接的 Windows 网络配置和离线绑定、策略标签、切换模式及本会话最近一次结果，悬停可查看 ID。选择一个已连接配置，输入可选标签，然后点击 **Bind active policy** 保存当前原生 v3 快照。**Unbind** 在离线状态下也可用。匹配基于本地配置 ID，即使显示名称相同也能区分。

**Keep monitoring when closed** 默认关闭。启用后，关闭窗口仍会保留提权的监控进程，可从托盘重新打开；点击 **Stop monitoring** 或退出托盘会结束会话。独立控制面板或 `./manage.ps1 WatchNetwork` 仅在窗口打开期间监控，不会安装任何开机自启任务。

监控器会监听地址、可用性与电源变化并每分钟复查一次，在考虑切换前会等待 5 秒稳定状态。默认仅提出建议；在绑定前勾选 **Allow automatic live switching** 可启用自动热切换。自动切换要求仅有一个已连接配置、部署未发生变更且策略支持热加载。临时策略期间会阻止切换；手动更改会保持到下一次网络访问。多网络同时连接时，请手动选择并审查拟议变更。服务策略作用于整台计算机。

脚本中可先用 `Networks -Json` 查询，再调用 `BindNetwork -NetworkId <id> -NetworkAlias Home -PolicyLabel Primary`（可选 `-Automatic`）。使用 `CheckNetwork -NetworkId <id> -Json` 审查返回的建议后，对保存在 `$p` 中的建议调用 `ApplyNetwork -NetworkId $p.NetworkId -ExpectedReview $p.Review.ReviewToken`。使用 `UnbindNetwork -NetworkId <id>` 解除绑定。标签仅保存在本机绑定中，不会包含在导出的配置包内。

导出会创建一个新 JSON 文件（schema 1，最大 16 MiB），包含归一化策略文件与域名列表；网络 ID、绑定关系和二进制文件留在本地。SHA-256 校验可发现单个文件的改动，但无法验证发送者身份。

```powershell
.\manage.ps1 ExportBundle -BundlePath .\home.json
$r = .\manage.ps1 PreviewImport -BundlePath .\home.json -Json | ConvertFrom-Json
$r | ConvertTo-Json -Depth 12
```

应用前请审查策略内容、文件哈希和重启要求。若世代或审查令牌发生变化，需重新预览。

```powershell
.\manage.ps1 ImportBundle -BundlePath .\home.json -ExpectedGeneration $r.ActiveGeneration -ExpectedReview $r.ReviewToken
```

要在不同变体间复用列表和有序规则，可将其保存为 `recipe.json`。变体可覆盖 `preset`、`unmatched` 或 `observe-tls`。BuildPolicy 会使用随附控制器验证所选规则（最多 256 条）并输出独立的 v3 目录；修改后请重新构建到新目录。

```json
{
  "SchemaVersion": 1,
  "Defaults": {"preset": "keep-http3", "unmatched": "pass"},
  "Lists": {"sites": ["example.test"]},
  "Rules": {"web": {"Protocol": "http", "Mode": "inherit", "Include": ["sites"]}},
  "Policies": {"home": {"Rules": ["web"]}, "work": {"preset": "default", "Rules": ["web"]}}
}
```

```powershell
.\manage.ps1 BuildPolicy -RecipePath .\recipe.json -Profile home -SettingsDirectory .\home-policy
.\manage.ps1 PreviewPolicy -SettingsDirectory .\home-policy -Json
```

### 大规模策略（v2.12）

原生 v3 策略、编辑器与配方（recipe）最多支持 256 条有序规则。在现有字节限制内，配置包可包含 `policy.ini` 和最多 512 个归一化列表文件。应用超过 32 条规则前，请先升级服务与控制器；降级回 v2.11 前，请保留并恢复不超过 32 条规则的快照。

编辑器会在后台检查规则冲突，编辑后会保留首个变更位置之前的分析结果。查看冲突前请等待 **Analyzing rules...** 完成。在引擎中，第 33–256 条规则在每个索引桶中使用额外的 32 位字，总桶内存预算仍保持为 256 KiB。

在 `tests/compare-policy-benchmark.py` 中传入 `--large` 可同时对比 33、64、128 和 256 条规则与候选版本的顺序参考实现。配合先前版本时，`--require-targets` 还会检查 9 个旧版查找用例的中位变化率是否超过 5% 回退上限。在一次性虚拟机中搭配软件包目录、压测可执行文件及 `-RuleCount 256 -SwitchCount 100` 运行 `tests/measure-live-reload.ps1`，可记录每次切换的进程私有字节及自第 4 次切换以来的增长量；短时间测试无法证明长期内存稳定性。

### 解释草稿与重复对比测试（v2.11）

在编辑器中使用 **Explain...** 可离线检查未保存的策略。对于已保存策略，可运行 `goodbyedpi-control.exe --trace-policy-json PATH\policy.ini tls example.org`。输出步骤会显示每条规则被跳过的原因并在首个匹配处停止，该查询不会发起任何连接。

在提权的 PowerShell 中按如下步骤预览候选策略。请仅使用可安全重复请求的 GET 目标。5 个样本会在一次临时切换前后对每个目标发起共 10 次请求。

```powershell
.\manage.ps1 -Action ComparePolicy -SettingsDirectory .\candidate -TemporarySeconds 300 -Targets 'https://example.com/' -ExpectedStatus 200 -Samples 5 -Json | Set-Content .\comparison.json -Encoding UTF8
.\manage.ps1 -Action SupportReport -ReportPath .\support.json -IncludeRuntime -ComparisonPath .\comparison.json -Json
```

单样本保持 schema 1。2–9 个样本使用 schema 2，报告双方在包含失败在内的所有尝试中的匹配率、中位数及最近秩 p95（此样本量下 p95 即最大值）。当每侧至少有 3 个样本时，双方均为 100% 记为不变，相差至少 50 个百分点记为改善或恶化，其余情况为结论未定。该启发式指标不能确立因果关系。检测到地址或已连接配置变更会使比较无效；激活后按 Ctrl+C 仍会保留试用过期时间。

SupportReport 会创建包含安装摘要的新本地文件，可独立选择附加运行指标、已保存的批量测试或比较结果（`-ComparisonPath`）以及管理回执（`-ReceiptPath`）。它仅挑选字段，不复制 URL、路径或自由文本消息。分享前请先检查文件内容，不会自动上传。

### 多目标检测与试用对比（v2.4）

`--probe-batch` 接受 1–12 个显式 HTTP(S) URL。它会在发起直接 WinHTTP GET 请求前校验完整列表，以最多 3 个并发、单次请求 10 秒超时执行，且不跟随重定向。完成的批量检测会按输入顺序输出 JSON，即使部分目标失败也返回退出码 0；请检查各项结果与说明。无效输入返回 87，控制台中按 Ctrl+C 可取消。

```powershell
$urls = @('https://example.org/', 'https://example.com/')
.\goodbyedpi-control.exe --probe-batch @urls
$review = .\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -TemporarySeconds 300 -Json | ConvertFrom-Json
.\manage.ps1 -Action ComparePolicy -SettingsDirectory PATH -TemporarySeconds 300 -Targets $urls -ExpectedGeneration $review.ActiveGeneration -ExpectedReview $review.ReviewToken -Json | Set-Content -Encoding UTF8 comparison.json
```

对比需要使用提权的 PowerShell 会话、正在运行的托管 v2.4+ 服务以及支持热切换的策略。继续前请检查预览结果。临时激活前后会对每个 URL 发起检查，请仅使用安全可重复的 GET 目标。报告会省略 URL、地址、路径、配置名称和进程 ID；命令行和 Shell 历史记录仍可能保留 URL，因此请勿包含机密信息。

默认情况下匹配表示 HTTP 2xx。可使用 `-ExpectedStatus 204` 统一指定，或按输入顺序指定 `-ExpectedStatus 204,403`。变化仅反映观测到的响应，不代表因果关系。省略 `-Json` 和输出管道可查看摘要以及保留、延长或回退试用的命令。检测期间若服务或世代发生变化，比较即失效。激活后取消或失败仍会保留原有过期时间；管理程序绝不会自动确认试用。

### 托管策略（`policy.ini`）

通过 `-SettingsDirectory PATH` 指定包含 `policy.ini` 和相对路径 `.txt` 列表的策略目录，并使用 `goodbyedpi-control.exe --preview-policy-json PATH\policy.ini` 进行离线验证：

```ini
version = 3
activation = next-evaluation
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
- 通过热激活预览并应用仅限策略的更新（当 `preset`、`observe-tls` 和捕获过滤器未变更时无需重启服务）：

```powershell
.\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -Json
.\manage.ps1 -Action ActivatePolicy -SettingsDirectory PATH -ExpectedReview TOKEN -ExpectedGeneration GENERATION
```

热变更从下一次策略评估起生效，包括现有连接，但无法更改已处理的数据包。使用 `-Restart` 可强制重启。使用 v2.1 管理程序执行 PreviewUpdate 和 Update：它会转换已安装 v2 策略的副本，对比有效设置和有序规则，并重启正在运行的服务。Rollback 会恢复上一构建版本与原始策略；导入的配置文件仍需要重启。

### 临时策略与收敛（v2.1）

在正在运行的托管 v2.1+ 服务上，在托盘中选择 **Try policy for 5 minutes** 或为支持热切换的策略指定 10–86400 秒。审查令牌会绑定持续时间；试用期间不支持修改需要重启的设置。

```powershell
$review = .\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -TemporarySeconds 300 -Json | ConvertFrom-Json
$trial = .\manage.ps1 -Action ActivatePolicy -SettingsDirectory PATH -TemporarySeconds 300 -ExpectedReview $review.ReviewToken -ExpectedGeneration $review.ActiveGeneration -WaitForConvergence -Json | ConvertFrom-Json
```

核对结果后，在过期前选择 **Keep temporary policy** 或运行 `.\manage.ps1 -Action ConfirmPolicy -ExpectedGeneration $trial.AppliedGeneration`。使用 `Rollback` 可提前结束试用。在确认或恢复之前，其他部署必须等待。服务在重启后仍会保留 UTC 截止时间，并在管理锁可用时以新世代恢复先前策略；若停止期间已过期，则在下次启动时恢复。

在激活或同版本策略回滚时添加 `-WaitForConvergence` 会等待运行中的引擎确认已配置世代；临时激活始终等待。请在 JSON 回执中检查 `Converged` 和 `ExpiresAtUnixMs`，或在控制器状态中查看 `policy.state`、`policy.converged` 与 `policy.expires_at_unix_ms`。收敛仅确认本地生效，请单独测试网络连通性。

#### 延长当前试用（v2.2）

在托盘中选择 **Extend trial by 5 minutes** 或使用最近一次试用回执。服务会在现有 UTC 截止时间上延长时间，而不重启、发布新世代或更改回滚目标。剩余时间不得超过 24 小时。管理程序会拒绝截止时间已过时的重复请求（`stale_expiry`）；重试前请从控制器状态刷新世代与过期时间。

```powershell
$trial = .\manage.ps1 -Action ExtendPolicy -ExpectedGeneration $trial.AppliedGeneration -ExpectedExpiryMs $trial.ExpiresAtUnixMs -TemporarySeconds 300 -Json | ConvertFrom-Json
```

服务会监听部署注册表项并为试用截止时间安排检查；空闲时至少每 5 秒复查一次，通知不可用时回退至 250 ms 轮询。

#### 部署快照（v2.3）

请使用提权的 PowerShell 会话。将示例中的 42 替换为 History 中的旧世代号。恢复操作会将所选构建与策略和当前部署比较，然后发布一个新世代。构建版本变更可能会重启服务。History 列出已保存的快照（含恢复快照），并非成功激活的审计日志。

```powershell
.\manage.ps1 -Action History -Json
$review = .\manage.ps1 -Action PreviewRestore -Generation 42 -Json | ConvertFrom-Json
# 恢复前先检查 $review
.\manage.ps1 -Action Restore -Generation 42 -ExpectedGeneration $review.ActiveGeneration -ExpectedReview $review.ReviewToken -Json

$plan = .\manage.ps1 -Action PreviewPrune -KeepLast 10 -KeepGeneration 42 -Json | ConvertFrom-Json
# 删除快照与未引用文件前先检查 $plan
.\manage.ps1 -Action Prune -KeepLast 10 -KeepGeneration 42 -ExpectedReview $plan.ReviewToken -Json
```

清理为手动且不可逆操作。它要求预览令牌匹配，默认保留最新的十个快照，并保护当前部署、其回滚目标、托管已注册 WinDivert 驱动的版本以及被保留快照引用的文件。每次预览和清理都需重复指定额外固定项（`-KeepGeneration 42,53`）。恢复或清理前请先结束试用或恢复挂起变更。仅配置文件的旧版安装不支持历史记录。

开发时使用 `packaging/management` 中的私有脚本；打包时会在计算哈希和签名前将其内联为单个 `manage.ps1`。

在 v1.4.0 中，原生策略预览包含 `reload_contract.comparison_key`。管理程序与运行中引擎会比对相同的预设、TLS 观察器设置和编译后捕获过滤器。若运行中引擎的预览缺少比较键，则通过重启服务应用策略变更。

要查看主机匹配哪条规则，请运行 `goodbyedpi-control.exe --explain-policy-json PATH\policy.ini http "Example.test.:443"`。使用 `tls` 搭配服务器名，或省略主机以检查主机名不可用时的默认行为。JSON 会报告选中的规则与优先级，或未匹配时的策略模式。对于导入的配置文件，`inherit` 委托给该配置原有设置。该命令使用随附 WinDivert DLL 进行验证，离线运行且不加载驱动。

为 `Install`、`Update`、`ActivatePolicy`、`Rollback` 或 `Recover` 添加 `-Json` 可获得版本化操作结果。已知时 `RequestedGeneration`、`ConfiguredGeneration` 和 `AppliedGeneration` 为十进制字符串；对于已停止或未验证的服务，`AppliedGeneration` 为 null。`Result` 报告 `applied`、`configured`（服务保持停止）、`recovered`、`no_change` 或 `failed`。`Code` 报告 `ok` 或稳定原因码如 `stale_review`、`stale_generation`、`policy_load_failed`、`restart_required` 或 `activation_timeout`。`Recovery` 报告 `none`、`restored`、`committed` 或 `failed`。被拒绝的激活在恢复后可能报告不同的已应用世代。失败时保持非零退出码并在 stderr 输出可读错误。

自 v1.6.0 起，当运行中引擎报告热激活时，`goodbyedpi-control.exe --status --json` 会包含 `policy_activation.metrics`。计时单位为微秒。`processing_us` 从工作线程看到请求开始，涵盖准备、锁等待以及持锁期间的工作。Schema 3 分别报告 `policy.configured_generation` 与 `policy.active_generation`，后者在验证到运行中引擎之前为 null。槽位和跟踪器指标已退役。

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
- **策略匹配**：运行 `goodbyedpi-benchmark.exe policy-lookup reference` 和 `goodbyedpi-benchmark.exe policy-lookup current`，比较缓存未命中时 1、8 和 32 条规则下的首次匹配、末次匹配和未命中开销。
- **高负载下策略重载**：构建 `service-load-test`，并在同架构的提权一次性虚拟机（解压未签名构建）中运行 `tests/measure-live-reload.ps1 -PackageDirectory PATH -LoadTestEngine PATH\goodbyedpi-load-test.exe`。测试夹具在回环端口 17616 捕获 TCP，并在已有连接和新连接上跨四次连续切换保持 IPv4 与 IPv6 流活跃。报告包含已验证的交换次数、工作线程耗时和端到端管理耗时。
- **常规发布**：在与 `src/version.h` 匹配的标签上运行 **Verify and publish a GoodbyeDPI release**。它会在独立 Windows 虚拟机上针对最新发布版本测试 x64 和 x86 ZIP，并为精确的 ZIP 与 `.verification.json` 报告生成证明。报告记录 Windows 构建号与系统架构、包架构、基准 ZIP 摘要以及服务启停、升级/回滚和 IPv4/IPv6 回环 HTTP 等检查。勾选 `publish` 还会将这些文件连同校验和及构建元数据一并发布。
- 验证常规发布 ZIP 或其验证报告的来源，请将 `TAG` 替换为实际发布标签：
  ```sh
  gh attestation verify FILE -R 0disoft/GoodbyeDPI --signer-workflow 0disoft/GoodbyeDPI/.github/workflows/release.yml --source-ref refs/tags/TAG --deny-self-hosted-runners
  ```
- **Authenticode 已签名发布**：从匹配 `src/version.h` 的标签触发 **Sign and verify a GoodbyeDPI release**，或通过以下命令验证已签名的下载文件：
  ```sh
  gh attestation verify ZIP -R 0disoft/GoodbyeDPI --signer-workflow 0disoft/GoodbyeDPI/.github/workflows/signed-release.yml --source-ref refs/tags/TAG --deny-self-hosted-runners
  ```

### 策略性能（v2.6）

包含 4 条及以上规则的原生快照会先直接检查第一条规则，再利用后缀索引缩小其余候选范围。每个快照的索引桶存储上限为 256 KiB。原始匹配器按优先级顺序验证候选规则（含排除列表）。小型策略与内存分配失败时退回线性查找。收敛涵盖策略评估；切换前完成评估的数据包可能在切换后完成发送。

```powershell
python tests/compare-policy-benchmark.py .\candidate\goodbyedpi-benchmark.exe --baseline .\baseline\goodbyedpi-benchmark.exe --repeats 7 --require-targets
```

为两个版本构建同架构的 packet benchmark。报告会对比查找耗时中位数、数据包 CPU、私有内存和 p95 切换耗时，并拒绝签名不一致的结果。不指定 `--baseline` 时，工具会与同一构建的线性查找进行比较。CI 使用 `--require-scaling` 检查 32 条规则下的末次匹配和未命中。绝对指标请在安静的主机上运行。如需实时 p95 测量，请为每个构建在一次性虚拟机中运行带 `-RuleCount 32 -SwitchCount 20` 的 `tests/measure-live-reload.ps1`，然后在比较命令中加入 `--live before.json after.json`。

## 已知问题

- **Intel/Qualcomm Killer 网卡**：在 Killer Control Center 中禁用 `Advanced Stream Detect`（[详情](https://github.com/ValdikSS/GoodbyeDPI/issues/541#issuecomment-2296038239)）。
- **QUIK 交易软件**：请在 GoodbyeDPI 之前启动 QUIK（[详情](https://github.com/ValdikSS/GoodbyeDPI/issues/677#issuecomment-2390595606)）。
- ~~部分 SSL/TLS 协议栈无法处理分片的 ClientHello 数据包（[#4](https://github.com/ValdikSS/GoodbyeDPI/issues/4)、[#64](https://github.com/ValdikSS/GoodbyeDPI/issues/64)）~~ — 已在 v0.1.7 中修复。
- ~~ESET 杀毒软件与 WinDivert 不兼容（[#91](https://github.com/ValdikSS/GoodbyeDPI/issues/91)）~~。

## 类似项目与致谢

- 类似工具：[zapret](https://github.com/bol-van/zapret) · [Green Tunnel](https://github.com/SadeghHayeri/GreenTunnel) · [DPI Tunnel (CLI](https://github.com/nomoresat/DPITunnel-cli) / [Android)](https://github.com/nomoresat/DPITunnel-android) · [PowerTunnel (Desktop](https://github.com/krlvm/PowerTunnel) / [Android)](https://github.com/krlvm/PowerTunnel-Android) · [SpoofDPI](https://github.com/xvzc/SpoofDPI) / [SpoofDPI-Platform](https://github.com/r3pr3ss10n/SpoofDPI-Platform) · [GhosTCP](https://github.com/macronut/ghostcp) · [ByeDPI](https://github.com/hufrea/byedpi) / [ByeDPIAndroid](https://github.com/dovecoteescapee/ByeDPIAndroid/) / [ByeByeDPI](https://github.com/romanvht/ByeByeDPI/) · [youtubeUnblock](https://github.com/Waujito/youtubeUnblock/)
- 致谢：@basil00 开发的 [WinDivert](https://github.com/basil00/Divert)，以及 [BlockCheck](https://github.com/ValdikSS/blockcheck) 的贡献者。
