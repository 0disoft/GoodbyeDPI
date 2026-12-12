# GoodbyeDPI

**English** | [한국어](README.ko.md) | [Español](README.es.md) | [中文](README.zh.md) | [Français](README.fr.md) | [हिन्दी](README.hi.md)

> Unofficial fork of [ValdikSS/GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI).

Windows utility for bypassing Deep Packet Inspection (DPI)—covering both passive DPI (HTTP redirects / injected TCP resets) and active inline DPI.

Provides Windows x64 and x86 builds. Running the packet engine or managing the Windows service requires administrator privileges and Windows PowerShell 5.1 (Windows 7/8/8.1 compatibility is unverified).

## Quick start

1. Download the ZIP for your architecture and its `.zip.sha256` file from the [latest release](https://github.com/0disoft/GoodbyeDPI/releases/latest).
2. Verify the checksum and extract all files into one folder (keep the `WinDivert` DLL and driver files beside the executables):
   ```powershell
   Get-FileHash -Algorithm SHA256 PATH_TO_ZIP
   ```
3. Launch `goodbyedpi-control.exe`:
   - On a fresh portable bundle, **Setup** opens automatically. Use **Check settings** to validate your profile or **Run once** to start the portable engine (`Filters active. GoodbyeDPI is running.`; press `Ctrl+C` in the console window to stop).
   - **Choose profile** provides **TCP compatibility** (`default`, the `-9` preset with QUIC blocking) and **Keep HTTP/3** (`keep-http3`, leaves QUIC enabled).
   - You can reopen Setup anytime from the tray or with `goodbyedpi-control.exe --setup` (`--setup --json` / `--setup-run` for scripts).

> [!NOTE]
> The `v1.3.0` release ships unsigned executables. To install the service for an unsigned package, use `.\manage.ps1 -Action Install -AllowUnsigned` (see [Windows service and tray](#windows-service-and-tray)); for a signed package, use **Install service** in Setup.

`start.cmd` and `goodbyedpi.exe` can also be run directly from an elevated terminal. By default, DNS settings are left untouched unless you pass a DNS redirection flag.

## CLI usage & options

Validate or inspect effective settings without opening the driver:

```sh
goodbyedpi.exe --version
goodbyedpi.exe --check-config -9
goodbyedpi.exe --preview-config -9 --keep-quic
goodbyedpi.exe --preview-config-json -9 --keep-quic
```

Put `--check-config`, `--preview-config`, or `--preview-config-json` first, followed by the options you want to evaluate. `goodbyedpi-control.exe` supports `--preview-config` and `--preview-config-json` without elevation.

### Supported arguments

Run `goodbyedpi.exe --help` for the options recognized by your build:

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

## Local profiles (`profiles.ini`)

Create a `version = 1` profile file to reuse option sets and domain lists:

```ini
version = 1

[profile default]
arg = -8
include = domains.txt
exclude = exceptions.txt

[profile legacy]
arg = -4
```

Validate or run a profile:

```sh
goodbyedpi.exe --check-config --config profiles.ini --profile default
goodbyedpi.exe --config profiles.ini --profile default
```

- Profile arguments are evaluated before CLI flags (for example, `--keep-quic` after `-9` disables QUIC blocking).
- Domain files (`include`, `exclude`, or `--blacklist`) take one ASCII domain per line (`#` comments and UTF-8 BOM supported), match case-insensitively including subdomains, and give exclusions precedence.
- Domain rules apply when a packet exposes a readable HTTP `Host` or TLS ClientHello SNI. Encrypted ClientHello (ECH, [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html)) hides the hostname from SNI-based rules.
- `--observe-tls` adds bounded ClientHello telemetry (counts only, up to 64 flows / 5 s) to console exit output and managed `--status --json` / `--diagnose --json` snapshots (`engine.tls_observation`).

## Windows service and tray

### Installing and managing the service (`manage.ps1`)

Run from an elevated Windows PowerShell 5.1 session inside the extracted, checksum-verified directory:

```powershell
# Signed release:
.\manage.ps1 -Action Install

# Unsigned release (e.g., v1.3.0):
.\manage.ps1 -Action Install -AllowUnsigned
```

- **Upgrades & publisher pinning**: Signed builds enforce updates from the same publisher by default; use `-ExpectedPublisher THUMBPRINT` to pin or rotate a signing certificate, or `-AllowUnsigned` when updating an unsigned install.
- **Migration from 0.x**: Run `.\manage.ps1 -Action PreviewUpdate -Json` (add `-AllowUnsigned` if unsigned) to copy legacy INI profiles into a managed `imported-profile` revision.
- **Recovery, rollback & removal**:
  - `.\manage.ps1 -Action Recover -Json` — checks and resolves any interrupted service change (`none`, `restored`, `committed`).
  - `.\manage.ps1 -Action PreviewRollback -Json` — shows the previous build and policy and whether restoring them restarts a managed v3 service.
  - `.\manage.ps1 -Action Rollback` — restores the previous build and policy.
  - `.\manage.ps1 -Action Uninstall` — removes the Windows service registration (files remain in `Program Files\GoodbyeDPI`).

### Controller diagnostics & connection checks

Run `goodbyedpi-control.exe` to open the tray. For an installed v1.5.0 or newer service, choose **Review and apply policy…** and select the folder containing `policy.ini` and its domain lists. Choose **Review rollback…** to inspect the previous build and policy. After administrator approval, the review shows the changes and whether the service will restart. The manager rechecks the reviewed files and active generation after confirmation. The result dialog shows the generation the engine acknowledged and any recovery outcome.

For automation, pass `-ExpectedGeneration` and `-ExpectedReview` from `PreviewPolicy -Json` to `ActivatePolicy`, or from `PreviewRollback -Json` to `Rollback`. Review again if the service or reviewed files changed.

The controller also provides command-line status and connectivity checks.

| Command | Purpose |
| --- | --- |
| `goodbyedpi-control.exe --status [--json]` | Service state, active `policy_generation`, driver readiness, packet counters (schema 3 on managed v2.x; `--json-v1` for legacy) |
| `goodbyedpi-control.exe --diagnose [--json]` | Elevation, architecture, bundled files, BFE, WinDivert, and managed service readiness (no elevation required) |
| `goodbyedpi-control.exe --probe URL [--json]` | Direct WinHTTP check over TCP showing DNS/TCP/TLS/HTTP stages (exit `0` on HTTP response, `1` on failure, `87` on invalid args) |
| `goodbyedpi-control.exe --compat-report URL` | Saves an anonymized local compatibility JSON (omits URL, addresses, paths, and profile names) |

In the tray, open **Check connection…** and check the same URL before and after
changing the policy. The results show the service's WinDivert readiness, the last policy
activation result, and the configured and applied generations at the start
and end of each check. A check whose service process or generation changes,
or whose running service identity cannot be confirmed, cannot be compared.

**Save comparison** includes the URL so you can continue testing the same
target after reopening the file. **Open comparison** makes no network
request. Use **Export report** for a redacted JSON with both results and their
comparison status. It omits the URL, addresses, paths, profile names, and
process identifiers.

### Control center and selective backups (v2.13)

**Overview** shows deployment status, trial controls, connection checks, networks and recent activity for this window. Closed means a dialog or process ended. Check the receipt and current status for the outcome. **Policy editor** preserves the draft while you navigate. **Tools and recovery** groups history, rollback, backups, updates and repair.

Choose **Policy backups and restore** with a managed v2.13+ installation or run `.\manage.ps1 Backups` as administrator. Select 1–32 native v3 generations, up to 16 MiB together. Keep the file private. It contains normalized policies and referenced domain lists without binaries, binding IDs or registry data. To restore, select one generation and review changes against the current policy. Existing single bundles still work without a generation.

```powershell
.\manage.ps1 History
.\manage.ps1 ExportBundle -BackupGeneration 3,5 -BundlePath .\backup.json
$plan = .\manage.ps1 PreviewImport -BundlePath .\backup.json -Generation 3
$plan | ConvertTo-Json -Depth 12
```

Replace the example numbers with generations from History. After review, apply with `.\manage.ps1 ImportBundle -BundlePath .\backup.json -Generation 3 -ExpectedGeneration $plan.ActiveGeneration -ExpectedReview $plan.ReviewToken`. The manager rechecks the selected generation, content and current deployment. A restore creates a new deployment using the installed build. No other snapshots are imported.

The versioned requirements in `packaging/release-checks.json` are bundled into the manager. Optional results in `optional_checks` cannot replace required checks. The update dialog distinguishes GitHub Latest, SHA-256, Authenticode and provenance. It does not automatically verify GitHub attestations. To verify a published ZIP from the source tree using an authenticated GitHub CLI, run `python tools/release.py verify-origin ARCHIVE.zip v2.13.0 COMMIT_SHA` with the actual archive path and independently reviewed full tag commit. For the signed workflow add `--workflow signed-release`. Missing attestations or verification errors leave the origin unconfirmed.

### Control center and rule editor (v2.5)

Choose **Control center** on the tray menu or run `goodbyedpi-control.exe --dashboard`. Check service readiness, start or stop the service, open setup or run a connection check. **Deployment history** opens the installed v2.5+ manager. Select a saved generation and review the restore before accepting it.

**New** starts a local draft. **Open policy** reads a native v3 file and its domain lists. Imported profiles still use the existing profile tools. Add or edit rules, enter one domain per line and use **Move up** or **Move down** to change precedence. Exclusions win within each rule. A warning never removes a rule. An overlap can be intentional. A shadowed rule has no remaining matches after earlier rules.

**Save copy** asks for a new folder name. It writes normalized lists and validates the generated policy. Comments, original list filenames and duplicate spelling are not preserved. Existing directories are never overwritten. Save edits before choosing **Try for 5 minutes** or **Review and apply**. Activation uses the installed service manager and requires administrator approval. A trial reverts unless confirmed.

Offline controller commands (no driver activation):

```powershell
.\goodbyedpi-control.exe --analyze-policy-json .\source\policy.ini
.\goodbyedpi-control.exe --copy-policy .\source\policy.ini .\new-folder
```

### Installation diagnostics and management JSON (v2.9)

Open **Control center → Diagnose** from a trusted, fully extracted v2.9+ package. Check the displayed script path before granting administrator rights. This entry point works even if the installed service registration or engine is missing. Inspection reads service, deployment and file information without creating installation files, starting the engine or applying recovery. A separate review and approval are required to repair a damaged installation using the original matching package.

```powershell
$r = .\manage.ps1 Diagnose -JsonV2 | ConvertFrom-Json
$r.data.State
$r.data.Files
$r.next_action
```

A successful inspection can report `damaged`, `registration_missing`, `not_installed`, `stopped` or `running`. The running state describes the service and package files. Use the connection checks to test network behavior. A pending deployment recommends `Recover`. Finish any temporary policy before requesting repair. An inspection failure or a busy lock does not authorize changes.

Existing `-Json` output is unchanged. For noninteractive actions, use `-JsonV2` alone to receive one envelope with `schema_version`, `action`, `result`, `code`, `stage`, `retryable`, `next_action`, `message` and `data`. Operation receipts and preview details are nested in `data`. For process automation, read stdout separately from stderr and check the exit code. A rejected review requires a new preview and approval. Never replay a write solely because `retryable` is true. PowerShell startup, elevation and parameter binding errors occur before the manager can emit JSON.

### Updates and installation repair (v2.8)

Open **Control center → Tools and recovery → Update and repair** or run `.\manage.ps1 Maintenance` from an elevated PowerShell window. **Check for updates** reads the latest stable release from `0disoft/GoodbyeDPI`. Review the notes before downloading. The manager checks the ZIP checksum, GitHub asset digests when supplied, build identity, architecture, manifest and file hashes. A published verification report must match the ZIP. GitHub Latest, Authenticode publisher and reported service checks are separate signals. Unsigned packages require explicit permission before candidate validation runs code. A signed installation cannot switch to an unsigned package.

Review policy compatibility and the restart requirement before confirming installation. A running service must report readiness or the manager attempts recovery. A stopped service stays stopped. Close and reopen the controller from the updated revision. Use `CheckUpdate -Json` for automated polling. It never downloads a package or starts an installation. There is no background timer by default.

**Diagnose and repair** compares the installed files with the local manifest and checks the v3 service registration. If the dashboard is unavailable, use the trusted original extracted package as administrator.

```powershell
.\manage.ps1 CheckUpdate -Json
$plan = .\manage.ps1 PreviewRepair -Json | ConvertFrom-Json
$plan | ConvertTo-Json -Depth 6
```

After reviewing the plan, provide the exact original package. Close applications holding affected files and stop the service if necessary.

```powershell
.\manage.ps1 Repair -PackageDirectory .\original -ExpectedReview $plan.ReviewToken -Json
```

Repair restores only missing or changed manifest members and can recreate a missing service in the stopped, manual state. Each file replacement is atomic. If interrupted, preview again to finish the remaining files. Policy files, network bindings and history remain intact. A missing manifest, conflicting service command or inconsistent activation history requires manual investigation. Use `Recover` for an interrupted deployment.

Starting with v2.8, `.verification.json` schema 2 records 15 checks, including trial extension, history restoration, network binding, settings transfer and repair. Earlier reports use schema 1. The build metadata schema stays at 1.

### Network monitoring and portable settings (v2.10)

From the GoodbyeDPI tray menu, choose **Networks** and approve the installed manager. The list shows connected Windows profiles and offline bindings, their policy labels, switching mode and the most recent result in this session. Hover for IDs. Select a connected profile, enter optional labels and click **Bind active policy** to save the current native v3 snapshot. **Unbind** also works offline. Matching uses the local profile ID, even when display names are identical.

**Keep monitoring when closed** is off by default. With this option enabled, the elevated monitor stays active after the window closes. Reopen it from the tray. **Stop monitoring** or exiting the tray ends the session. A standalone dashboard or `./manage.ps1 WatchNetwork` monitors only while its window is open. No startup task is installed.

The monitor listens for address, availability and power changes and rechecks every minute. It waits five stable seconds before considering a switch. The default is a suggestion. Select **Allow automatic live switching** before binding to opt in. Automatic switching requires one connected profile, an unchanged deployment and a live-compatible policy. A temporary policy blocks the visit. A manual change is kept until a new visit. To switch with multiple networks, select one and review the proposed change manually. Service policy applies machine-wide.

For scripts, use `Networks -Json`, then `BindNetwork -NetworkId <id> -NetworkAlias Home -PolicyLabel Primary` (optional `-Automatic`). Use `CheckNetwork -NetworkId <id> -Json` and review the returned proposal before calling `ApplyNetwork -NetworkId $p.NetworkId -ExpectedReview $p.Review.ReviewToken` for a proposal stored in `$p`. Use `UnbindNetwork -NetworkId <id>` to remove it. Labels are stored with the machine binding and excluded from exported bundles.

Export creates a new JSON file (schema 1, up to 16 MiB) containing normalized policy files and domain lists. Network IDs, bindings and binaries stay on the machine. SHA-256 checks detect changes to individual files but cannot authenticate the sender.

```powershell
.\manage.ps1 ExportBundle -BundlePath .\home.json
$r = .\manage.ps1 PreviewImport -BundlePath .\home.json -Json | ConvertFrom-Json
$r | ConvertTo-Json -Depth 12
```

Review the policy, file hashes and restart requirement before applying. A changed generation or review requires a new preview.

```powershell
.\manage.ps1 ImportBundle -BundlePath .\home.json -ExpectedGeneration $r.ActiveGeneration -ExpectedReview $r.ReviewToken
```

To reuse lists and ordered rules across variants, save this as `recipe.json`. A variant can override `preset`, `unmatched` or `observe-tls`. BuildPolicy validates the selected rules (up to 256) with the bundled controller and writes a standalone v3 directory. Rebuild into a new directory to pick up edits.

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

### Large policies (v2.12)

Native v3 policies, the editor and recipes accept up to 256 ordered rules. Bundles can contain policy.ini and up to 512 normalized list files within the existing byte limit. Upgrade the service and controller before applying more than 32 rules. Keep a snapshot with at most 32 rules and restore it before downgrading to v2.11.

The editor checks conflicts in the background. After edits it keeps the results before the first changed position. Wait for **Analyzing rules...** to finish before reviewing conflicts. In the engine, rules 33–256 use additional 32-bit words in each index bucket. The combined bucket budget remains 256 KiB.

Use `--large` with `tests/compare-policy-benchmark.py` to also compare 33, 64, 128 and 256 rules with the candidate's sequential reference. With a previous build, `--require-targets` also checks the median percentage change across nine legacy lookup cases against a 5% regression limit. In a disposable VM run `tests/measure-live-reload.ps1` with the package directory, load-test executable and `-RuleCount 256 -SwitchCount 100` to record process private bytes per switch and growth since switch four. Short runs cannot establish long-term memory stability.

### Explain a draft and compare repeated checks (v2.11)

Use **Explain...** in the editor to check an unsaved policy offline. For a saved policy run `goodbyedpi-control.exe --trace-policy-json PATH\policy.ini tls example.org`. Steps show why rules were skipped and stop at the first match. The query makes no connection.

In elevated PowerShell, preview the candidate as described below. Use only repeatable GET targets. Five samples make ten requests per target across one temporary switch.

```powershell
.\manage.ps1 -Action ComparePolicy -SettingsDirectory .\candidate -TemporarySeconds 300 -Targets 'https://example.com/' -ExpectedStatus 200 -Samples 5 -Json | Set-Content .\comparison.json -Encoding UTF8
.\manage.ps1 -Action SupportReport -ReportPath .\support.json -IncludeRuntime -ComparisonPath .\comparison.json -Json
```

One sample keeps schema 1. With 2–9 samples, schema 2 reports each side's match rate, median and nearest-rank p95 across all attempts including failures. At this size p95 is the maximum. With at least three samples per side, two perfect rates are unchanged and a gap of at least 50 percentage points indicates improvement or worsening. Other results are inconclusive. This heuristic cannot establish causation. Detected address or connected profile changes invalidate the comparison. Ctrl+C after activation leaves the trial expiry in force.

SupportReport creates a new local file with an installation summary. Independently opt into runtime metrics, a saved batch or comparison (`-ComparisonPath`), or a management receipt (`-ReceiptPath`). It selects fields without copying URLs, paths or free-form messages. Review the file before sharing. Nothing is uploaded.

### Multi-target checks and trial comparison (v2.4)

`--probe-batch` accepts 1–12 explicit HTTP(S) URLs. It validates the full list before making direct WinHTTP GET requests, with three concurrent checks and a ten-second request deadline. Redirects are not followed. A completed batch returns JSON in input order and exit code 0 even for failed targets. Inspect each outcome and explanation. Invalid input returns 87. Press Ctrl+C to cancel in a console.

```powershell
$urls = @('https://example.org/', 'https://example.com/')
.\goodbyedpi-control.exe --probe-batch @urls
$review = .\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -TemporarySeconds 300 -Json | ConvertFrom-Json
.\manage.ps1 -Action ComparePolicy -SettingsDirectory PATH -TemporarySeconds 300 -Targets $urls -ExpectedGeneration $review.ActiveGeneration -ExpectedReview $review.ReviewToken -Json | Set-Content -Encoding UTF8 comparison.json
```

For comparison, use an elevated PowerShell session with a running managed v2.4+ service and a live-compatible policy. Inspect the preview before continuing. Each URL is checked before and after temporary activation. Use only safe, repeatable GET targets. The report omits URLs, addresses, paths, profile names and process IDs. Command lines and shell history can still contain URLs, so omit secrets.

By default a match means HTTP 2xx. Use `-ExpectedStatus 204` for all targets or `-ExpectedStatus 204,403` in input order. Changes indicate observed responses, not their cause. Omit `-Json` and the output pipe to see the summary and commands to keep, extend or revert the trial. A service or generation change during a check invalidates the comparison. Cancellation or failure after activation leaves the original expiry in force. The manager never auto-confirms a trial.

### Managed policies (`policy.ini`)

Supply a policy directory containing `policy.ini` and relative `.txt` lists via `-SettingsDirectory PATH`, and validate it offline with `goodbyedpi-control.exe --preview-policy-json PATH\policy.ini`:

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

- Outbound TCP payloads match the lowest `priority` rule first (`inherit`, `pass`, or `http-host-case`); unmatched traffic uses `unmatched`.
- Preview and apply policy-only updates with live activation (no service restart needed when `preset`, `observe-tls`, and capture filters are unchanged):

```powershell
.\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -Json
.\manage.ps1 -Action ActivatePolicy -SettingsDirectory PATH -ExpectedReview TOKEN -ExpectedGeneration GENERATION
```

A live change takes effect at the next policy evaluation, including on existing connections. It cannot change packets already processed. Use `-Restart` to force a restart. Use the v2.1 manager for PreviewUpdate and Update. It converts a copy of the installed v2 policy, compares effective settings and ordered rules, and restarts a running service. Rollback restores the previous build and original policy. Imported profiles still require a restart.

### Temporary policies and convergence (v2.1)

On a running managed v2.1+ service, choose **Try policy for 5 minutes** in the tray or specify 10–86400 seconds for a live-compatible policy. The review token binds the duration. Changing settings that require a restart is unsupported during a trial.

```powershell
$review = .\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -TemporarySeconds 300 -Json | ConvertFrom-Json
$trial = .\manage.ps1 -Action ActivatePolicy -SettingsDirectory PATH -TemporarySeconds 300 -ExpectedReview $review.ReviewToken -ExpectedGeneration $review.ActiveGeneration -WaitForConvergence -Json | ConvertFrom-Json
```

After checking the result, choose **Keep temporary policy** or run `.\manage.ps1 -Action ConfirmPolicy -ExpectedGeneration $trial.AppliedGeneration` before expiry. Use `Rollback` to end the trial early. Other deployments must wait for confirmation or restoration. The service retains the UTC deadline across restarts and restores the previous policy under a new generation when the management lock is available, including at startup if the deadline passed while stopped.

`-WaitForConvergence` on activation or same-build policy rollback waits for the running engine to acknowledge the configured generation. Temporary activation always waits. Check `Converged` and `ExpiresAtUnixMs` in the JSON receipt or `policy.state`, `policy.converged` and `policy.expires_at_unix_ms` in controller status. Convergence confirms local activation only. Check connectivity separately.

#### Extend an active trial (v2.2)

Choose **Extend trial by 5 minutes** in the tray or use the latest trial receipt. The service adds time to the existing UTC deadline without restarting, publishing a new generation or changing the rollback target. No more than 24 hours may remain. The manager rejects a repeated request with an outdated deadline (`stale_expiry`). Refresh the generation and expiry from controller status before trying again.

```powershell
$trial = .\manage.ps1 -Action ExtendPolicy -ExpectedGeneration $trial.AppliedGeneration -ExpectedExpiryMs $trial.ExpiresAtUnixMs -TemporarySeconds 300 -Json | ConvertFrom-Json
```

The service watches the deployment registry key and schedules a check for the trial deadline. It rechecks at least every five seconds while idle and falls back to 250 ms polling when notifications are unavailable.

#### Deployment snapshots (v2.3)

Use an elevated PowerShell session. Replace 42 with an older generation from History. A restore compares the selected build and policy with the active deployment, then publishes a fresh generation. A build change can restart the service. History lists stored snapshots, including recovery snapshots, and is not an audit log of successful activations.

```powershell
.\manage.ps1 -Action History -Json
$review = .\manage.ps1 -Action PreviewRestore -Generation 42 -Json | ConvertFrom-Json
# Inspect $review before restoring
.\manage.ps1 -Action Restore -Generation 42 -ExpectedGeneration $review.ActiveGeneration -ExpectedReview $review.ReviewToken -Json

$plan = .\manage.ps1 -Action PreviewPrune -KeepLast 10 -KeepGeneration 42 -Json | ConvertFrom-Json
# Inspect $plan before deleting snapshots and unreferenced files
.\manage.ps1 -Action Prune -KeepLast 10 -KeepGeneration 42 -ExpectedReview $plan.ReviewToken -Json
```

Cleanup is manual and irreversible. It requires a matching preview token, retains the newest ten snapshots by default, and protects the active deployment, its rollback target, revisions hosting registered WinDivert drivers and files referenced by retained snapshots. Repeat any additional pins (`-KeepGeneration 42,53`) on each preview and cleanup. Finish a trial or recover a pending change before restoring or pruning. Older profile-only installs do not support history.

Development uses private scripts in `packaging/management`. Packaging inlines them into one `manage.ps1` before hashing and signing.

In v1.4.0, the native policy preview includes `reload_contract.comparison_key`.
The manager and running engine compare the same preset, TLS observer setting
and compiled capture filters. A running engine whose preview omits the
comparison key applies policy changes through a service restart.

To see which rule a host matches, run
`goodbyedpi-control.exe --explain-policy-json PATH\policy.ini http "Example.test.:443"`.
Use `tls` with a server name, or omit the host to check the default for an
unavailable hostname. The JSON reports the selected rule and priority, or
the unmatched policy mode. For an imported profile, `inherit` delegates to
the profile's existing settings. The command uses the bundled WinDivert DLL
for validation and runs offline without loading the driver.

Use `-Json` with `Install`, `Update`, `ActivatePolicy`, `Rollback` or `Recover`
for a versioned operation result. `RequestedGeneration`, `ConfiguredGeneration`
and `AppliedGeneration` are decimal strings when known. For a stopped or
unverified service, `AppliedGeneration` is null. `Result` reports `applied`,
`configured` (service remains stopped), `recovered`, `no_change` or `failed`.
`Code` reports `ok` or a stable reason such as `stale_review`, `stale_generation`,
`policy_load_failed`, `restart_required` or `activation_timeout`. `Recovery`
reports `none`, `restored`, `committed` or `failed`. A rejected activation can
report a different applied generation after recovery. Failures retain a
nonzero process exit code and a human-readable error on stderr.

Since v1.6.0, `goodbyedpi-control.exe --status --json` includes
`policy_activation.metrics` when the running engine reports a live activation.
Timings are in microseconds. `processing_us` starts when the worker sees the
request, then covers preparation, lock wait, and work under the lock.
Schema 3 reports policy.configured_generation and policy.active_generation separately.
The latter is null until a running engine is verified. Slot and tracker metrics were retired.

### Manual service registration

From an elevated Command Prompt (validate flags with `--check-config` first):

```batch
sc.exe create GoodbyeDPI binPath= "\"C:\Tools\GoodbyeDPI\goodbyedpi.exe\" -9" start= demand
sc.exe start GoodbyeDPI
sc.exe query GoodbyeDPI
```

Stop and delete with `sc.exe stop GoodbyeDPI` followed by `sc.exe delete GoodbyeDPI`.

## How it works

- **Passive DPI**: Drops injected HTTP `302` redirects and TCP `RST` packets with IP ID `0x0000` / `0x0001`.
- **Active DPI**: Uses TCP fragmentation (first packet and persistent HTTP), `Host` header casing/spacing tweaks (`-a` adds a space in the request line, which strict [RFC 9112 §3](https://www.rfc-editor.org/rfc/rfc9112.html#section-3) servers may reject), and fake HTTP/HTTPS packets (TTL, bad checksum, or past TCP sequence/ACK).
- Packet capture and reinjection run through [WinDivert](https://github.com/basil00/Divert) on Windows Filtering Platform.

## Building & testing from source

Requires C17, **GNU Make**, [MinGW-w64 GCC](https://mingw-w64.org), and Python 3.

```sh
# 1. Prepare verified WinDivert headers/binaries
python3 tools/release.py prepare .windivert

# 2. Build executables (run `make -C src clean` before switching x64 <-> x86)
make -C src CPREFIX=x86_64-w64-mingw32- BIT64=1 WINDIVERTHEADERS="$PWD/.windivert/WinDivert-2.2.0-D/include"
make -C src CPREFIX=i686-w64-mingw32- WINDIVERTHEADERS="$PWD/.windivert/WinDivert-2.2.0-D/include"

# 3. Package portable ZIP + SHA-256 + .build.json
python3 tools/release.py package .windivert src/goodbyedpi.exe x64 dist
```

- **Host parser/tracker tests**: `make -C src core-test`
- **Windows stubbed regression suite**: build `default test-exe`, place matching `WinDivert.dll` beside the binaries, and run `python tests/smoke.py src/goodbyedpi-test.exe --control src/goodbyedpi-control.exe`.
- **Disposable VM release & live policy gates**: `.\tests\verify-release.ps1 -PreviousPackage ... -CurrentPackage ... -Architecture x64 -SourceCommit ...`, `tests/live-service.ps1`, `tests/live-policy.ps1`, and `tests/live-reload.ps1`.
- **Benchmarks**: build `packet-benchmark` and use `tests/compare-packet-benchmark.py` or `tests/compare-driver-tcp.ps1`.
- **Policy matching**: run `goodbyedpi-benchmark.exe policy-lookup reference` and
  `goodbyedpi-benchmark.exe policy-lookup current` to compare first match, last
  match and miss with 1, 8 and 32 rules on a cache miss.
- **Policy reload under load**: build `service-load-test` and run
  `tests/measure-live-reload.ps1 -PackageDirectory PATH -LoadTestEngine PATH\goodbyedpi-load-test.exe`
  in an elevated disposable VM with an extracted unsigned build for the same architecture.
  The fixture captures TCP on loopback port 17616 and keeps IPv4 and IPv6 streams active
  across four consecutive changes on established and new connections.
  The report includes verified exchanges, worker timings and end-to-end management time.
- **Regular releases**: run **Verify and publish a GoodbyeDPI release** on the tag matching `src/version.h`. It tests the x64 and x86 ZIPs on separate Windows VMs against the latest published release and attests the exact ZIPs and `.verification.json` reports. The reports record Windows build and OS architecture, package architecture, the baseline ZIP digest, and checks including service start/stop, upgrade/rollback and IPv4/IPv6 loopback HTTP. Selecting `publish` also publishes these files with the checksums and build metadata.
- Verify the provenance of a regular release ZIP or its verification report, using the release tag in place of `TAG`:
  ```sh
  gh attestation verify FILE -R 0disoft/GoodbyeDPI --signer-workflow 0disoft/GoodbyeDPI/.github/workflows/release.yml --source-ref refs/tags/TAG --deny-self-hosted-runners
  ```
- **Authenticode-signed releases**: trigger **Sign and verify a GoodbyeDPI release** from the tag matching `src/version.h`, or verify signed downloads via:
  ```sh
  gh attestation verify ZIP -R 0disoft/GoodbyeDPI --signer-workflow 0disoft/GoodbyeDPI/.github/workflows/signed-release.yml --source-ref refs/tags/TAG --deny-self-hosted-runners
  ```

### Policy performance (v2.6)

Native snapshots with four or more rules check the first rule directly, then use a suffix index to narrow the remaining candidates. Bucket storage is bounded to 256 KiB per snapshot. The original matcher verifies candidates in priority order, including exclusions. Small policies and allocation failures use linear lookup. Convergence covers policy evaluation. A packet evaluated before a switch may finish transmission afterwards.

```powershell
python tests/compare-policy-benchmark.py .\candidate\goodbyedpi-benchmark.exe --baseline .\baseline\goodbyedpi-benchmark.exe --repeats 7 --require-targets
```

Build the packet benchmark for both versions and use the same architecture. The report compares median lookup costs, packet CPU, private memory and p95 transition timings, and rejects divergent signatures. Without `--baseline`, the tool compares with the same build's linear lookup. CI uses `--require-scaling` for the 32-rule last match and miss. Run absolute targets on a quiet host. For live p95 measurements, run `tests/measure-live-reload.ps1` in a disposable VM with `-RuleCount 32 -SwitchCount 20` for each build, then add `--live before.json after.json` to the comparison.

## Known issues

- **Intel/Qualcomm Killer NICs**: Disable `Advanced Stream Detect` in Killer Control Center ([details](https://github.com/ValdikSS/GoodbyeDPI/issues/541#issuecomment-2296038239)).
- **QUIK trading software**: Start QUIK before GoodbyeDPI ([details](https://github.com/ValdikSS/GoodbyeDPI/issues/677#issuecomment-2390595606)).
- ~~Some SSL/TLS stacks unable to process fragmented ClientHello packets ([#4](https://github.com/ValdikSS/GoodbyeDPI/issues/4), [#64](https://github.com/ValdikSS/GoodbyeDPI/issues/64))~~ — fixed in v0.1.7.
- ~~ESET Antivirus incompatibility with WinDivert ([#91](https://github.com/ValdikSS/GoodbyeDPI/issues/91))~~.

## Similar projects & credits

- Similar tools: [zapret](https://github.com/bol-van/zapret) · [Green Tunnel](https://github.com/SadeghHayeri/GreenTunnel) · [DPI Tunnel (CLI](https://github.com/nomoresat/DPITunnel-cli) / [Android)](https://github.com/nomoresat/DPITunnel-android) · [PowerTunnel (Desktop](https://github.com/krlvm/PowerTunnel) / [Android)](https://github.com/krlvm/PowerTunnel-Android) · [SpoofDPI](https://github.com/xvzc/SpoofDPI) / [SpoofDPI-Platform](https://github.com/r3pr3ss10n/SpoofDPI-Platform) · [GhosTCP](https://github.com/macronut/ghostcp) · [ByeDPI](https://github.com/hufrea/byedpi) / [ByeDPIAndroid](https://github.com/dovecoteescapee/ByeDPIAndroid/) / [ByeByeDPI](https://github.com/romanvht/ByeByeDPI/) · [youtubeUnblock](https://github.com/Waujito/youtubeUnblock/)
- Credits: @basil00 for [WinDivert](https://github.com/basil00/Divert), and [BlockCheck](https://github.com/ValdikSS/blockcheck) contributors.
