GoodbyeDPI — Deep Packet Inspection circumvention utility
=========================

> This is an unofficial fork of [ValdikSS/GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI).

GoodbyeDPI is a Windows utility for dealing with Deep Packet Inspection (DPI) that interferes with access to websites.

It handles passive DPI, which observes traffic and injects responses, and active
DPI, which sits inline and can block traffic.

The fork provides Windows x64 and x86 builds. Running the packet engine or
installing the service requires administrator privileges. Service management
uses Windows PowerShell 5.1. Windows 7, 8 and 8.1 compatibility is unverified for
the current fork.

# Quick start

1. Download the Windows ZIP for your architecture and its matching
   `.zip.sha256` file. [Latest release](https://github.com/0disoft/GoodbyeDPI/releases/latest)
2. Compare the ZIP's SHA-256 digest with the checksum file (for example, with
   `Get-FileHash -Algorithm SHA256 PATH_TO_ZIP` in PowerShell). Extract the
   whole ZIP into one directory. Keep the WinDivert DLL and driver files next
   to the executable.
3. Open `goodbyedpi-control.exe`. With a complete bundle and no service
   installed, it opens **Setup**. Choose **Check settings** to validate the
   selected profile or **Run once** to start the portable engine. Windows requests
   elevation when needed. Open **Setup** again from the tray or with
   `goodbyedpi-control.exe --setup`. The console prints
   `Filters active. GoodbyeDPI is running.` after opening the filters. Press
   Ctrl+C in that window to stop it.

The [v1.3.0 release](https://github.com/0disoft/GoodbyeDPI/releases/tag/v1.3.0)
contains unsigned GoodbyeDPI executables and management script. To install
its service, use the explicit unsigned installation command in
[Windows service and tray](#windows-service-and-tray). For a signed package,
choose **Install service** in Setup and check any publisher prompt in PowerShell.

In **Setup**, **Choose profile** offers **TCP compatibility** (`default`) and
**Keep HTTP/3** (`keep-http3`). TCP compatibility is the existing `-9` default.
Its QUIC filter applies independently of domain inclusion and exclusion lists.
Keep HTTP/3 leaves QUIC available and keeps the other `-9` settings. A fresh
managed installation with built-in settings installs both choices. An existing
managed installation keeps its own profiles when updated.

`start.cmd` and `goodbyedpi.exe` remain available from an administrator terminal.
In scripts, use `goodbyedpi-control.exe --setup --json` to see the available
actions or `--setup-run` to start the portable engine. For a v1.x managed
installation, use [the policy commands](#managed-policies-and-migration) to
review and apply policy changes. The tray's **Profiles** menu applies to legacy
profile-based service registrations.

The fork uses the existing default preset and leaves DNS settings alone unless you specify a DNS redirection option.

# How to use

Use `goodbyedpi.exe --version` to identify the build. Add `--check-config` before the options you intend to run. It reports the effective settings and filter and returns a nonzero exit code for invalid input. The check uses the bundled WinDivert DLL to validate the filter without opening the driver or flushing DNS. Windows may still request elevation because the executable also hosts the engine.

Put `--preview-config` first for a readable report or use
`--preview-config-json` for automation, then add the options you want to
inspect. The versioned JSON includes the selected profile, the implicit
preset when used, effective settings, filter expressions and the options in
evaluation order. Profile inputs include their line numbers. The input list
records option names without raw values or file paths, so it also shows when a
CLI option follows a profile option. For example, `--keep-quic` after profile
`-9` turns off QUIC blocking. The output lists which features have independent
scopes. Warnings and errors go to stderr, and stdout contains one JSON document
on success. The preview uses the same validation as `--check-config`. Run
`goodbyedpi-control.exe --preview-config` or `--preview-config-json` with the
same options to use the preview without elevation.

## Supported arguments
Run `goodbyedpi.exe --help` for the options recognized by your build.
```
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
## Local profiles

A profile file starts with ``version = 1``. Each ``[profile NAME]`` section can contain one CLI argument per ``arg`` line and one path per ``include`` or ``exclude`` line. Use ``arg = --option=value`` or two ``arg`` lines for an option and its value. Spaces inside a path are accepted without quotes in the file. Relative include and exclude paths are resolved from the profile file's directory.

```ini
version = 1

[profile default]
arg = -8
include = domains.txt
exclude = exceptions.txt

[profile legacy]
arg = -4
```

Run ``goodbyedpi.exe --check-config --config profiles.ini --profile default`` to see the selected profile and effective settings. Start it with the same arguments omitting ``--check-config``. The profile is loaded at startup and its arguments are applied before CLI arguments. Repeatable settings such as domain files accumulate. Options that accept one value still reject duplicates, and flags such as ``--keep-quic`` follow argument order. An empty profile supplies no preset.

Domain files contain one ASCII domain per line with optional blank lines and ``#`` comment lines. Both file types accept a UTF-8 BOM. Matching is case-insensitive, ignores a trailing dot and covers subdomains. An exclude match takes precedence. With excludes only, other identified hosts are eligible. Incomplete or malformed TLS ClientHello messages pass through scoped processing. ``--allow-no-sni`` covers complete ClientHello messages without a host name when there are no exclusions. ``--blacklist`` remains an alias for an include file.

Domain scope applies when the packet contains a readable HTTP Host or a TLS
ClientHello SNI from one complete record. An ECH extension makes the name
unavailable for domain rules and SNI-based fragment placement. An observed
extension can also be ECH GREASE. DNS redirection, passive filtering, QUIC and
legacy TCP window tuning apply independently. [TLS ECH specification](https://www.rfc-editor.org/rfc/rfc9849.html)

### TLS observation

Add `--observe-tls` to a command line or `arg = --observe-tls` to a profile
to measure the first ClientHello across captured TCP segments and TLS records.
The observer tracks up to 64 flows for five seconds with an 8 KiB prefix and
up to 16 TLS records per flow. A captured SYN-ACK establishes the starting sequence and enables tracking
segments that arrive out of order. Without a SYN-ACK, observation starts at
the first recognizable TLS prefix. WinDivert filters and the configured payload
limit determine which segments are visible to the observer.

Packet decisions continue to use the individual packet. The console prints
aggregate results on exit. For a managed service, `--status --json` and
`--diagnose --json` include `engine.tls_observation` for the matching service
snapshot. The counters report clear names, missing names, fragmented candidates,
malformed messages, observed ECH extensions, completed reassemblies, and policy
reasons such as an excluded name or an unresolved destination. Policy counts
describe what the classifier found, including reassembled observations. They
do not count transformed packets. The diagnostic output contains counts only.

UDP DNS redirection tracks single-question requests by the client, configured resolver, transaction ID and full DNS question. Each tracker has 4,096 slots with at most eight entries per bucket. Entries expire after 30 seconds. Malformed or untrackable queries and unmatched replies pass through unchanged.

## Verify startup and connectivity

Run `goodbyedpi.exe --check-config` with your intended options to validate the
configuration. After startup, look for `Filters active. GoodbyeDPI is running.`
in the portable console, or check driver readiness for a managed service with
`goodbyedpi-control.exe --status`. Use [Check a connection](#check-a-connection)
to compare DNS, TCP, TLS and HTTP results. Keep the URL and browser settings
the same when comparing browser behavior before and after a change.

# How does it work

### Passive DPI

Most Passive DPI send HTTP 302 Redirect if you try to access blocked website over HTTP and TCP Reset in case of HTTPS, faster than destination website. Packets sent by DPI usually have IP Identification field equal to `0x0000` or `0x0001`, as seen with Russian providers. These packets, if they redirect you to another website (censorship page), are blocked by GoodbyeDPI.

### Active DPI

Active DPI is more tricky to fool. Currently the software uses 7 methods to circumvent Active DPI:

* TCP-level fragmentation for first data packet
* TCP-level fragmentation for persistent (keep-alive) HTTP sessions
* Replacing `Host` header with `hoSt`
* Removing space between header name and value in `Host` header
* Adding additional space between HTTP Method (GET, POST etc) and URI
* Mixing case of Host header value
* Sending fake HTTP/HTTPS packets with low Time-To-Live value, incorrect checksum or incorrect TCP Sequence/Acknowledgement numbers to fool DPI and prevent delivering them to the destination

Compatibility varies with the server and network. In particular, the HTTP/1.1
request-line grammar uses a single space between elements. A server can reject
the extra space added by `-a`. [RFC 9112, section 3](https://www.rfc-editor.org/rfc/rfc9112.html#section-3)

The program uses WinDivert to capture packets through Windows Filtering
Platform. A portable instance runs in its console window. A service instance
runs in the background and is controlled through Windows Service Control
Manager or the tray.

# How to build from source

The project uses C17, **GNU Make** and [MinGW-w64 GCC](https://mingw-w64.org).
The engine loads [WinDivert](https://github.com/basil00/Divert) at runtime.

From the repository root, prepare the verified WinDivert dependency with
`python3 tools/release.py prepare .windivert`. Run the build command for your
target architecture.

```sh
# x64
make -C src CPREFIX=x86_64-w64-mingw32- BIT64=1 WINDIVERTHEADERS="$PWD/.windivert/WinDivert-2.2.0-D/include"

# x86 (clean first if this checkout was used for an x64 build)
make -C src CPREFIX=i686-w64-mingw32- WINDIVERTHEADERS="$PWD/.windivert/WinDivert-2.2.0-D/include"
```

The default target builds both executables under `src/`. Run
`make -C src clean` before switching architectures in either direction.

# Package and test

From the root of a committed checkout, run
`python3 tools/release.py package .windivert src/goodbyedpi.exe x64 dist`
after building both executables. The command creates the portable ZIP, its
SHA-256 file and a `.build.json` recording the version, source commit,
architecture and ZIP digest. Replace `x64` with `x86` for the 32-bit build.
For a source archive, pass its full Git SHA with `--source-commit`.

CI verifies the ZIP checksum, source commit and both executable file versions.
Before publishing a candidate, use an elevated PowerShell in a disposable
Windows VM and run:

~~~powershell
.\tests\verify-release.ps1 -PreviousPackage PATH_TO_PREVIOUS_ZIP -CurrentPackage PATH_TO_CANDIDATE_ZIP -Architecture x64 -SourceCommit CANDIDATE_GIT_SHA
~~~

Keep each ZIP's `.sha256` file beside it and include the candidate's
`.build.json`. The gate opens the driver and tests service start, stop, upgrade
and rollback. Use the previous managed release for the same architecture.

## Signed releases and build provenance

The ordinary CI build produces unsigned packages. GitHub's release status and
`Latest` label are set independently of package signing. To produce signed packages,
run **Sign and verify a GoodbyeDPI release** from the tag matching
`src/version.h` and supply the previous published tag.

- Configure the `release-signing` environment for release tags and designated
  reviewers. Use a Windows runner labeled `goodbyedpi-signing` with Python
  3.12 or later, Windows SDK SignTool and the publisher's code-signing key in
  the runner account's certificate store. Set `SIGNING_CERT_THUMBPRINT`,
  `SIGNING_TIMESTAMP_SERVER` and, if needed, `SIGNTOOL_PATH` in that environment.
  Use an HTTPS RFC 3161 timestamp endpoint.
- Use disposable elevated Windows runners labeled
  `goodbyedpi-release-test` with the GitHub CLI. Start the runner in an elevated,
  signed-in Windows desktop session so the standard-user launch and setup checks
  can open a desktop. The runners verify Authenticode
  signatures and timestamps, then test installation, update and rollback
  against the exact signed ZIP for each architecture. The signing key stays on
  the signing runner.
- The final job attests both ZIP digests and checks the published provenance
  against the release tag and commit. Use the `signed-windows` artifact after
  that job succeeds. To verify a downloaded ZIP before extraction or execution,
  use `gh attestation verify ZIP -R 0disoft/GoodbyeDPI --signer-workflow 0disoft/GoodbyeDPI/.github/workflows/signed-release.yml --source-ref refs/tags/TAG --deny-self-hosted-runners`,
  replacing `ZIP` and `TAG` with the archive and release tag.

To run just the signing stage on a configured Windows signing machine, use
`tools/sign-release.ps1` with the unsigned ZIP, architecture, full commit SHA,
certificate thumbprint, timestamp endpoint and a fresh output directory.
The signing stage signs both executables and `manage.ps1`, then signs the
manifest's SHA-256 digest in `package-integrity.psd1`. This binds the WinDivert
files and the rest of the manifest to the same publisher. Pass
`-SignerThumbprint` to `tests/verify-release.ps1` to require embedded timestamped
signatures from that publisher.

Run `make -C src core-test` on a host with GNU Make and a C17 compiler to exercise the parsers and connection tracking without WinDivert.

To run the Windows regression suite, build `default test-exe` using the same
Make variables and copy the matching `WinDivert.dll` beside the executables.
Run `python tests/smoke.py src/goodbyedpi-test.exe --control src/goodbyedpi-control.exe`
on Windows. The test engine replaces driver I/O and the service dispatcher with
in-process stubs. In a disposable Windows VM with elevated PowerShell, run
`tests/live-service.ps1 -Executable PATH_TO_EXTRACTED_EXE` to check the packaged
driver and two service start/stop cycles.

Build `packet-benchmark` with the same Make variables and place the matching
`WinDivert.dll` beside `goodbyedpi-benchmark.exe`. Each workload replays about
two million synthetic packets. The original `http`, `dns4`, `dns6` and `mixed`
workloads are joined by `default` for the default preset, `tls4` and `tls6`
for TLS with domain policies, `policy` for HTTP with domain policies, and
`pass` for traffic forwarded by the default preset. The scoped workloads use
32,768 inclusion entries and 4,096 exclusions, with hits, misses, and exclusions.

The replay checks packet decisions and compares the bytes of transformed and
emitted fixture packets against output from v0.11.0. It checks before and
after measuring CPU per packet, sampled per-packet p95, elapsed time and peak
working set. Build both revisions with the same benchmark harness and toolchain,
then run `python tests/compare-packet-benchmark.py BASELINE_EXE CANDIDATE_EXE`.
The comparison alternates the execution order, checks output fingerprints and
reports medians. `--require-targets` also checks the DNS CPU and engine p95 targets.
To reproduce the original v0.11.0 comparison, use the
[v0.12.0 benchmark instructions](https://github.com/0disoft/GoodbyeDPI/blob/e225dee751b659a37013042e8bc87199e4db2da0/README.md#package-and-test).
That procedure copies the v0.12.0 versions of
`src/Makefile`, `tests/packet-benchmark.c`, `tests/windows-stubs.c` and
`tests/windows-stubs.h` over a disposable v0.11.0 checkout and build both test
targets there. Keep the v0.11.0 engine and service code as the baseline.

Add `--status-benchmark BASELINE_TEST_EXE CANDIDATE_TEST_EXE` to measure the
service receive loop with a 15 ms delay injected into each periodic registry
write. Use each build's `goodbyedpi-test.exe`. This reports the receive interval
p95 with the driver replaced by a stub, and verifies the final packet counters.

Place the matching WinDivert driver files beside the benchmark executable.
In an elevated session in a disposable Windows VM, run
`goodbyedpi-benchmark.exe driver` for a separate IPv4 UDP loopback measurement
through WinDivert receive and reinjection. Its p95 is the sampled round-trip
time including the sockets and driver. This workload uses two ephemeral local
ports and checks that every datagram arrives intact.

Run `goodbyedpi-benchmark.exe driver-tcp single` in the same VM for the
concurrent IPv4/IPv6 TCP workload. Eight clients exchange tagged payloads
through the pass-through packet path and verify every byte in both directions.
The JSON output includes application goodput, process and driver-worker CPU
time, connection and exchange p95, delivery counts, and driver call counts.
`driver-tcp direct` measures the same sockets without opening WinDivert.
`driver-tcp batch` exercises up to eight packets per driver call in the
benchmark executable.

To reproduce the original v0.16.0 versus v0.17.0 comparison, build
`packet-benchmark` in both revisions with the same compiler and driver.
Copy the v0.17.0 versions of `src/Makefile`, `tests/packet-benchmark.c` and
`tests/driver-tcp-benchmark.c` into a disposable v0.16.0 checkout, keeping its
engine and runtime sources. Run the v0.17.0
`tests/compare-driver-tcp.ps1 -Baseline BASELINE_EXE -Candidate CANDIDATE_EXE`
in the VM to rotate the run order and print the medians and raw samples.
[v0.17.0 benchmark instructions](https://github.com/0disoft/GoodbyeDPI/blob/9e060c792c55c35c40ec4633843237fd5a171195/README.md#package-and-test)
These loopback results describe pass-through on the tested Windows host.

# Windows service and tray

The portable ZIP contains the engine, the matching WinDivert files and source, the
licensing notices, the control tool, and the service management script. Compare
the ZIP with its SHA-256 file before extracting it. Both executables expose the
release version in their Windows file properties.

The service stores periodic packet counters on a worker that keeps the latest
pending snapshot. The service joins the worker before storing the final
counters and reporting its stopped state. If a registry write is already in
progress at shutdown, it completes before the final counters are written.

Open an elevated Windows PowerShell 5.1 session in the verified, extracted
directory. Run `.\manage.ps1 -Action Install` for a signed package, or
`.\manage.ps1 -Action Install -AllowUnsigned` for a verified unsigned package.
The controller equivalents are `goodbyedpi-control.exe --setup-install` and
`goodbyedpi-control.exe --setup-install --allow-unsigned`. The manager also
requires `-AllowUnsigned` for `PreviewUpdate` and `Update` when an unsigned
installation receives an unsigned package. It rejects incomplete or invalid
signatures.

Signed installations require updates from the same publisher by default. To
pin the publisher on a fresh install, or to authorize a publisher certificate
change on update, pass `-ExpectedPublisher THUMBPRINT` with the certificate
thumbprint obtained independently. Use the same option during `PreviewUpdate`
and `Update` when rotating certificates. Rollback can still restore a previously
activated local revision.
The service starts immediately and uses manual startup. Run
`goodbyedpi-control.exe` to open the tray. Its Status menu shows
the service state, configured policy generation, driver readiness, and aggregate
packet counters. The status snapshot is refreshed during traffic and on shutdown.
Packets dropped directly by driver filters do not reach these counters.
Reading status needs ordinary service query access. Start and Stop use Windows
service permissions and prompt for elevation if required.

For scripts, run `goodbyedpi-control.exe --status --json`. The versioned
response reports the Windows service state and query error. A v1.x managed
installation returns schema 2. `configured_deployment` identifies the installed
build, policy and generation. `engine.policy_generation` identifies the generation
acknowledged by the running engine. Its counters, TLS observation and effective
settings come from a single generation-bound snapshot. A caller without
process-query access can still read the saved status. The field
`engine.process_identity_verified` indicates whether the controller could verify
the process creation time. Older and manually
registered installations continue to use the legacy status format.
For an imported single-profile deployment, `--status --json-v1` explicitly
exports the legacy projection. Native policy sets require the schema 2 consumer.
`--status` continues to print the human-readable view.

Run `goodbyedpi-control.exe --diagnose` or `--diagnose --json` for a local
environment report. It checks the current elevation token, native architecture,
files beside the controller, Base Filtering Engine, WinDivert service and
managed GoodbyeDPI service. File checks report presence; the package checksum
and signature verification remain separate. The controller reports filter
readiness only when a structured ready record matches the current managed
process, including its creation time. A running WinDivert service can be shared
by multiple tools, and a portable engine has no managed status record. Both
cases can show unconfirmed readiness. The command runs without elevation and
does not start a service, open filters, send traffic or change settings.

### Check a connection

Choose **Check connection** from the tray or run
`goodbyedpi-control.exe --probe https://example.com/ --json`. The check sends
a direct WinHTTP request over TCP to the supplied HTTP or HTTPS URL. It reports
observed DNS, TCP, TLS and HTTP progress, the HTTP status when received, native
errors and elapsed time. IP literals need no DNS lookup, and HTTP needs no TLS.
Missing observations and ambiguous TLS failures are reported separately. HTTP
statuses such as `302` and `403` still show that a response was received.
The exit code is `0` for a response, `1` for a request failure and `87` for
invalid arguments or a URL the checker does not accept.

Enter ASCII URLs or percent-encode the path and query. Credentials and fragments
are rejected. The checker uses Windows certificate verification and does not
follow redirects, send authentication or cookies, retrieve page content, or
change system proxy and DNS settings. Browser proxy, DNS-over-HTTPS and HTTP/3
behavior may differ. A timeout or reset cannot prove that a site is censored.

The tray keeps the first completed result for a URL as an in-memory baseline.
Close the check, apply a policy, and reopen the check to compare that URL.
**Set as baseline** replaces the stored result. On a v1.x managed installation,
the JSON records configured and applied generations before and after the test.
A portable process may be active even when
no managed service is present. The JSON output includes the before and after
service contexts. The checker does not upload results or save report files.

Run `goodbyedpi-control.exe --compat-report https://example.com/ > compatibility.json`
to save a versioned report locally. It includes the Windows build, architecture,
connection stages, and the managed engine's version, TLS counters and effective
settings when available. The report omits the URL, addresses, paths and profile
names. Settings appear only when a ready managed process supplies a matching
record. Older engine versions and portable runs can leave those fields empty.
On a v1.x managed installation it reports schema 2, the active generation and
the policy rule count. The command makes the same WinHTTP request as `--probe`. It writes the report
even when the request fails and returns the same exit codes.

### Managed policies and migration

Use `-SettingsDirectory PATH` on installation or update to supply a policy
directory. It contains `policy.ini` and the relative `.txt` lists it names.
Use `goodbyedpi-control.exe --preview-policy-json PATH\policy.ini` to validate
the schema or view rule order without opening the driver.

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

`preset` selects `default` or `keep-http3` for service-wide settings.
For outbound TCP payloads, the lowest matching priority wins. Rules require
unique priorities and an inclusion list. An exclusion takes precedence within
its rule. `inherit` uses the preset's payload behavior, `pass` keeps the payload,
and `http-host-case` applies only the existing Host header name casing option.
`unmatched` applies to traffic without a matching rule, including payloads
without an identifiable hostname. Capture filters, passive blocking, QUIC,
DNS redirection and early TCP processing use the service-wide settings.

- Use `.\manage.ps1 -Action PreviewUpdate -Json` from the extracted v1.x release
  to review a 0.x migration. Add `-AllowUnsigned` if both the installed build
  and the update package are unsigned. The manager copies the active legacy INI
  and its lists into a protected policy revision with `imported-profile`
  referencing the selected profile. The original revision remains usable for rollback. Existing
  v1.x installations keep their current policy on binary updates unless an
  explicit settings directory is supplied.
- Use `.\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -Json`
  to review a policy-only change, then repeat the arguments with
  `-Action ActivatePolicy -ExpectedReview TOKEN -ExpectedGeneration GENERATION`
  using the preview's `ReviewToken` and `ActiveGeneration`. The binary revision
  and service command line stay in place. Since v1.1, a running service can apply
  native policies live when the preset, TLS observation and capture filters stay
  the same. Check `LiveActivation` and `RestartRequired` in the preview. Other
  policy changes restart a running service. A stopped service stays stopped.
- For a live change, newly tracked TCP connections use the new policy and
  existing tracked connections retain theirs. Untracked traffic uses the policy
  loaded when the service started. Tracking allows up to 16,384 connections and
  expires idle entries after two minutes. The service retains up to four policy
  revisions including the startup revision. When all slots are in use, wait for
  old connections to close or expire, or use `-Restart` in both preview and
  activation. From v1.3, a full-slot check can reuse an older revision as soon
  as it has no tracked connections. The startup revision and the currently
  applied revision remain available throughout the switch.
  `-Restart` also applies to `Rollback`. During a live change, controller status
  can show different configured and applied generations until the service
  acknowledges the new policy.
- If v1.3 declines a live activation, the manager reports the reason before
  restoring the previous policy. `--status --json` includes a
  `policy_activation` object with the generation and result when the current
  service has reported an outcome for the configured request. The result is
  `applied`, `policy_load_failed`, `restart_required`, `policy_slots_full`, or
  `out_of_memory`.
- Starting with v1.2, native policy revisions share immutable domain lists
  with identical normalized contents. A tracked connection can reuse one
  decision for the same HTTP Host or TLS SNI and protocol. The service still
  reads each packet's host before using that decision and evaluates a changed,
  unknown or longer host normally.
- `PreviewProfile`, `SwitchProfile` and the controller's profile switch are
  available for legacy service registrations. Use the policy commands for v1.0
  managed deployments. File-based portable profiles and the portable CLI retain
  their earlier behavior.
- If a service change is interrupted, the next mutating command checks the
  journal in the installation directory. `.\manage.ps1 -Action Recover -Json`
  can also do this explicitly. It returns `none`, `restored` for an unfinished
  change or `committed` for a completed change. An unfamiliar service image
  requires administrator review. While a change is pending, preview directs
  you to recovery so that reviewing a change leaves the service alone.
- Run `.\manage.ps1 -Action Rollback` to restore the previous build and policy,
  or the previous legacy service registration after a migration. Update and rollback
  preserve a stopped service.
- Run `.\manage.ps1 -Action Uninstall` to remove the managed service. The
  installed build and policy revisions stay in `Program Files\GoodbyeDPI`.

In a disposable Windows VM, `tests/live-policy.ps1` exercises migration,
policy-only activation, stale review rejection, recovery after a forced
manager exit, downgrade to a stopped 0.x installation, and a clean install.
`tests/verify-release.ps1` runs it after verifying the package and exercising
the packaged driver. On v1.1 and later it also runs `tests/live-reload.ps1`,
which checks activation and recovery with the same service PID, generation
changes during diagnostics, and restart and stopped-service cases.
Run `goodbyedpi-benchmark.exe policy-generations reference` and
`goodbyedpi-benchmark.exe policy-generations optimized` with `WinDivert.dll`
beside the executable to compare four concurrent revisions. The replay
checks packet bytes and reports CPU per packet, private memory and p95
packet-processing latency. The `transition` variant switches policies while
replaying short connections and persistent connections with changing hosts.

## Manual service registration

From an administrator Command Prompt, register the executable with an absolute path. Verify any options first using `--check-config`.

```batch
sc.exe create GoodbyeDPI binPath= "\"C:\Tools\GoodbyeDPI\goodbyedpi.exe\" -9" start= demand
sc.exe start GoodbyeDPI
sc.exe query GoodbyeDPI
```

Use `sc.exe stop GoodbyeDPI` to stop the filter. After the status reads `STOPPED`, `sc.exe delete GoodbyeDPI` removes the service registration. A status of `RUNNING` means the filters opened successfully.

# Known issues

* Intel/Qualcomm Killer network cards: `Advanced Stream Detect` in Killer Control Center is incompatible with GoodbyeDPI, [disable it](https://github.com/ValdikSS/GoodbyeDPI/issues/541#issuecomment-2296038239).
* QUIK trading software [may interfere with GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI/issues/677#issuecomment-2390595606). First start QUIK, then GoodbyeDPI.
* ~~Some SSL/TLS stacks unable to process fragmented ClientHello packets, and HTTPS websites won't open. Bug: [#4](https://github.com/ValdikSS/GoodbyeDPI/issues/4), [#64](https://github.com/ValdikSS/GoodbyeDPI/issues/64).~~ Fragmentation issues are fixed in v0.1.7.
* ~~ESET Antivirus is incompatible with WinDivert driver [#91](https://github.com/ValdikSS/GoodbyeDPI/issues/91). This is most probably antivirus bug, not WinDivert.~~


# Similar projects

- **[zapret](https://github.com/bol-van/zapret)** by @bol-van (for MacOS, Linux and Windows)
- **[Green Tunnel](https://github.com/SadeghHayeri/GreenTunnel)** by @SadeghHayeri (for MacOS, Linux and Windows)
- **[DPI Tunnel CLI](https://github.com/nomoresat/DPITunnel-cli)** by @zhenyolka (for Linux and routers)
- **[DPI Tunnel for Android](https://github.com/nomoresat/DPITunnel-android)** by @zhenyolka (for Android)
- **[PowerTunnel](https://github.com/krlvm/PowerTunnel)** by @krlvm (for Windows, MacOS and Linux)
- **[PowerTunnel for Android](https://github.com/krlvm/PowerTunnel-Android)** by @krlvm (for Android)
- **[SpoofDPI](https://github.com/xvzc/SpoofDPI)** by @xvzc (for macOS and Linux)
- **[SpoofDPI-Platform](https://github.com/r3pr3ss10n/SpoofDPI-Platform)** by @r3pr3ss10n (for Android, macOS, Windows)
- **[GhosTCP](https://github.com/macronut/ghostcp)** by @macronut (for Windows)
- **[ByeDPI](https://github.com/hufrea/byedpi)** for Linux/Windows + **[ByeDPIAndroid](https://github.com/dovecoteescapee/ByeDPIAndroid/)** / **[ByeByeDPI](https://github.com/romanvht/ByeByeDPI/)** for Android (no root)
- **[youtubeUnblock](https://github.com/Waujito/youtubeUnblock/)** by @Waujito (for OpenWRT/Entware routers and Linux)

# Kudos

Thanks @basil00 for [WinDivert](https://github.com/basil00/Divert). That's the main part of this program.

Thanks for every [BlockCheck](https://github.com/ValdikSS/blockcheck) contributor. It would be impossible to understand DPI behaviour without this utility.
