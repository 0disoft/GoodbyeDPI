# GoodbyeDPI

[English](README.md) | **한국어** | [Español](README.es.md) | [中文](README.zh.md) | [Français](README.fr.md) | [हिन्दी](README.hi.md)

> [ValdikSS/GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI)의 비공식 포크입니다.

수동 DPI(HTTP 리디렉션 / 위조 TCP RST 주입)와 능동 인라인 DPI를 모두 우회하는 Windows용 심층 패킷 검사(DPI) 우회 유틸리티입니다.

Windows x64 및 x86 빌드를 제공합니다. 패킷 엔진을 실행하거나 Windows 서비스를 관리하려면 관리자 권한과 Windows PowerShell 5.1이 필요합니다(Windows 7/8/8.1 호환성은 검증되지 않았습니다).

## 빠른 시작

1. [최신 릴리스](https://github.com/0disoft/GoodbyeDPI/releases/latest)에서 아키텍처에 맞는 ZIP 파일과 `.zip.sha256` 파일을 다운로드합니다.
2. 체크섬을 검증한 뒤 모든 파일을 한 폴더에 압축 해제합니다(`WinDivert` DLL과 드라이버 파일은 실행 파일과 같은 폴더에 두어야 합니다).
   ```powershell
   Get-FileHash -Algorithm SHA256 PATH_TO_ZIP
   ```
3. `goodbyedpi-control.exe`를 실행합니다.
   - 처음 사용하는 포터블 번들에서는 **Setup**이 자동으로 열립니다. **Check settings**로 프로필을 검증하거나 **Run once**로 포터블 엔진을 시작하세요(`Filters active. GoodbyeDPI is running.`이 표시되며, 콘솔 창에서 `Ctrl+C`를 누르면 중지됩니다).
   - **Choose profile**에서 **TCP compatibility**(`default`, QUIC 차단 포함 `-9` 프리셋)와 **Keep HTTP/3**(`keep-http3`, QUIC 허용 유지)을 선택할 수 있습니다.
   - 트레이 아이콘이나 `goodbyedpi-control.exe --setup` 명령으로 언제든지 Setup을 다시 열 수 있습니다(스크립트용은 `--setup --json` / `--setup-run`).

> [!NOTE]
> `v1.3.0` 릴리스에는 서명되지 않은 실행 파일이 포함되어 있습니다. 서명되지 않은 패키지로 서비스를 설치하려면 `.\manage.ps1 -Action Install -AllowUnsigned`를 사용하세요([Windows 서비스 및 트레이](#windows-서비스-및-트레이) 참고). 서명된 패키지는 Setup의 **Install service**를 사용하면 됩니다.

관리자 권한 터미널에서 `start.cmd` 또는 `goodbyedpi.exe`를 직접 실행할 수도 있습니다. 기본적으로 DNS 리디렉션 플래그를 지정하지 않으면 DNS 설정은 변경되지 않습니다.

## CLI 사용법 및 옵션

드라이버를 열지 않고 유효 설정을 검증하거나 확인할 수 있습니다.

```sh
goodbyedpi.exe --version
goodbyedpi.exe --check-config -9
goodbyedpi.exe --preview-config -9 --keep-quic
goodbyedpi.exe --preview-config-json -9 --keep-quic
```

`--check-config`, `--preview-config`, 또는 `--preview-config-json`을 맨 앞에 두고 그 뒤에 평가할 옵션을 지정합니다. `goodbyedpi-control.exe`는 관리자 권한 없이 `--preview-config`와 `--preview-config-json`을 지원합니다.

### 지원되는 인수

현재 빌드에서 인식하는 옵션을 보려면 `goodbyedpi.exe --help`를 실행하세요.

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

## 로컬 프로필 (`profiles.ini`)

옵션 세트와 도메인 목록을 재사용하려면 `version = 1` 프로필 파일을 작성하세요.

```ini
version = 1

[profile default]
arg = -8
include = domains.txt
exclude = exceptions.txt

[profile legacy]
arg = -4
```

프로필 검증 및 실행:

```sh
goodbyedpi.exe --check-config --config profiles.ini --profile default
goodbyedpi.exe --config profiles.ini --profile default
```

- 프로필 인수는 CLI 플래그보다 먼저 평가됩니다(예: `-9` 뒤에 `--keep-quic`을 지정하면 QUIC 차단이 비활성화됩니다).
- 도메인 파일(`include`, `exclude`, `--blacklist`)은 한 줄에 하나의 ASCII 도메인을 입력하며(`#` 주석과 UTF-8 BOM 지원), 서브도메인을 포함해 대소문자를 구분하지 않고 일치시키며, 제외 목록(`exclude`)이 우선합니다.
- 도메인 규칙은 패킷에 읽을 수 있는 HTTP `Host` 또는 TLS ClientHello SNI가 노출된 경우에만 적용됩니다. Encrypted ClientHello(ECH, [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html))는 SNI 기반 규칙으로부터 호스트명을 숨깁니다.
- `--observe-tls`는 제한된 ClientHello 원격 측정(개수만 기록, 최대 64개 플로우 / 5초)을 콘솔 종료 출력 및 관리형 `--status --json` / `--diagnose --json` 스냅샷(`engine.tls_observation`)에 추가합니다.

## Windows 서비스 및 트레이

### 서비스 설치 및 관리 (`manage.ps1`)

체크섬이 검증된 압축 해제 디렉터리에서 관리자 권한 Windows PowerShell 5.1 세션을 열어 실행하세요.

```powershell
# 서명된 릴리스:
.\manage.ps1 -Action Install

# 서명되지 않은 릴리스(예: v1.3.0):
.\manage.ps1 -Action Install -AllowUnsigned
```

- **업그레이드 및 게시자 고정**: 서명된 빌드는 기본적으로 동일 게시자의 업데이트만 허용합니다. 서명 인증서를 고정하거나 교체하려면 `-ExpectedPublisher THUMBPRINT`를, 서명되지 않은 설치를 업데이트하려면 `-AllowUnsigned`를 사용하세요.
- **0.x에서 마이그레이션**: `.\manage.ps1 -Action PreviewUpdate -Json`(미서명 시 `-AllowUnsigned` 추가)을 실행하면 기존 INI 프로필을 관리형 `imported-profile` 리비전으로 복사할 수 있습니다.
- **복구, 롤백 및 제거**:
  - `.\manage.ps1 -Action Recover -Json` — 중단된 서비스 변경 사항을 확인하고 해결합니다(`none`, `restored`, `committed`).
  - `.\manage.ps1 -Action PreviewRollback -Json` — 이전 빌드와 정책, 관리형 v3 서비스의 재시작 여부를 확인합니다.
  - `.\manage.ps1 -Action Rollback` — 이전 빌드와 정책을 복원합니다.
  - `.\manage.ps1 -Action Uninstall` — Windows 서비스 등록을 제거합니다(파일은 `Program Files\GoodbyeDPI`에 유지됩니다).

### 컨트롤러 진단 및 연결 확인

`goodbyedpi-control.exe`를 실행해 트레이를 열 수 있습니다. 설치된 서비스가 v1.5.0 이상이면 **Review and apply policy…**에서 `policy.ini`와 도메인 목록이 있는 폴더를 선택하세요. **Review rollback…**에서는 복원할 이전 빌드와 정책을 확인할 수 있습니다. 관리자 권한을 승인하면 변경 내용과 재시작 여부가 표시됩니다. 확인 버튼을 누른 뒤 관리 스크립트가 검토한 파일과 활성 세대를 다시 확인합니다. 결과 창에는 엔진이 확인한 적용 세대와 복구 결과가 표시됩니다.

자동화할 때는 `PreviewPolicy -Json` 결과의 `ActiveGeneration`, `ReviewToken`을 `ActivatePolicy`의 `-ExpectedGeneration`, `-ExpectedReview`로 전달하세요. `PreviewRollback -Json`과 `Rollback`도 같은 방식으로 연결됩니다. 서비스나 검토한 파일이 바뀌면 다시 검토해야 합니다.

명령줄에서도 상태와 연결을 조회할 수 있습니다.

| 명령 | 용도 |
| --- | --- |
| `goodbyedpi-control.exe --status [--json]` | 서비스 상태, 활성 `policy_generation`, 드라이버 준비 상태, 패킷 카운터(관리형 v2.x에서는 schema 3, 레거시용 `--json-v1`) |
| `goodbyedpi-control.exe --diagnose [--json]` | 관리자 권한, 아키텍처, 번들 파일, BFE, WinDivert 및 관리형 서비스 준비 상태 확인(관리자 권한 불필요) |
| `goodbyedpi-control.exe --probe URL [--json]` | TCP 기반 직접 WinHTTP 검사로 DNS/TCP/TLS/HTTP 단계 표시(HTTP 응답 시 종료 코드 `0`, 실패 시 `1`, 잘못된 인수는 `87`) |
| `goodbyedpi-control.exe --compat-report URL` | 익명화된 로컬 호환성 JSON 저장(URL, 주소, 경로, 프로필 이름 제외) |

트레이에서 **Check connection…**을 열고 정책 변경 전후에 같은 URL을 검사하세요.
각 검사 시작과 종료 시점의 서비스 WinDivert 준비 상태, 마지막 정책 적용 결과,
설정된 세대와 실제 적용된 세대를 표시합니다. 검사 도중 서비스 프로세스나 세대가
바뀌었거나 실행 중인 서비스를 확인할 수 없으면 비교할 수 없습니다.

**Save comparison**은 같은 주소에서 검사를 이어갈 수 있도록 URL을 파일에 저장합니다.
**Open comparison**으로 파일을 열 때는 네트워크 요청이 발생하지 않습니다.
결과를 공유하려면 **Export report**를 사용하세요. 이 JSON은 전후 결과와 비교 가능 여부를
담으며 URL, 주소, 경로, 프로필 이름, 프로세스 식별자를 제외합니다.

### 통합 관리 창과 선택 백업 (v2.13)

**Overview**에서 배포 상태, 임시 정책, 연결 검사, 네트워크와 이 창의 최근 작업을 확인합니다. Closed는 창이나 프로세스가 종료됐다는 뜻입니다. 적용 결과는 영수증과 현재 상태에서 확인하세요. **Policy editor**에서 작성 중인 초안은 화면을 전환해도 유지됩니다. **Tools and recovery**에서 이력·롤백·백업·업데이트·복구를 실행할 수 있습니다.

관리형 v2.13 이상에서 **Policy backups and restore**를 선택하거나 관리자 권한으로 `.\manage.ps1 Backups`를 실행하세요. 네이티브 v3 정책을 1~32개 세대까지 선택할 수 있고 전체 파일은 최대 16MiB입니다. 정규화한 정책과 참조 도메인 목록이 포함되므로 비공개로 보관하세요. 바이너리·네트워크 연결 ID·레지스트리 원본은 제외합니다. 복원할 때는 한 세대를 선택해 현재 정책과 비교합니다. 기존 단일 번들은 세대 번호를 생략하면 됩니다.

```powershell
.\manage.ps1 History
.\manage.ps1 ExportBundle -BackupGeneration 3,5 -BundlePath .\backup.json
$plan = .\manage.ps1 PreviewImport -BundlePath .\backup.json -Generation 3
$plan | ConvertTo-Json -Depth 12
```

예시의 번호를 History에서 확인한 세대로 바꾸세요. 검토 후 `.\manage.ps1 ImportBundle -BundlePath .\backup.json -Generation 3 -ExpectedGeneration $plan.ActiveGeneration -ExpectedReview $plan.ReviewToken` 명령으로 적용합니다. 관리자는 선택한 세대와 내용, 현재 배포 상태를 다시 확인합니다. 설치된 빌드에 새 배포 세대를 생성하며 다른 스냅샷은 가져오지 않습니다.

관리자에는 `packaging/release-checks.json`의 버전별 검증 명세가 내장됩니다. `optional_checks`의 선택 검사는 필수 검사를 대신할 수 없습니다. 업데이트 창에서는 GitHub Latest, SHA-256, Authenticode, 빌드 출처를 따로 표시합니다. GitHub 증명은 자동 검증하지 않습니다. 공개된 ZIP의 출처를 확인하려면 로그인된 GitHub CLI가 있는 환경에서 소스 저장소의 `python tools/release.py verify-origin ARCHIVE.zip v2.13.0 COMMIT_SHA` 명령에 실제 ZIP 경로와 별도로 확인한 태그의 전체 커밋 해시를 넣으세요. 서명 워크플로로 만든 ZIP에는 `--workflow signed-release`를 추가하세요. 증명이 없거나 검증에 실패하면 출처는 미확인 상태입니다.

### 통합 관리 창과 규칙 편집기 (v2.5)

트레이에서 **Control center**를 선택하거나 `goodbyedpi-control.exe --dashboard`를 실행하세요. 서비스와 드라이버 상태 확인, 시작·중지, 설치, 연결 검사를 한 창에서 이용할 수 있습니다. **Deployment history**는 설치된 v2.5 이상 관리자를 엽니다. 저장된 세대를 선택하고 복원 내용을 검토한 뒤 승인하세요.

**New**는 새 초안을 만들고 **Open policy**는 네이티브 v3 파일과 도메인 목록을 불러옵니다. 가져온 프로필은 기존 프로필 도구를 사용하세요. 규칙 편집 시 한 줄에 도메인 하나를 입력하고 **Move up**과 **Move down**으로 순서를 조정합니다. 같은 규칙에서는 제외 목록이 우선합니다. 일부 겹침은 의도한 동작일 수 있습니다. 앞선 규칙에 완전히 가려진 규칙은 별도로 표시하며 자동 삭제하지 않습니다.

**Save copy**에서 새 폴더 이름을 입력하면 도메인을 정규화하고 저장한 정책을 다시 검증합니다. 기존 폴더는 덮어쓰지 않습니다. 주석, 기존 목록 파일명과 중복 표기는 복사본에 남지 않습니다. 변경 내용을 저장한 뒤 **Try for 5 minutes** 또는 **Review and apply**를 선택하세요. 관리자가 변경 내용을 재검토하며 권한 승인이 필요합니다. 임시 적용은 확정하지 않으면 자동 복귀합니다.

드라이버를 활성화하지 않고 분석하거나 복사하려면 아래 명령을 사용하세요.

```powershell
.\goodbyedpi-control.exe --analyze-policy-json .\source\policy.ini
.\goodbyedpi-control.exe --copy-policy .\source\policy.ini .\new-folder
```

### 설치 진단과 관리 결과 JSON (v2.9)

신뢰할 수 있는 v2.9 이상 패키지를 모두 풀고 **Control center → Diagnose**를 여세요. 관리자 권한을 허용하기 전에 표시된 스크립트 경로를 확인하세요. 설치된 서비스 등록이나 엔진이 사라져도 원본 패키지에서 진단할 수 있습니다. 진단은 설치 파일을 만들거나 엔진을 실행하지 않으며, 중단된 배포를 자동 복구하지 않습니다. 복구에는 별도 검토와 승인, 설치 당시와 동일한 원본 패키지가 필요합니다.

```powershell
$r = .\manage.ps1 Diagnose -JsonV2 | ConvertFrom-Json
$r.data.State
$r.data.Files
$r.next_action
```

진단에 성공해도 설치 상태는 손상(`damaged`), 등록 누락(`registration_missing`), 미설치(`not_installed`), 중지(`stopped`), 실행 중(`running`) 등으로 나뉩니다. 실행 중이라는 결과는 서비스와 패키지 상태를 나타냅니다. 실제 통신은 연결 검사로 확인하세요. 배포가 중단된 경우 `Recover`를 먼저 검토하고, 임시 정책이 진행 중이면 정책을 확정하거나 복귀한 후 복구를 요청하세요.

기존 `-Json` 출력은 유지됩니다. 대화창을 사용하지 않는 명령에 `-JsonV2`를 단독으로 지정하면 `schema_version`, `action`, `result`, `code`, `stage`, `retryable`, `next_action`, `message`, `data`를 반환합니다. 기존 작업 결과와 미리보기 세부 정보는 `data`에 담깁니다. 자동화할 때는 표준 출력과 오류를 분리하고 종료 코드를 확인하세요. `retryable`이 참이어도 쓰기 작업을 무조건 반복하지 마세요. 검토값이 만료되면 새 미리보기와 승인이 필요합니다. PowerShell 시작, 권한 및 매개변수 바인딩 단계에서 발생한 오류는 JSON으로 반환되지 않을 수 있습니다.

### 업데이트와 설치 복구 (v2.8)

**Control center → Tools and recovery → Update and repair**를 열거나 관리자 PowerShell에서 `.\manage.ps1 Maintenance`를 실행하세요. **Check for updates**는 `0disoft/GoodbyeDPI`의 최신 정식 릴리스를 조회합니다. 변경 내용을 확인하고 다운로드를 승인하면 ZIP 체크섬, GitHub가 제공한 자산 해시, 빌드 정보, 아키텍처, 매니페스트와 파일 해시를 검사합니다. 공개된 검증 보고서가 있다면 해당 ZIP과 일치해야 합니다.

GitHub Latest, Authenticode 서명, 실서비스 검사 기록은 별도로 표시합니다. 미서명 패키지는 후보 코드 실행을 수반하는 검증 전에 별도 동의가 필요합니다. 서명된 설치본에서 미서명 패키지로 바꿀 수 없습니다. 정책 호환성과 재시작 여부를 검토한 후 설치를 승인하세요. 실행 중인 서비스가 준비 상태에 도달하지 못하면 복구를 시도하며, 중지 상태였던 서비스는 중지 상태를 유지합니다. 업데이트 후 새 버전의 컨트롤러를 다시 여세요.

자동 조회에는 `CheckUpdate -Json`을 사용하세요. 이 명령은 패키지를 내려받거나 설치하지 않으며, 기본적으로 백그라운드 예약 작업을 등록하지 않습니다. **Diagnose and repair**는 매니페스트의 파일 해시와 v3 서비스 등록 상태를 확인합니다. 관리 창을 열 수 없다면 신뢰할 수 있는 원본 패키지에서 아래 명령을 실행하세요.

```powershell
.\manage.ps1 CheckUpdate -Json
$plan = .\manage.ps1 PreviewRepair -Json | ConvertFrom-Json
$plan | ConvertTo-Json -Depth 6
```

복구 계획을 확인하고 설치 당시와 같은 패키지를 지정하세요. 파일이 사용 중이면 해당 앱을 닫고 필요에 따라 서비스를 중지하세요.

```powershell
.\manage.ps1 Repair -PackageDirectory .\original -ExpectedReview $plan.ReviewToken -Json
```

누락되거나 변경된 파일만 하나씩 원자적으로 복원합니다. 중단되면 남은 항목을 다시 미리 보고 복구하세요. 사라진 서비스는 수동 시작·중지 상태로 다시 등록합니다. 정책과 네트워크 연결 정보, 배포 이력은 유지됩니다. 매니페스트 누락, 다른 서비스 명령, 활성화 기록 불일치는 수동 확인이 필요합니다. 배포 도중 중단된 경우에는 `Recover`를 사용하세요.

v2.8부터 `.verification.json` 스키마 2에 임시 정책 연장, 이력 복원, 네트워크 연결, 설정 이식, 설치 복구 등을 포함한 15개 검사 결과가 기록됩니다. 이전 보고서와 빌드 메타데이터는 스키마 1을 사용합니다.

### 네트워크 감시와 설정 이동 (v2.10)

GoodbyeDPI 트레이 메뉴에서 **Networks**를 선택하고 설치된 관리자의 실행을 승인하세요. 연결된 Windows 프로필과 오프라인에 저장된 연결, 정책 이름, 자동 전환 여부, 이번 세션의 최근 결과를 표시합니다. 행에 마우스를 올리면 ID를 확인할 수 있습니다. 연결된 프로필을 선택한 뒤 별칭과 정책 이름을 입력하고 **Bind active policy**를 누르면 현재 네이티브 v3 정책을 연결합니다. **Unbind**로 오프라인 연결도 삭제할 수 있습니다. 이름이 같아도 로컬 프로필 ID로 구분합니다.

**Keep monitoring when closed**는 기본적으로 꺼져 있습니다. 켜면 창을 닫아도 관리자 권한의 감시 프로세스가 유지됩니다. 트레이에서 다시 열 수 있고, **Stop monitoring**을 누르거나 트레이를 종료하면 감시도 끝납니다. 독립 실행한 관리 창이나 `./manage.ps1 WatchNetwork`에서는 창을 닫으면 종료됩니다. 자동 시작 작업은 등록하지 않습니다.

주소·연결 가능 여부·전원 상태 변경 알림을 받고 1분마다 상태를 재확인합니다. 연결이 5초 동안 안정적이면 기본적으로 전환을 제안합니다. 연결을 저장하기 전에 **Allow automatic live switching**을 선택해야 자동 적용됩니다. 단일 연결에서 정책 세대가 그대로이고 재시작 없이 적용할 수 있어야 합니다. 임시 정책 중 전환은 보류하며, 수동 변경은 다음 방문까지 유지됩니다. 여러 네트워크가 연결된 경우에는 원하는 행을 선택해 직접 검토하세요. 적용된 정책은 PC 전체에 영향을 줍니다.

스크립트에서는 `Networks -Json`으로 조회하고 `BindNetwork -NetworkId <id> -NetworkAlias Home -PolicyLabel Primary`로 연결합니다. 자동 전환을 원하면 `-Automatic`을 추가하세요. `CheckNetwork -NetworkId <id> -Json` 결과를 변환해 `$p`에 저장하고 검토한 뒤 `ApplyNetwork -NetworkId $p.NetworkId -ExpectedReview $p.Review.ReviewToken`으로 적용합니다. `UnbindNetwork -NetworkId <id>`로 해제합니다. 별칭과 정책 이름은 해당 PC에만 저장하며 설정 번들에는 넣지 않습니다.

내보내기는 정규화한 정책과 도메인 목록을 새 JSON 파일에 저장합니다(스키마 1, 최대 16 MiB). 네트워크 ID와 연결 정보, 실행 파일은 제외합니다. 파일별 SHA-256으로 내용 변경을 확인할 수 있지만 배포자의 신원은 보장하지 않습니다.

```powershell
.\manage.ps1 ExportBundle -BundlePath .\home.json
$r = .\manage.ps1 PreviewImport -BundlePath .\home.json -Json | ConvertFrom-Json
$r | ConvertTo-Json -Depth 12
```

정책 내용과 해시, 재시작 여부를 확인한 후에만 다음 명령을 실행하세요. 세대나 검토 내용이 바뀌면 다시 미리 봐야 합니다.

```powershell
.\manage.ps1 ImportBundle -BundlePath .\home.json -ExpectedGeneration $r.ActiveGeneration -ExpectedReview $r.ReviewToken
```

공통 목록과 규칙을 재사용하려면 아래 내용을 `recipe.json`으로 저장하세요. 정책별로 `preset`, `unmatched`, `observe-tls`를 덮어쓸 수 있습니다. BuildPolicy는 선택한 규칙을 배열 순서대로 최대 256개까지 구성하고 동봉된 컨트롤러로 검증한 뒤 독립된 v3 폴더로 저장합니다. 원본 변경 사항을 반영하려면 새 폴더로 다시 생성하세요.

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

### 대규모 정책 (v2.12)

네이티브 v3 정책과 편집기, 레시피에서 최대 256개 규칙을 사용할 수 있습니다. 번들은 기존 용량 제한 안에서 policy.ini와 정규화된 목록 파일 최대 512개를 담습니다. 32개를 초과하는 정책을 적용하기 전에 서비스와 컨트롤러를 함께 업데이트하세요. v2.11로 되돌릴 때는 먼저 규칙이 32개 이하인 스냅샷을 복원하세요.

편집기는 백그라운드에서 규칙 충돌을 검사하며 처음 변경된 위치 앞의 분석 결과는 재사용합니다. **Analyzing rules...** 표시가 사라진 뒤 결과를 확인하세요. 엔진은 33개부터 색인 버킷마다 32비트 워드를 추가하며 전체 버킷 용량은 정책당 최대 256KiB로 유지합니다.

`tests/compare-policy-benchmark.py`에 `--large`를 추가하면 33·64·128·256개 규칙을 동일 빌드의 순차 평가와 비교합니다. 이전 빌드를 지정하면 `--require-targets`는 기존 9개 검색 사례의 변화율 중앙값이 5% 넘게 악화되는지도 확인합니다. 일회용 VM에서 `tests/measure-live-reload.ps1`에 패키지 경로와 부하 테스트 실행 파일, `-RuleCount 256 -SwitchCount 100`을 지정하면 전환별 프로세스 전용 메모리와 네 번째 전환 이후의 증감량을 기록합니다. 짧은 측정만으로 장기 메모리 안정성을 판단할 수는 없습니다.

### 편집 중인 정책 설명과 반복 비교 (v2.11)

편집기의 **Explain...**에서 저장 전 정책을 오프라인으로 확인합니다. 저장한 정책은 `goodbyedpi-control.exe --trace-policy-json PATH\policy.ini tls example.org`로 검사합니다. 실제 연결 없이 규칙을 건너뛴 이유부터 첫 일치까지 순서대로 표시합니다.

관리자 PowerShell에서 아래 절차에 따라 후보 정책을 먼저 미리 봅니다. 반복 GET이 안전한 주소만 사용하세요. 5회 설정은 한 번의 임시 전환 전후로 주소당 총 10번 요청합니다.

```powershell
.\manage.ps1 -Action ComparePolicy -SettingsDirectory .\candidate -TemporarySeconds 300 -Targets 'https://example.com/' -ExpectedStatus 200 -Samples 5 -Json | Set-Content .\comparison.json -Encoding UTF8
.\manage.ps1 -Action SupportReport -ReportPath .\support.json -IncludeRuntime -ComparisonPath .\comparison.json -Json
```

기본 1회는 스키마 1을 유지합니다. 2~9회는 스키마 2로 양쪽의 기대 응답 일치율과 실패를 포함한 전체 시도의 중앙값·p95를 제공합니다. 이 표본 수에서 순위 기반 p95는 최댓값입니다. 각 3회 이상일 때 양쪽 모두 100%면 동일, 차이가 50%p 이상이면 개선 또는 악화로 표시합니다. 나머지는 판단을 보류합니다. 이 기준만으로 원인을 확정할 수 없습니다. 주소 또는 연결 프로필 변경을 감지하면 비교를 무효화합니다. 활성화 후 Ctrl+C로 취소해도 임시 정책 만료 시각은 유지됩니다.

SupportReport는 설치 요약을 새 로컬 파일에 저장합니다. 실행 지표, 저장된 일괄 검사 또는 비교 결과(`-ComparisonPath`), 관리 작업 영수증(`-ReceiptPath`)을 각각 선택할 수 있습니다. URL·경로·자유 형식 메시지를 복사하지 않으며 자동 전송하지 않습니다. 공유 전 내용을 확인하세요.

### 여러 주소 검사와 임시 정책 비교 (v2.4)

`--probe-batch`에 HTTP(S) 주소를 1~12개 지정하세요. 목록 전체를 검증한 뒤 WinHTTP로 직접 GET 요청을 보냅니다. 최대 3개씩 검사하며 요청별 제한은 10초입니다. 리디렉션은 따라가지 않습니다. 개별 연결이 실패해도 일괄 검사 완료 시 종료 코드는 0입니다. 입력 순서대로 JSON의 outcome과 explanation을 확인하세요. 잘못된 입력은 87로 종료하며 콘솔에서 Ctrl+C로 취소할 수 있습니다.

```powershell
$urls = @('https://example.org/', 'https://example.com/')
.\goodbyedpi-control.exe --probe-batch @urls
$review = .\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -TemporarySeconds 300 -Json | ConvertFrom-Json
.\manage.ps1 -Action ComparePolicy -SettingsDirectory PATH -TemporarySeconds 300 -Targets $urls -ExpectedGeneration $review.ActiveGeneration -ExpectedReview $review.ReviewToken -Json | Set-Content -Encoding UTF8 comparison.json
```

비교에는 관리자 PowerShell과 실행 중인 v2.4 이상 관리형 서비스, 실시간 변경이 가능한 정책이 필요합니다. PATH를 설정 폴더로 바꾸고 미리보기를 검토한 다음 진행하세요. 임시 적용 전후에 같은 주소로 각각 GET 요청을 보내므로 반복 조회해도 안전한 대상만 지정하세요. 보고서에는 URL, 주소, 경로, 프로필 이름, 프로세스 ID가 포함되지 않습니다. 명령줄과 셸 기록에는 주소가 남을 수 있으니 비밀값을 넣지 마세요.

기본 기대 응답은 HTTP 2xx입니다. 전체에 `-ExpectedStatus 204`를 적용하거나 `-ExpectedStatus 204,403`처럼 입력 순서대로 지정할 수 있습니다. 응답 변화만으로 원인을 단정할 수 없습니다. 마지막 명령에서 `-Json`과 출력 파이프를 빼면 결과 요약과 유지·연장·복귀 명령을 볼 수 있습니다. 검사 중 서비스나 정책 세대가 바뀌면 비교가 무효화됩니다. 자동으로 확정하지 않으며 적용 후 취소하거나 검사에 실패해도 복귀 기한이 유지됩니다.

### 관리형 정책 (`policy.ini`)

`-SettingsDirectory PATH`로 `policy.ini`와 상대 경로 `.txt` 목록이 들어 있는 정책 디렉터리를 지정하고, `goodbyedpi-control.exe --preview-policy-json PATH\policy.ini`로 오프라인 검증을 수행하세요.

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

- 아웃바운드 TCP 페이로드는 `priority` 값이 가장 낮은 규칙부터 일치시킵니다(`inherit`, `pass`, 또는 `http-host-case`). 일치하는 규칙이 없는 트래픽은 `unmatched`를 따릅니다.
- 라이브 활성화로 정책 전용 업데이트를 미리 보고 적용할 수 있습니다(`preset`, `observe-tls`, 캡처 필터가 변경되지 않으면 서비스 재시작 불필요).

```powershell
.\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -Json
.\manage.ps1 -Action ActivatePolicy -SettingsDirectory PATH -ExpectedReview TOKEN -ExpectedGeneration GENERATION
```

실시간 변경은 기존 연결을 포함해 다음 정책 평가부터 적용됩니다. 이미 처리된 패킷은 소급 변경되지 않습니다. 강제로 재시작하려면 -Restart를 사용하세요. v2.1 관리자로 PreviewUpdate와 Update를 실행하세요. 기존 v2 정책의 복사본을 변환하고 유효 설정과 규칙 순서를 대조한 뒤 실행 중인 서비스를 재시작합니다. Rollback은 이전 빌드와 원본 정책을 복원합니다. 가져온 프로필은 변경 시 재시작이 필요합니다.

### 임시 정책과 적용 완료 확인 (v2.1)

실행 중인 v2.1 이상 관리형 서비스에서 트레이의 **Try policy for 5 minutes**를 선택하거나 CLI로 10~86,400초를 지정하세요. 실시간으로 교체할 수 있는 정책만 지원합니다. 적용 시간을 바꾸면 다시 검토해야 합니다.

```powershell
$review = .\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -TemporarySeconds 300 -Json | ConvertFrom-Json
$trial = .\manage.ps1 -Action ActivatePolicy -SettingsDirectory PATH -TemporarySeconds 300 -ExpectedReview $review.ReviewToken -ExpectedGeneration $review.ActiveGeneration -WaitForConvergence -Json | ConvertFrom-Json
```

결과를 확인한 뒤 만료 전에 **Keep temporary policy**를 선택하거나 `.\manage.ps1 -Action ConfirmPolicy -ExpectedGeneration $trial.AppliedGeneration`을 실행하면 정책이 유지됩니다. 즉시 복귀하려면 `Rollback`을 사용하세요. 확정 또는 복귀 전에는 다른 배포가 제한됩니다. 서비스는 재시작해도 UTC 만료 시각을 유지하고, 만료 후 관리 잠금을 확보하면 새 세대 번호로 이전 정책을 복원합니다. 서비스가 꺼진 동안 만료되면 다음 시작 시 복원합니다.

`ActivatePolicy`와 같은 빌드 내 정책 `Rollback`에 `-WaitForConvergence`를 추가하면 실행 중인 엔진이 설정된 세대를 적용할 때까지 기다립니다. 임시 적용은 항상 기다립니다. JSON 결과의 `Converged`, `ExpiresAtUnixMs` 또는 컨트롤러 상태의 `policy.state`, `policy.converged`, `policy.expires_at_unix_ms`로 확인하세요. 적용 완료는 로컬 엔진 기준이며 실제 접속 여부는 별도로 확인해야 합니다.

#### 임시 정책 시간 연장 (v2.2)

트레이에서 **Extend trial by 5 minutes**를 선택하거나 최근 임시 적용 결과를 사용하세요. 기존 UTC 만료 시각에 시간을 더하며 서비스 프로세스, 정책 세대, 복귀 대상은 유지됩니다. 연장 후 남은 시간은 최대 24시간입니다. 같은 요청을 다시 보내면 이전 만료 시각이 일치하지 않아 `stale_expiry`로 거부됩니다. 다시 연장하려면 최신 세대와 만료 시각을 확인하세요.

```powershell
$trial = .\manage.ps1 -Action ExtendPolicy -ExpectedGeneration $trial.AppliedGeneration -ExpectedExpiryMs $trial.ExpiresAtUnixMs -TemporarySeconds 300 -Json | ConvertFrom-Json
```

서비스는 레지스트리 변경 알림과 임시 정책의 만료 시각을 기준으로 설정을 확인합니다. 유휴 상태에서는 5초마다 재확인하며 알림을 사용할 수 없을 때는 250ms 간격으로 확인합니다.

#### 배포 이력과 지정 복원 (v2.3)

관리자 PowerShell에서 실행하세요. 예시의 42는 History에 표시된 과거 세대 번호로 바꾸세요. 복원 시 선택한 빌드와 정책을 현재 배포와 비교한 뒤 새 세대를 발급합니다. 빌드가 바뀌면 서비스가 재시작될 수 있습니다. 이력은 복구용 스냅샷을 포함하므로 실제 적용 횟수와 다를 수 있습니다.

```powershell
.\manage.ps1 -Action History -Json
$review = .\manage.ps1 -Action PreviewRestore -Generation 42 -Json | ConvertFrom-Json
# 복원 전 $review 확인
.\manage.ps1 -Action Restore -Generation 42 -ExpectedGeneration $review.ActiveGeneration -ExpectedReview $review.ReviewToken -Json

$plan = .\manage.ps1 -Action PreviewPrune -KeepLast 10 -KeepGeneration 42 -Json | ConvertFrom-Json
# 삭제 전 $plan의 세대 및 파일 목록 확인
.\manage.ps1 -Action Prune -KeepLast 10 -KeepGeneration 42 -ExpectedReview $plan.ReviewToken -Json
```

정리는 수동 실행하며 삭제 후에는 되돌릴 수 없습니다. 미리보기 토큰이 일치해야 실행됩니다. 기본적으로 최근 10개를 보존하고 현재 배포와 직전 복귀 대상, 등록된 WinDivert 드라이버의 빌드, 보존된 스냅샷이 참조하는 파일을 보호합니다. 추가로 남길 세대는 매번 미리보기와 정리 양쪽에 `-KeepGeneration 42,53`처럼 지정하세요. 임시 정책이나 복구 대기 중인 변경을 먼저 처리해야 복원과 정리를 할 수 있습니다. 프로필 전용 구버전 설치는 지원하지 않습니다.

개발용 스크립트는 `packaging/management`에 분리되어 있으며 배포 시 해시 계산과 서명 전에 `manage.ps1` 하나로 합칩니다.

v1.4.0부터 네이티브 정책 미리보기에 `reload_contract.comparison_key`가 포함됩니다.
관리 스크립트와 엔진은 프리셋, TLS 관찰 설정, 캡처 필터를 같은 기준으로 비교합니다.
실행 중인 구형 엔진이 비교 키를 제공하지 않으면 서비스를 재시작해 정책을 적용합니다.

`goodbyedpi-control.exe --explain-policy-json PATH\policy.ini http "Example.test.:443"`를
실행하면 선택된 규칙과 우선순위, 또는 일치하는 규칙이 없을 때의 동작을 확인할 수 있습니다.
TLS 서버 이름을 확인하려면 `tls`를 사용하고, 호스트 이름을 알 수 없는 경우를 확인하려면
마지막 인수를 생략하세요. 가져온 프로필의 `inherit`는 해당 프로필의 기존 설정을 따릅니다.
번들된 WinDivert DLL로 설정을 검증하며 드라이버는 로드하지 않습니다.

`Install`, `Update`, `ActivatePolicy`, `Rollback`, `Recover`에 `-Json`을 추가하면
작업 결과를 받을 수 있습니다. `RequestedGeneration`, `ConfiguredGeneration`,
`AppliedGeneration`은 확인 가능한 경우 10진 문자열로 기록됩니다. 서비스가 중지됐거나
실행 상태를 검증할 수 없으면 `AppliedGeneration`은 null입니다.
`Result`와 `Code`는 성공 여부와 사유를, `Recovery`는 복구 상태를 나타냅니다.
실패 시에도 JSON을 출력하며 프로세스 종료 코드는 0이 아닙니다.

v1.6.0부터 라이브 전환 결과를 기록한 서비스는 `--status --json`의
`policy_activation.metrics`에 준비 시간과 잠금 대기·점유 시간를 표시합니다.
시간은 마이크로초 단위입니다. schema 3에서 policy.active_generation은 실행 중인 엔진을 확인할 수 없으면 null입니다.

### 수동 서비스 등록

관리자 권한 명령 프롬프트에서 실행하세요(먼저 `--check-config`로 플래그를 검증하세요).

```batch
sc.exe create GoodbyeDPI binPath= "\"C:\Tools\GoodbyeDPI\goodbyedpi.exe\" -9" start= demand
sc.exe start GoodbyeDPI
sc.exe query GoodbyeDPI
```

중지 및 삭제는 `sc.exe stop GoodbyeDPI` 후 `sc.exe delete GoodbyeDPI`를 실행합니다.

## 동작 방식

- **수동 DPI**: IP ID가 `0x0000` / `0x0001`인 위조 HTTP `302` 리디렉션과 TCP `RST` 패킷을 드롭합니다.
- **능동 DPI**: TCP 분할(첫 번째 패킷 및 지속 HTTP 연결), `Host` 헤더 대소문자/공백 변형(`-a`는 요청 라인에 공백을 추가하며 엄격한 [RFC 9112 §3](https://www.rfc-editor.org/rfc/rfc9112.html#section-3) 서버에서 거부될 수 있음), 그리고 위조 HTTP/HTTPS 패킷(TTL, 잘못된 체크섬, 과거 TCP 시퀀스/ACK)을 사용합니다.
- 패킷 캡처 및 재주입은 Windows 필터링 플랫폼(WFP)의 [WinDivert](https://github.com/basil00/Divert)를 통해 동작합니다.

## 소스에서 빌드 및 테스트

C17, **GNU Make**, [MinGW-w64 GCC](https://mingw-w64.org) 및 Python 3이 필요합니다.

```sh
# 1. 검증된 WinDivert 헤더/바이너리 준비
python3 tools/release.py prepare .windivert

# 2. 실행 파일 빌드 (x64 <-> x86 전환 전 `make -C src clean` 실행)
make -C src CPREFIX=x86_64-w64-mingw32- BIT64=1 WINDIVERTHEADERS="$PWD/.windivert/WinDivert-2.2.0-D/include"
make -C src CPREFIX=i686-w64-mingw32- WINDIVERTHEADERS="$PWD/.windivert/WinDivert-2.2.0-D/include"

# 3. 포터블 ZIP + SHA-256 + .build.json 패키징
python3 tools/release.py package .windivert src/goodbyedpi.exe x64 dist
```

- **호스트 파서/트래커 테스트**: `make -C src core-test`
- **Windows 스텁 회귀 테스트 스위트**: `default test-exe`를 빌드하고 바이너리 옆에 맞는 `WinDivert.dll`을 둔 뒤 `python tests/smoke.py src/goodbyedpi-test.exe --control src/goodbyedpi-control.exe`를 실행합니다.
- **일회용 VM 릴리스 및 라이브 정책 게이트**: `.\tests\verify-release.ps1 -PreviousPackage ... -CurrentPackage ... -Architecture x64 -SourceCommit ...`, `tests/live-service.ps1`, `tests/live-policy.ps1`, `tests/live-reload.ps1`.
- **벤치마크**: `packet-benchmark`를 빌드하고 `tests/compare-packet-benchmark.py` 또는 `tests/compare-driver-tcp.ps1`을 사용합니다.
- **일반 릴리스**: `src/version.h`와 일치하는 태그에서 **Verify and publish a GoodbyeDPI release**를 실행하세요. x64·x86 ZIP을 별도 Windows VM에서 최신 공개 릴리스와 비교하고, 검증한 ZIP과 `.verification.json`에 출처 증명을 붙입니다. 보고서에는 Windows 빌드와 OS 아키텍처, 패키지 아키텍처, 비교 대상 ZIP의 해시, 서비스 시작·중지, 업데이트·롤백, IPv4·IPv6 루프백 HTTP 검사 결과가 담깁니다. `publish`를 선택하면 검증된 파일과 체크섬, 빌드 메타데이터를 함께 게시합니다.
- 일반 릴리스 ZIP 또는 검증 보고서의 출처를 확인하려면 다음 명령의 `TAG`를 실제 릴리스 태그로 바꾸세요.
  ```sh
  gh attestation verify FILE -R 0disoft/GoodbyeDPI --signer-workflow 0disoft/GoodbyeDPI/.github/workflows/release.yml --source-ref refs/tags/TAG --deny-self-hosted-runners
  ```
- **Authenticode 서명 릴리스**: `src/version.h`와 일치하는 태그에서 **Sign and verify a GoodbyeDPI release** 워크플로를 실행하거나 다음 명령으로 서명된 다운로드를 검증하세요.
  ```sh
  gh attestation verify ZIP -R 0disoft/GoodbyeDPI --signer-workflow 0disoft/GoodbyeDPI/.github/workflows/signed-release.yml --source-ref refs/tags/TAG --deny-self-hosted-runners
  ```

### 정책 성능 측정 (v2.6)

규칙이 4개 이상인 네이티브 정책은 첫 규칙을 바로 확인하고, 도메인 접미사 색인으로 나머지 후보를 좁힙니다. 색인 버킷에는 정책별로 최대 256KiB를 사용합니다. 기존 검사기가 우선순위와 제외 목록을 다시 확인합니다. 규칙이 적거나 메모리를 할당할 수 없으면 순차 검색을 사용합니다. 적용 완료는 정책 평가 기준입니다. 전환 전에 평가한 패킷은 전환 후에 송신이 끝날 수 있습니다.

```powershell
python tests/compare-policy-benchmark.py .\candidate\goodbyedpi-benchmark.exe --baseline .\baseline\goodbyedpi-benchmark.exe --repeats 7 --require-targets
```

두 버전의 같은 아키텍처로 패킷 벤치마크를 빌드하세요. 검색 시간 중앙값과 패킷 CPU 시간, 프로세스 전용 메모리, 전환 지연 p95를 비교하며 출력 서명이 다르면 실패합니다. `--baseline`을 생략하면 동일 빌드의 순차 검색과 비교합니다. CI에서는 `--require-scaling`으로 32개 규칙의 마지막 일치와 불일치 비용을 비교합니다. 절대 목표는 다른 부하가 적은 환경에서 확인하세요. 실제 서비스 비교는 일회용 VM에서 두 빌드에 각각 `tests/measure-live-reload.ps1`을 `-RuleCount 32 -SwitchCount 20`으로 실행한 뒤 비교 명령에 `--live before.json after.json`을 추가하세요.

## 알려진 문제

- **Intel/Qualcomm Killer NIC**: Killer Control Center에서 `Advanced Stream Detect`를 비활성화하세요([자세히 보기](https://github.com/ValdikSS/GoodbyeDPI/issues/541#issuecomment-2296038239)).
- **QUIK 트레이딩 소프트웨어**: GoodbyeDPI보다 먼저 QUIK을 실행하세요([자세히 보기](https://github.com/ValdikSS/GoodbyeDPI/issues/677#issuecomment-2390595606)).
- ~~분할된 ClientHello 패킷을 처리하지 못하는 일부 SSL/TLS 스택 ([#4](https://github.com/ValdikSS/GoodbyeDPI/issues/4), [#64](https://github.com/ValdikSS/GoodbyeDPI/issues/64))~~ — v0.1.7에서 수정됨.
- ~~ESET 안티바이러스와 WinDivert 간 비호환성 ([#91](https://github.com/ValdikSS/GoodbyeDPI/issues/91))~~.

## 유사 프로젝트 및 크레딧

- 유사 도구: [zapret](https://github.com/bol-van/zapret) · [Green Tunnel](https://github.com/SadeghHayeri/GreenTunnel) · [DPI Tunnel (CLI](https://github.com/nomoresat/DPITunnel-cli) / [Android)](https://github.com/nomoresat/DPITunnel-android) · [PowerTunnel (Desktop](https://github.com/krlvm/PowerTunnel) / [Android)](https://github.com/krlvm/PowerTunnel-Android) · [SpoofDPI](https://github.com/xvzc/SpoofDPI) / [SpoofDPI-Platform](https://github.com/r3pr3ss10n/SpoofDPI-Platform) · [GhosTCP](https://github.com/macronut/ghostcp) · [ByeDPI](https://github.com/hufrea/byedpi) / [ByeDPIAndroid](https://github.com/dovecoteescapee/ByeDPIAndroid/) / [ByeByeDPI](https://github.com/romanvht/ByeByeDPI/) · [youtubeUnblock](https://github.com/Waujito/youtubeUnblock/)
- 크레딧: [WinDivert](https://github.com/basil00/Divert)를 만든 @basil00, 그리고 [BlockCheck](https://github.com/ValdikSS/blockcheck) 기여자 여러분.
