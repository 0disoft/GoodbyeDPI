# GoodbyeDPI

[English](README.md) | [한국어](README.ko.md) | [Español](README.es.md) | [中文](README.zh.md) | [Français](README.fr.md) | **हिन्दी**

> [ValdikSS/GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) का अनौपचारिक फ़ोर्क।

Deep Packet Inspection (DPI) को बायपास करने के लिए Windows उपयोगिता—जो पैसिव DPI (HTTP रीडायरेक्ट / इंजेक्ट किए गए TCP रीसेट) और सक्रिय इनलाइन DPI दोनों को संभालती है।

यह Windows x64 और x86 बिल्ड प्रदान करता है। पैकेट इंजन चलाने या Windows सेवा प्रबंधित करने के लिए एडमिनिस्ट्रेटर विशेषाधिकार और Windows PowerShell 5.1 आवश्यक हैं (Windows 7/8/8.1 के साथ संगतता सत्यापित नहीं है)।

## त्वरित शुरुआत

1. [नवीनतम रिलीज़](https://github.com/0disoft/GoodbyeDPI/releases/latest) से अपने आर्किटेक्चर के लिए ZIP और उसकी `.zip.sha256` फ़ाइल डाउनलोड करें।
2. चेकसम सत्यापित करें और सभी फ़ाइलों को एक फ़ोल्डर में निकालें (`WinDivert` DLL और ड्राइवर फ़ाइलों को निष्पादन योग्य फ़ाइलों के पास ही रखें):
   ```powershell
   Get-FileHash -Algorithm SHA256 PATH_TO_ZIP
   ```
3. `goodbyedpi-control.exe` चलाएँ:
   - नए पोर्टेबल बंडल में **Setup** अपने आप खुलता है। अपनी प्रोफ़ाइल जांचने के लिए **Check settings** का उपयोग करें या पोर्टेबल इंजन शुरू करने के लिए **Run once** चुनें (`Filters active. GoodbyeDPI is running.`; रोकने के लिए कंसोल विंडो में `Ctrl+C` दबाएँ)।
   - **Choose profile** में **TCP compatibility** (`default`, QUIC ब्लॉकिंग वाला `-9` प्रीसेट) और **Keep HTTP/3** (`keep-http3`, जो QUIC को सक्षम रखता है) विकल्प मिलते हैं।
   - आप सिस्टम ट्रे से या `goodbyedpi-control.exe --setup` चलाकर किसी भी समय Setup को फिर से खोल सकते हैं (स्क्रिप्ट के लिए `--setup --json` / `--setup-run`)।

> [!NOTE]
> `v1.3.0` रिलीज़ में बिना हस्ताक्षर वाली निष्पादन योग्य फ़ाइलें हैं। बिना हस्ताक्षर वाले पैकेज के लिए सेवा इंस्टॉल करने हेतु `.\manage.ps1 -Action Install -AllowUnsigned` चलाएँ ([Windows सेवा और ट्रे](#windows-सेवा-और-ट्रे) देखें); हस्ताक्षरित पैकेज के लिए Setup में **Install service** का उपयोग करें।

आप एलिवेटेड टर्मिनल से `start.cmd` और `goodbyedpi.exe` को सीधे भी चला सकते हैं। डिफ़ॉल्ट रूप से, जब तक आप कोई DNS रीडायरेक्शन फ़्लैग नहीं देते, DNS सेटिंग्स में कोई बदलाव नहीं किया जाता है।

## CLI उपयोग और विकल्प

ड्राइवर को खोले बिना प्रभावी सेटिंग्स की पुष्टि या निरीक्षण करें:

```sh
goodbyedpi.exe --version
goodbyedpi.exe --check-config -9
goodbyedpi.exe --preview-config -9 --keep-quic
goodbyedpi.exe --preview-config-json -9 --keep-quic
```

सबसे पहले `--check-config`, `--preview-config`, या `--preview-config-json` रखें, और उसके बाद वे विकल्प लिखें जिनका मूल्यांकन करना है। `goodbyedpi-control.exe` बिना एडमिन अधिकारों के `--preview-config` और `--preview-config-json` का समर्थन करता है।

### समर्थित तर्क

आपके बिल्ड द्वारा पहचाने जाने वाले विकल्प देखने के लिए `goodbyedpi.exe --help` चलाएँ:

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

## स्थानीय प्रोफ़ाइल (`profiles.ini`)

विकल्प सेट और डोमेन सूचियों का पुन: उपयोग करने के लिए `version = 1` प्रोफ़ाइल फ़ाइल बनाएँ:

```ini
version = 1

[profile default]
arg = -8
include = domains.txt
exclude = exceptions.txt

[profile legacy]
arg = -4
```

प्रोफ़ाइल सत्यापित करें या चलाएँ:

```sh
goodbyedpi.exe --check-config --config profiles.ini --profile default
goodbyedpi.exe --config profiles.ini --profile default
```

- प्रोफ़ाइल तर्कों का मूल्यांकन CLI फ़्लैग से पहले किया जाता है (उदाहरण के लिए, `-9` के बाद `--keep-quic` देने से QUIC ब्लॉकिंग अक्षम हो जाती है)।
- डोमेन फ़ाइलें (`include`, `exclude`, या `--blacklist`) प्रति पंक्ति एक ASCII डोमेन लेती हैं (`#` टिप्पणियाँ और UTF-8 BOM समर्थित हैं), सबडोमेन सहित केस-इंसेंसिटिव मिलान करती हैं, और बहिष्करण (`exclude`) को प्राथमिकता देती हैं।
- डोमेन नियम तब लागू होते हैं जब पैकेट में पठनीय HTTP `Host` या TLS ClientHello SNI मौजूद हो। Encrypted ClientHello (ECH, [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html)) SNI-आधारित नियमों से होस्टनाम को छिपा देता है।
- `--observe-tls` कंसोल निकास आउटपुट और प्रबंधित `--status --json` / `--diagnose --json` स्नैपशॉट (`engine.tls_observation`) में सीमित ClientHello टेलीमेट्री (केवल गणना, अधिकतम 64 फ़्लो / 5 सेकंड) जोड़ता है।

## Windows सेवा और ट्रे

### सेवा इंस्टॉल और प्रबंधित करना (`manage.ps1`)

निकाली गई और चेकसम-सत्यापित निर्देशिका के भीतर एलिवेटेड Windows PowerShell 5.1 सत्र से चलाएँ:

```powershell
# हस्ताक्षरित रिलीज़:
.\manage.ps1 -Action Install

# बिना हस्ताक्षरित रिलीज़ (जैसे, v1.3.0):
.\manage.ps1 -Action Install -AllowUnsigned
```

- **अपग्रेड और प्रकाशक पिनिंग**: हस्ताक्षरित बिल्ड डिफ़ॉल्ट रूप से उसी प्रकाशक के अपडेट की ही अनुमति देते हैं; साइनिंग प्रमाणपत्र पिन करने या बदलने के लिए `-ExpectedPublisher THUMBPRINT` का उपयोग करें, या बिना हस्ताक्षर वाले इंस्टॉलेशन को अपडेट करते समय `-AllowUnsigned` जोड़ें।
- **0.x से माइग्रेशन**: पुराने INI प्रोफ़ाइल को प्रबंधित `imported-profile` संशोधन में कॉपी करने के लिए `.\manage.ps1 -Action PreviewUpdate -Json` (हस्ताक्षर रहित होने पर `-AllowUnsigned` जोड़ें) चलाएँ।
- **रिकवरी, रोलबैक और हटाना**:
  - `.\manage.ps1 -Action Recover -Json` — किसी भी बाधित सेवा परिवर्तन की जांच और समाधान करता है (`none`, `restored`, `committed`)।
  - `.\manage.ps1 -Action Rollback` — पिछले बिल्ड और नीति को पुनर्स्थापित करता है।
  - `.\manage.ps1 -Action Uninstall` — Windows सेवा पंजीकरण हटाता है (फ़ाइलें `Program Files\GoodbyeDPI` में बनी रहती हैं)।

### कंट्रोलर डायग्नोस्टिक्स और कनेक्शन जांच

ट्रे खोलने के लिए `goodbyedpi-control.exe` चलाएँ, या कमांड लाइन से स्थिति और कनेक्टिविटी देखें:

| कमांड | उद्देश्य |
| --- | --- |
| `goodbyedpi-control.exe --status [--json]` | सेवा स्थिति, सक्रिय `policy_generation`, ड्राइवर तैयारी, पैकेट काउंटर (प्रबंधित v1.x पर schema 2; पुराने प्रारूप के लिए `--json-v1`) |
| `goodbyedpi-control.exe --diagnose [--json]` | एलिवेशन, आर्किटेक्चर, बंडल की गई फ़ाइलें, BFE, WinDivert, और प्रबंधित सेवा तैयारी (एलिवेशन आवश्यक नहीं) |
| `goodbyedpi-control.exe --probe URL [--json]` | TCP पर सीधी WinHTTP जांच जो DNS/TCP/TLS/HTTP चरण दिखाती है (HTTP प्रतिक्रिया पर निकास कोड `0`, विफलता पर `1`, अमान्य तर्कों पर `87`) |
| `goodbyedpi-control.exe --compat-report URL` | गुमनाम स्थानीय संगतता JSON सहेजता है (URL, पते, पथ और प्रोफ़ाइल नाम हटा दिए जाते हैं) |

### प्रबंधित नीतियाँ (`policy.ini`)

`-SettingsDirectory PATH` के माध्यम से `policy.ini` और सापेक्ष `.txt` सूचियों वाली नीति निर्देशिका प्रदान करें, और इसे `goodbyedpi-control.exe --preview-policy-json PATH\policy.ini` से ऑफ़लाइन सत्यापित करें:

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

- आउटबाउंड TCP पेलोड सबसे कम `priority` वाले नियम से पहले मेल खाते हैं (`inherit`, `pass`, या `http-host-case`); बिना मिलान वाला ट्रैफ़िक `unmatched` का उपयोग करता है।
- लाइव सक्रियण के साथ केवल-नीति अपडेट का पूर्वावलोकन करें और लागू करें (अधिकतम 16,384 ट्रैक किए गए कनेक्शन और 4 नीति स्लॉट; यदि `preset`, `observe-tls` और कैप्चर फ़िल्टर अपरिवर्तित हैं तो सेवा पुनरारंभ की आवश्यकता नहीं):

```powershell
.\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -Json
.\manage.ps1 -Action ActivatePolicy -SettingsDirectory PATH -ExpectedReview TOKEN -ExpectedGeneration GENERATION
```

यदि सभी नीति स्लॉट सक्रिय कनेक्शनों से भरे हैं तो सेवा पुनरारंभ बाध्य करने के लिए `-Restart` जोड़ें। `--status --json` परिणाम को `policy_activation` के अंतर्गत रिपोर्ट करता है।

### मैन्युअल सेवा पंजीकरण

एलिवेटेड कमांड प्रॉम्प्ट से चलाएँ (पहले `--check-config` से फ़्लैग सत्यापित करें):

```batch
sc.exe create GoodbyeDPI binPath= "\"C:\Tools\GoodbyeDPI\goodbyedpi.exe\" -9" start= demand
sc.exe start GoodbyeDPI
sc.exe query GoodbyeDPI
```

रोकने और हटाने के लिए `sc.exe stop GoodbyeDPI` और उसके बाद `sc.exe delete GoodbyeDPI` चलाएँ।

## यह कैसे काम करता है

- **पैसिव DPI**: IP ID `0x0000` / `0x0001` वाले इंजेक्ट किए गए HTTP `302` रीडायरेक्ट और TCP `RST` पैकेट को ड्रॉप करता है।
- **सक्रिय DPI**: TCP फ़्रैगमेंटेशन (पहला पैकेट और पर्सिस्टेंट HTTP), `Host` हेडर केस/स्पेसिंग बदलाव (`-a` अनुरोध पंक्ति में एक स्पेस जोड़ता है, जिसे सख्त [RFC 9112 §3](https://www.rfc-editor.org/rfc/rfc9112.html#section-3) सर्वर अस्वीकार कर सकते हैं), और नकली HTTP/HTTPS पैकेट (TTL, गलत चेकसम, या पिछला TCP सीक्वेंस/ACK) का उपयोग करता है।
- पैकेट कैप्चर और री-इंजेक्शन Windows Filtering Platform पर [WinDivert](https://github.com/basil00/Divert) के माध्यम से चलते हैं।

## स्रोत से बिल्ड और परीक्षण करना

C17, **GNU Make**, [MinGW-w64 GCC](https://mingw-w64.org), और Python 3 आवश्यक हैं।

```sh
# 1. सत्यापित WinDivert हेडर/बाइनरी तैयार करें
python3 tools/release.py prepare .windivert

# 2. निष्पादन योग्य फ़ाइलें बिल्ड करें (x64 <-> x86 बदलने से पहले `make -C src clean` चलाएँ)
make -C src CPREFIX=x86_64-w64-mingw32- BIT64=1 WINDIVERTHEADERS="$PWD/.windivert/WinDivert-2.2.0-D/include"
make -C src CPREFIX=i686-w64-mingw32- WINDIVERTHEADERS="$PWD/.windivert/WinDivert-2.2.0-D/include"

# 3. पोर्टेबल ZIP + SHA-256 + .build.json पैकेज करें
python3 tools/release.py package .windivert src/goodbyedpi.exe x64 dist
```

- **होस्ट पार्सर/ट्रैकर परीक्षण**: `make -C src core-test`
- **Windows स्टब्ड रिग्रेशन सूट**: `default test-exe` बिल्ड करें, बाइनरी के पास संबंधित `WinDivert.dll` रखें, और `python tests/smoke.py src/goodbyedpi-test.exe --control src/goodbyedpi-control.exe` चलाएँ।
- **डिस्पोज़ेबल VM रिलीज़ और लाइव नीति गेट्स**: `.\tests\verify-release.ps1 -PreviousPackage ... -CurrentPackage ... -Architecture x64 -SourceCommit ...`, `tests/live-service.ps1`, `tests/live-policy.ps1`, और `tests/live-reload.ps1`।
- **बेंचमार्क**: `packet-benchmark` बिल्ड करें और `tests/compare-packet-benchmark.py` या `tests/compare-driver-tcp.ps1` का उपयोग करें।
- **हस्ताक्षरित रिलीज़**: `src/version.h` से मेल खाने वाले टैग से **Sign and verify a GoodbyeDPI release** ट्रिगर करें, या हस्ताक्षरित डाउनलोड को इसके माध्यम से सत्यापित करें:
  ```sh
  gh attestation verify ZIP -R 0disoft/GoodbyeDPI --signer-workflow 0disoft/GoodbyeDPI/.github/workflows/signed-release.yml --source-ref refs/tags/TAG --deny-self-hosted-runners
  ```

## ज्ञात समस्याएँ

- **Intel/Qualcomm Killer NIC**: Killer Control Center में `Advanced Stream Detect` को अक्षम करें ([विवरण](https://github.com/ValdikSS/GoodbyeDPI/issues/541#issuecomment-2296038239))।
- **QUIK ट्रेडिंग सॉफ़्टवेयर**: GoodbyeDPI से पहले QUIK शुरू करें ([विवरण](https://github.com/ValdikSS/GoodbyeDPI/issues/677#issuecomment-2390595606))।
- ~~कुछ SSL/TLS स्टैक खंडित ClientHello पैकेट संसाधित करने में असमर्थ थे ([#4](https://github.com/ValdikSS/GoodbyeDPI/issues/4), [#64](https://github.com/ValdikSS/GoodbyeDPI/issues/64))~~ — v0.1.7 में ठीक किया गया।
- ~~WinDivert के साथ ESET एंटीवायरस की असंगतता ([#91](https://github.com/ValdikSS/GoodbyeDPI/issues/91))~~।

## समान प्रोजेक्ट और श्रेय

- समान टूल: [zapret](https://github.com/bol-van/zapret) · [Green Tunnel](https://github.com/SadeghHayeri/GreenTunnel) · [DPI Tunnel (CLI](https://github.com/nomoresat/DPITunnel-cli) / [Android)](https://github.com/nomoresat/DPITunnel-android) · [PowerTunnel (Desktop](https://github.com/krlvm/PowerTunnel) / [Android)](https://github.com/krlvm/PowerTunnel-Android) · [SpoofDPI](https://github.com/xvzc/SpoofDPI) / [SpoofDPI-Platform](https://github.com/r3pr3ss10n/SpoofDPI-Platform) · [GhosTCP](https://github.com/macronut/ghostcp) · [ByeDPI](https://github.com/hufrea/byedpi) / [ByeDPIAndroid](https://github.com/dovecoteescapee/ByeDPIAndroid/) / [ByeByeDPI](https://github.com/romanvht/ByeByeDPI/) · [youtubeUnblock](https://github.com/Waujito/youtubeUnblock/)
- श्रेय: [WinDivert](https://github.com/basil00/Divert) के लिए @basil00, और [BlockCheck](https://github.com/ValdikSS/blockcheck) के योगदानकर्ता।
