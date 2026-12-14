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
> जब तक Authenticode-हस्ताक्षरित रिलीज़ वर्कफ़्लो से न बनाया गया हो, सामान्य रिलीज़ में बिना हस्ताक्षर वाली निष्पादन योग्य फ़ाइलें आती हैं। बिना हस्ताक्षर वाले पैकेज के लिए सेवा इंस्टॉल करने हेतु `.\manage.ps1 -Action Install -AllowUnsigned` चलाएँ ([Windows सेवा और ट्रे](#windows-सेवा-और-ट्रे) देखें); हस्ताक्षरित पैकेज के लिए Setup में **Install service** का उपयोग करें।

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

# बिना हस्ताक्षरित रिलीज़:
.\manage.ps1 -Action Install -AllowUnsigned
```

- **अपग्रेड और प्रकाशक पिनिंग**: हस्ताक्षरित बिल्ड डिफ़ॉल्ट रूप से उसी प्रकाशक के अपडेट की ही अनुमति देते हैं; साइनिंग प्रमाणपत्र पिन करने या बदलने के लिए `-ExpectedPublisher THUMBPRINT` का उपयोग करें, या बिना हस्ताक्षर वाले इंस्टॉलेशन को अपडेट करते समय `-AllowUnsigned` जोड़ें।
- **0.x से माइग्रेशन**: पुराने INI प्रोफ़ाइल को प्रबंधित `imported-profile` संशोधन में कॉपी करने के लिए `.\manage.ps1 -Action PreviewUpdate -Json` (हस्ताक्षर रहित होने पर `-AllowUnsigned` जोड़ें) चलाएँ।
- **रिकवरी, रोलबैक और हटाना**:
  - `.\manage.ps1 -Action Recover -Json` — किसी भी बाधित सेवा परिवर्तन की जांच और समाधान करता है (`none`, `restored`, `committed`)।
  - `.\manage.ps1 -Action PreviewRollback -Json` — पिछला बिल्ड और नीति दिखाता है तथा बताता है कि उन्हें पुनर्स्थापित करने से प्रबंधित v3 सेवा पुनरारंभ होगी या नहीं।
  - `.\manage.ps1 -Action Rollback` — पिछले बिल्ड और नीति को पुनर्स्थापित करता है।
  - `.\manage.ps1 -Action Uninstall` — Windows सेवा पंजीकरण हटाता है (फ़ाइलें `Program Files\GoodbyeDPI` में बनी रहती हैं)।

### कंट्रोलर डायग्नोस्टिक्स और कनेक्शन जांच

ट्रे खोलने के लिए `goodbyedpi-control.exe` चलाएँ। इंस्टॉल की गई v1.5.0 या नई सेवा के लिए, **Review and apply policy…** चुनें और वह फ़ोल्डर चुनें जिसमें `policy.ini` और उसकी डोमेन सूचियाँ हैं। पिछले बिल्ड और नीति की जांच के लिए **Review rollback…** चुनें। व्यवस्थापक स्वीकृति के बाद, समीक्षा में बदलाव और यह दिखाया जाता है कि सेवा पुनरारंभ होगी या नहीं। पुष्टि के बाद प्रबंधक समीक्षित फ़ाइलों और सक्रिय पीढ़ी की पुनः जांच करता है। परिणाम संवाद में इंजन द्वारा स्वीकार की गई पीढ़ी और कोई भी रिकवरी परिणाम दिखता है।

स्वचालन के लिए, `PreviewPolicy -Json` से `-ExpectedGeneration` और `-ExpectedReview` को `ActivatePolicy` में, या `PreviewRollback -Json` से `Rollback` में पास करें। यदि सेवा या समीक्षित फ़ाइलें बदल गई हों तो फिर से समीक्षा करें।

कंट्रोलर कमांड-लाइन स्थिति और कनेक्टिविटी जांच भी प्रदान करता है।

| कमांड | उद्देश्य |
| --- | --- |
| `goodbyedpi-control.exe --status [--json]` | सेवा स्थिति, सक्रिय `policy_generation`, ड्राइवर तैयारी, पैकेट काउंटर (प्रबंधित v2.x पर schema 3; पुराने प्रारूप के लिए `--json-v1`) |
| `goodbyedpi-control.exe --diagnose [--json]` | एलिवेशन, आर्किटेक्चर, बंडल की गई फ़ाइलें, BFE, WinDivert, और प्रबंधित सेवा तैयारी (एलिवेशन आवश्यक नहीं) |
| `goodbyedpi-control.exe --probe URL [--json]` | TCP पर सीधी WinHTTP जांच जो DNS/TCP/TLS/HTTP चरण दिखाती है (HTTP प्रतिक्रिया पर निकास कोड `0`, विफलता पर `1`, अमान्य तर्कों पर `87`) |
| `goodbyedpi-control.exe --compat-report URL` | गुमनाम स्थानीय संगतता JSON सहेजता है (URL, पते, पथ और प्रोफ़ाइल नाम हटा दिए जाते हैं) |

ट्रे में **Check connection…** खोलें और नीति बदलने से पहले व बाद में एक ही URL की जांच करें। परिणाम सेवा की WinDivert तैयारी, पिछली नीति सक्रियण स्थिति, और प्रत्येक जांच की शुरुआत व अंत में कॉन्फ़िगर की गई व लागू की गई पीढ़ियाँ दिखाते हैं। यदि जांच के दौरान सेवा प्रक्रिया या पीढ़ी बदल जाए, या चल रही सेवा की पहचान की पुष्टि न हो सके, तो तुलना नहीं की जा सकती।

**Save comparison** में URL शामिल रहता है ताकि आप फ़ाइल को फिर से खोलने के बाद उसी लक्ष्य का परीक्षण जारी रख सकें। **Open comparison** कोई नेटवर्क अनुरोध नहीं करता। दोनों परिणामों और उनकी तुलना स्थिति वाले संपादित (redacted) JSON के लिए **Export report** का उपयोग करें; इसमें URL, पते, पथ, प्रोफ़ाइल नाम और प्रक्रिया पहचानकर्ता हटा दिए जाते हैं।

### कंट्रोल सेंटर और चयनात्मक बैकअप (v2.13)

**Overview** इस विंडो के लिए डिप्लॉयमेंट स्थिति, ट्रायल नियंत्रण, कनेक्शन जांच, नेटवर्क और हाल की गतिविधि दिखाता है। Closed का अर्थ है कि कोई संवाद या प्रक्रिया समाप्त हो गई; परिणाम के लिए रसीद और वर्तमान स्थिति देखें। नेविगेट करते समय **Policy editor** ड्राफ़्ट को सुरक्षित रखता है। **Tools and recovery** में इतिहास, रोलबैक, बैकअप, अपडेट और मरम्मत शामिल हैं।

प्रबंधित v2.13+ इंस्टॉलेशन के साथ **Policy backups and restore** चुनें या व्यवस्थापक के रूप में `.\manage.ps1 Backups` चलाएँ। कुल 16 MiB तक 1–32 नेटिव v3 पीढ़ियाँ चुनें। फ़ाइल को निजी रखें; इसमें बाइनरी, बाइंडिंग ID या रजिस्ट्री डेटा के बिना सामान्यीकृत नीतियाँ और संदर्भित डोमेन सूचियाँ होती हैं। पुनर्स्थापित करने के लिए एक पीढ़ी चुनें और वर्तमान नीति से बदलावों की समीक्षा करें। मौजूदा एकल बंडल बिना पीढ़ी बताए भी काम करते रहते हैं।

```powershell
.\manage.ps1 History
.\manage.ps1 ExportBundle -BackupGeneration 3,5 -BundlePath .\backup.json
$plan = .\manage.ps1 PreviewImport -BundlePath .\backup.json -Generation 3
$plan | ConvertTo-Json -Depth 12
```

उदाहरण की संख्याओं को History से प्राप्त पीढ़ियों से बदलें। समीक्षा के बाद `.\manage.ps1 ImportBundle -BundlePath .\backup.json -Generation 3 -ExpectedGeneration $plan.ActiveGeneration -ExpectedReview $plan.ReviewToken` से लागू करें। प्रबंधक चयनित पीढ़ी, सामग्री और वर्तमान डिप्लॉयमेंट की फिर से जांच करता है। पुनर्स्थापना इंस्टॉल किए गए बिल्ड का उपयोग करके एक नया डिप्लॉयमेंट बनाती है; कोई अन्य स्नैपशॉट आयात नहीं किया जाता।

`packaging/release-checks.json` में संस्करणित आवश्यकताएँ प्रबंधक में बंडल की जाती हैं। `optional_checks` के वैकल्पिक परिणाम अनिवार्य जांच का स्थान नहीं ले सकते। अपडेट संवाद GitHub Latest, SHA-256, Authenticode और उद्गम (provenance) को अलग दिखाता है। यह GitHub सत्यापनों (attestations) को स्वचालित रूप से सत्यापित नहीं करता। प्रमाणित GitHub CLI का उपयोग करके स्रोत ट्री से प्रकाशित ZIP को सत्यापित करने के लिए वास्तविक संग्रह पथ और स्वतंत्र रूप से जांचे गए पूर्ण टैग कमिट के साथ `python tools/release.py verify-origin ARCHIVE.zip v2.13.0 COMMIT_SHA` चलाएँ। हस्ताक्षरित वर्कफ़्लो के लिए `--workflow signed-release` जोड़ें। सत्यापन न होने या त्रुटि आने पर मूल अपुष्ट रहता है।

### कंट्रोल सेंटर और नियम संपादक (v2.5)

ट्रे मेनू में **Control center** चुनें या `goodbyedpi-control.exe --dashboard` चलाएँ। सेवा की तैयारी जांचें, सेवा शुरू या बंद करें, Setup खोलें या कनेक्शन जांच चलाएँ। **Deployment history** इंस्टॉल किया गया v2.5+ प्रबंधक खोलता है। सहेजी गई पीढ़ी चुनें और स्वीकार करने से पहले पुनर्स्थापना की समीक्षा करें।

**New** एक स्थानीय ड्राफ़्ट शुरू करता है। **Open policy** एक नेटिव v3 फ़ाइल और उसकी डोमेन सूचियाँ पढ़ता है। आयातित प्रोफ़ाइल अब भी मौजूदा प्रोफ़ाइल टूल का उपयोग करते हैं। नियम जोड़ें या संपादित करें, प्रति पंक्ति एक डोमेन दर्ज करें और प्राथमिकता बदलने के लिए **Move up** या **Move down** का उपयोग करें। प्रत्येक नियम के भीतर बहिष्करण की जीत होती है। चेतावनी कभी नियम को नहीं हटाती; ओवरलैप जानबूझकर हो सकता है। किसी छिपे (shadowed) नियम के पास पहले के नियमों के बाद कोई शेष मिलान नहीं बचता।

**Save copy** एक नया फ़ोल्डर नाम पूछता है। यह सामान्यीकृत सूचियाँ लिखता है और उत्पन्न नीति को मान्य करता है। टिप्पणियाँ, मूल सूची फ़ाइलनाम और डुप्लिकेट वर्तनी संरक्षित नहीं की जातीं। मौजूदा निर्देशिकाओं को कभी ओवरराइट नहीं किया जाता। **Try for 5 minutes** या **Review and apply** चुनने से पहले संपादन सहेजें। सक्रियण इंस्टॉल किए गए सेवा प्रबंधक का उपयोग करता है और इसके लिए व्यवस्थापक अनुमोदन आवश्यक है। पुष्टि न होने पर ट्रायल वापस हो जाता है।

ऑफ़लाइन कंट्रोलर कमांड (बिना ड्राइवर सक्रियण):

```powershell
.\goodbyedpi-control.exe --analyze-policy-json .\source\policy.ini
.\goodbyedpi-control.exe --copy-policy .\source\policy.ini .\new-folder
```

### इंस्टॉलेशन डायग्नोस्टिक्स और प्रबंधन JSON (v2.9)

किसी विश्वसनीय, पूरी तरह से निकाले गए v2.9+ पैकेज से **Control center → Diagnose** खोलें। व्यवस्थापक अधिकार देने से पहले प्रदर्शित स्क्रिप्ट पथ की जांच करें। यह प्रवेश बिंदु तब भी काम करता है जब इंस्टॉल सेवा पंजीकरण या इंजन गायब हो। निरीक्षण इंस्टॉलेशन फ़ाइलें बनाए बिना, इंजन शुरू किए बिना या रिकवरी लागू किए बिना सेवा, डिप्लॉयमेंट और फ़ाइल जानकारी पढ़ता है। मिलान वाले मूल पैकेज का उपयोग करके क्षतिग्रस्त इंस्टॉलेशन की मरम्मत के लिए अलग समीक्षा और अनुमोदन आवश्यक है।

```powershell
$r = .\manage.ps1 Diagnose -JsonV2 | ConvertFrom-Json
$r.data.State
$r.data.Files
$r.next_action
```

सफल निरीक्षण `damaged`, `registration_missing`, `not_installed`, `stopped` या `running` रिपोर्ट कर सकता है। `running` स्थिति सेवा और पैकेज फ़ाइलों का वर्णन करती है; नेटवर्क व्यवहार जांचने के लिए कनेक्शन जांच का उपयोग करें। लंबित डिप्लॉयमेंट `Recover` की अनुशंसा करता है। मरम्मत का अनुरोध करने से पहले किसी भी अस्थायी नीति को समाप्त करें। निरीक्षण विफलता या व्यस्त लॉक बदलाव को अधिकृत नहीं करता।

मौजूदा `-Json` आउटपुट अपरिवर्तित रहता है। गैर-इंटरैक्टिव क्रियाओं के लिए, `schema_version`, `action`, `result`, `code`, `stage`, `retryable`, `next_action`, `message` और `data` वाला एक एनवेलप प्राप्त करने हेतु केवल `-JsonV2` का उपयोग करें। संचालन रसीदें और पूर्वावलोकन विवरण `data` में नेस्ट होते हैं। प्रक्रिया स्वचालन के लिए, stdout को stderr से अलग पढ़ें और निकास कोड जांचें। अस्वीकृत समीक्षा के लिए नया पूर्वावलोकन और अनुमोदन आवश्यक है। केवल `retryable` के सत्य होने पर कभी भी राइट को दोबारा न चलाएँ। PowerShell स्टार्टअप, एलिवेशन और पैरामीटर बाइंडिंग त्रुटियाँ प्रबंधक द्वारा JSON उत्सर्जित करने से पहले होती हैं।

### अपडेट और इंस्टॉलेशन मरम्मत (v2.8)

**Control center → Tools and recovery → Update and repair** खोलें या एलिवेटेड PowerShell विंडो से `.\manage.ps1 Maintenance` चलाएँ। **Check for updates** `0disoft/GoodbyeDPI` से नवीनतम स्थिर रिलीज़ पढ़ता है। डाउनलोड करने से पहले नोट्स पढ़ें। प्रबंधक ZIP चेकसम, उपलब्ध होने पर GitHub एसेट डाइजेस्ट, बिल्ड पहचान, आर्किटेक्चर, मेनिफेस्ट और फ़ाइल हैश की जांच करता है। प्रकाशित सत्यापन रिपोर्ट ZIP से मेल खानी चाहिए। GitHub Latest, Authenticode प्रकाशक और रिपोर्ट किए गए सेवा परीक्षण अलग संकेत हैं। बिना हस्ताक्षर वाले पैकेजों को उम्मीदवार सत्यापन द्वारा कोड चलाने से पहले स्पष्ट अनुमति की आवश्यकता होती है। हस्ताक्षरित इंस्टॉलेशन बिना हस्ताक्षर वाले पैकेज पर स्विच नहीं हो सकता।

इंस्टॉलेशन की पुष्टि करने से पहले नीति संगतता और पुनरारंभ आवश्यकता की समीक्षा करें। चल रही सेवा को तैयारी की सूचना देनी चाहिए या प्रबंधक रिकवरी का प्रयास करता है। रुकी हुई सेवा रुकी रहती है। अपडेट किए गए संशोधन से कंट्रोलर को बंद करके फिर से खोलें। स्वचालित पोलिंग के लिए `CheckUpdate -Json` का उपयोग करें; यह कभी पैकेज डाउनलोड नहीं करता या इंस्टॉलेशन शुरू नहीं करता। डिफ़ॉल्ट रूप से कोई बैकग्राउंड टाइमर नहीं होता।

**Diagnose and repair** इंस्टॉल फ़ाइलों की तुलना स्थानीय मेनिफेस्ट से करता है और v3 सेवा पंजीकरण जांचता है। यदि डैशबोर्ड उपलब्ध नहीं है, तो व्यवस्थापक के रूप में विश्वसनीय मूल निकाले गए पैकेज का उपयोग करें।

```powershell
.\manage.ps1 CheckUpdate -Json
$plan = .\manage.ps1 PreviewRepair -Json | ConvertFrom-Json
$plan | ConvertTo-Json -Depth 6
```

योजना की समीक्षा करने के बाद, बिल्कुल मूल पैकेज प्रदान करें। प्रभावित फ़ाइलों को पकड़े हुए ऐप्स बंद करें और यदि आवश्यक हो तो सेवा रोकें।

```powershell
.\manage.ps1 Repair -PackageDirectory .\original -ExpectedReview $plan.ReviewToken -Json
```

मरम्मत केवल अनुपस्थित या बदले गए मेनिफेस्ट सदस्यों को पुनर्स्थापित करती है और गायब सेवा को रुकी हुई, मैन्युअल स्थिति में फिर से बना सकती है। प्रत्येक फ़ाइल प्रतिस्थापन परमाणु (atomic) होता है। यदि बाधित हो जाए, तो शेष फ़ाइलों को पूरा करने के लिए फिर से पूर्वावलोकन करें। नीति फ़ाइलें, नेटवर्क बाइंडिंग और इतिहास सुरक्षित रहते हैं। अनुपस्थित मेनिफेस्ट, परस्पर विरोधी सेवा कमांड या असंगत सक्रियण इतिहास के लिए मैन्युअल जांच आवश्यक है। बाधित डिप्लॉयमेंट के लिए `Recover` का उपयोग करें।

v2.8 से शुरू होकर, `.verification.json` स्कीमा 2 में ट्रायल विस्तार, इतिहास पुनर्स्थापना, नेटवर्क बाइंडिंग, सेटिंग्स स्थानांतरण और मरम्मत सहित 15 जांच दर्ज होती हैं। पुरानी रिपोर्ट स्कीमा 1 का उपयोग करती हैं। बिल्ड मेटाडेटा स्कीमा 1 पर रहता है।

### नेटवर्क निगरानी और पोर्टेबल सेटिंग्स (v2.10)

GoodbyeDPI ट्रे मेनू से **Networks** चुनें और इंस्टॉल किए गए प्रबंधक को स्वीकृत करें। सूची कनेक्टेड Windows प्रोफ़ाइल और ऑफ़लाइन बाइंडिंग, उनके नीति लेबल, स्विचिंग मोड और इस सत्र का सबसे हालिया परिणाम दिखाती है। ID देखने के लिए होवर करें। एक कनेक्टेड प्रोफ़ाइल चुनें, वैकल्पिक लेबल दर्ज करें और वर्तमान नेटिव v3 स्नैपशॉट सहेजने के लिए **Bind active policy** पर क्लिक करें। **Unbind** ऑफ़लाइन भी काम करता है। मिलान स्थानीय प्रोफ़ाइल ID का उपयोग करता है, तब भी जब डिस्प्ले नाम समान हों।

**Keep monitoring when closed** डिफ़ॉल्ट रूप से बंद रहता है। यह विकल्प सक्षम होने पर, विंडो बंद होने के बाद भी एलिवेटेड मॉनिटर सक्रिय रहता है। इसे ट्रे से फिर से खोलें। **Stop monitoring** या ट्रे से बाहर निकलने पर सत्र समाप्त हो जाता है। स्टैंडअलोन डैशबोर्ड या `./manage.ps1 WatchNetwork` केवल तब तक निगरानी करता है जब तक उसकी विंडो खुली हो। कोई स्टार्टअप कार्य इंस्टॉल नहीं किया जाता।

मॉनिटर पते, उपलब्धता और पावर परिवर्तनों को सुनता है और हर मिनट फिर से जांचता है। यह स्विच पर विचार करने से पहले पाँच स्थिर सेकंड प्रतीक्षा करता है। डिफ़ॉल्ट व्यवहार एक सुझाव है। ऑप्ट-इन करने के लिए बाइंड करने से पहले **Allow automatic live switching** चुनें। स्वचालित स्विचिंग के लिए एक कनेक्टेड प्रोफ़ाइल, अपरिवर्तित डिप्लॉयमेंट और लाइव-संगत नीति आवश्यक है। अस्थायी नीति विज़िट को ब्लॉक करती है। मैन्युअल परिवर्तन अगली विज़िट तक बना रहता है। कई नेटवर्क के साथ स्विच करने के लिए, एक चुनें और प्रस्तावित परिवर्तन की मैन्युअल समीक्षा करें। सेवा नीति पूरी मशीन पर लागू होती है।

स्क्रिप्ट के लिए `Networks -Json` का उपयोग करें, फिर `BindNetwork -NetworkId <id> -NetworkAlias Home -PolicyLabel Primary` (वैकल्पिक `-Automatic`)। `$p` में सहेजे गए प्रस्ताव के लिए `ApplyNetwork -NetworkId $p.NetworkId -ExpectedReview $p.Review.ReviewToken` कॉल करने से पहले `CheckNetwork -NetworkId <id> -Json` चलाकर लौटाए गए प्रस्ताव की समीक्षा करें। इसे हटाने के लिए `UnbindNetwork -NetworkId <id>` का उपयोग करें। लेबल मशीन बाइंडिंग के साथ सहेजे जाते हैं और निर्यात किए गए बंडलों से बाहर रखे जाते हैं।

निर्यात एक नई JSON फ़ाइल (स्कीमा 1, अधिकतम 16 MiB) बनाता है जिसमें सामान्यीकृत नीति फ़ाइलें और डोमेन सूचियाँ होती हैं। नेटवर्क ID, बाइंडिंग और बाइनरी मशीन पर ही रहते हैं। SHA-256 जांच अलग-अलग फ़ाइलों में बदलाव का पता लगाती हैं लेकिन प्रेषक को प्रमाणित नहीं कर सकतीं।

```powershell
.\manage.ps1 ExportBundle -BundlePath .\home.json
$r = .\manage.ps1 PreviewImport -BundlePath .\home.json -Json | ConvertFrom-Json
$r | ConvertTo-Json -Depth 12
```

लागू करने से पहले नीति, फ़ाइल हैश और पुनरारंभ आवश्यकता की समीक्षा करें। बदली हुई पीढ़ी या समीक्षा के लिए नए पूर्वावलोकन की आवश्यकता होती है।

```powershell
.\manage.ps1 ImportBundle -BundlePath .\home.json -ExpectedGeneration $r.ActiveGeneration -ExpectedReview $r.ReviewToken
```

वेरिएंट में सूचियों और क्रमबद्ध नियमों का पुन: उपयोग करने के लिए, इसे `recipe.json` के रूप में सहेजें। एक वेरिएंट `preset`, `unmatched` या `observe-tls` को ओवरराइड कर सकता है। BuildPolicy बंडल किए गए कंट्रोलर के साथ चयनित नियमों (256 तक) को मान्य करता है और एक स्वतंत्र v3 निर्देशिका लिखता है। संपादनों को शामिल करने के लिए नई निर्देशिका में फिर से बिल्ड करें।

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

### बड़ी नीतियाँ (v2.12)

नेटिव v3 नीतियाँ, संपादक और रेसिपी 256 तक क्रमबद्ध नियम स्वीकार करते हैं। मौजूदा बाइट सीमा के भीतर बंडल में `policy.ini` और 512 तक सामान्यीकृत सूची फ़ाइलें हो सकती हैं। 32 से अधिक नियम लागू करने से पहले सेवा और कंट्रोलर को अपग्रेड करें। v2.11 पर डाउनग्रेड करने से पहले अधिकतम 32 नियमों वाला एक स्नैपशॉट रखें और उसे पुनर्स्थापित करें।

संपादक बैकग्राउंड में टकराव की जांच करता है। संपादन के बाद यह पहले बदले गए स्थान से पहले के परिणाम बनाए रखता है। टकराव की समीक्षा करने से पहले **Analyzing rules...** समाप्त होने की प्रतीक्षा करें। इंजन में, नियम 33–256 प्रत्येक इंडेक्स बकेट में अतिरिक्त 32-बिट शब्दों का उपयोग करते हैं। संयुक्त बकेट बजट 256 KiB ही रहता है।

उम्मीदवार के अनुक्रमिक संदर्भ के साथ 33, 64, 128 और 256 नियमों की तुलना करने के लिए `tests/compare-policy-benchmark.py` के साथ `--large` का उपयोग करें। पिछले बिल्ड के साथ, `--require-targets` नौ पुराने लुकअप मामलों में 5% रिग्रेशन सीमा के विरुद्ध माध्यिका प्रतिशत परिवर्तन की भी जांच करता है। डिस्पोज़ेबल VM में पैकेज निर्देशिका, लोड-टेस्ट निष्पादन योग्य और `-RuleCount 256 -SwitchCount 100` के साथ `tests/measure-live-reload.ps1` चलाकर प्रति स्विच प्रक्रिया के निजी बाइट्स और चौथे स्विच के बाद की वृद्धि रिकॉर्ड करें। छोटे रन दीर्घकालिक मेमोरी स्थिरता स्थापित नहीं कर सकते।

### ड्राफ़्ट समझाएं और दोहराई गई जांच की तुलना करें (v2.11)

सहेजी न गई नीति को ऑफ़लाइन जांचने के लिए संपादक में **Explain...** का उपयोग करें। सहेजी गई नीति के लिए `goodbyedpi-control.exe --trace-policy-json PATH\policy.ini tls example.org` चलाएँ। चरण दिखाते हैं कि नियम क्यों छोड़े गए और पहले मिलान पर रुक जाते हैं। क्वेरी कोई कनेक्शन नहीं बनाती।

एलिवेटेड PowerShell में, नीचे बताए अनुसार उम्मीदवार का पूर्वावलोकन करें। केवल दोहराए जाने योग्य GET लक्ष्यों का उपयोग करें। पाँच नमूने एक अस्थायी स्विच में प्रति लक्ष्य दस अनुरोध करते हैं।

```powershell
.\manage.ps1 -Action ComparePolicy -SettingsDirectory .\candidate -TemporarySeconds 300 -Targets 'https://example.com/' -ExpectedStatus 200 -Samples 5 -Json | Set-Content .\comparison.json -Encoding UTF8
.\manage.ps1 -Action SupportReport -ReportPath .\support.json -IncludeRuntime -ComparisonPath .\comparison.json -Json
```

एक नमूना स्कीमा 1 रखता है। 2–9 नमूनों के साथ, स्कीमा 2 विफलताओं सहित सभी प्रयासों में प्रत्येक पक्ष की मिलान दर, माध्यिका और निकटतम-रैंक p95 रिपोर्ट करता है। इस आकार में p95 अधिकतम मान होता है। प्रति पक्ष कम से कम तीन नमूनों के साथ, दो पूर्ण दरें अपरिवर्तित होती हैं और कम से कम 50 प्रतिशत अंकों का अंतर सुधार या गिरावट दर्शाता है। अन्य परिणाम अनिर्णायक हैं। यह ह्यूरिस्टिक कारण-कार्य संबंध स्थापित नहीं कर सकता। पता या कनेक्टेड प्रोफ़ाइल में पहचाने गए बदलाव तुलना को अमान्य कर देते हैं। सक्रियण के बाद Ctrl+C दबाने पर ट्रायल समाप्ति समय लागू रहता है।

SupportReport इंस्टॉलेशन सारांश के साथ एक नई स्थानीय फ़ाइल बनाता है। स्वतंत्र रूप से रनटाइम मेट्रिक्स, सहेजा गया बैच या तुलना (`-ComparisonPath`), या प्रबंधन रसीद (`-ReceiptPath`) चुनें। यह URL, पथ या मुक्त-प्रारूप संदेशों की प्रतिलिपि बनाए बिना फ़ील्ड चुनता है। साझा करने से पहले फ़ाइल की समीक्षा करें; कुछ भी अपलोड नहीं किया जाता।

### बहु-लक्ष्य जांच और ट्रायल तुलना (v2.4)

`--probe-batch` 1–12 स्पष्ट HTTP(S) URL स्वीकार करता है। यह तीन समवर्ती जांच और दस-सेकंड अनुरोध समयसीमा के साथ सीधे WinHTTP GET अनुरोध करने से पहले पूरी सूची को मान्य करता है। रीडायरेक्ट का पालन नहीं किया जाता। पूर्ण बैच इनपुट क्रम में JSON और विफल लक्ष्यों के लिए भी निकास कोड 0 लौटाता है। प्रत्येक परिणाम और स्पष्टीकरण की जांच करें। अमान्य इनपुट 87 लौटाता है। कंसोल में रद्द करने के लिए Ctrl+C दबाएँ।

```powershell
$urls = @('https://example.org/', 'https://example.com/')
.\goodbyedpi-control.exe --probe-batch @urls
$review = .\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -TemporarySeconds 300 -Json | ConvertFrom-Json
.\manage.ps1 -Action ComparePolicy -SettingsDirectory PATH -TemporarySeconds 300 -Targets $urls -ExpectedGeneration $review.ActiveGeneration -ExpectedReview $review.ReviewToken -Json | Set-Content -Encoding UTF8 comparison.json
```

तुलना के लिए, चल रही प्रबंधित v2.4+ सेवा और लाइव-संगत नीति वाले एलिवेटेड PowerShell सत्र का उपयोग करें। जारी रखने से पहले पूर्वावलोकन की जांच करें। अस्थायी सक्रियण से पहले और बाद में प्रत्येक URL की जांच की जाती है। केवल सुरक्षित, दोहराए जाने योग्य GET लक्ष्यों का उपयोग करें। रिपोर्ट URL, पते, पथ, प्रोफ़ाइल नाम और प्रक्रिया ID को छोड़ देती है। कमांड लाइन और शेल इतिहास में अभी भी URL हो सकते हैं, इसलिए गोपनीय जानकारी न डालें।

डिफ़ॉल्ट रूप से मिलान का अर्थ HTTP 2xx है। सभी लक्ष्यों के लिए `-ExpectedStatus 204` या इनपुट क्रम में `-ExpectedStatus 204,403` का उपयोग करें। परिवर्तन देखी गई प्रतिक्रियाओं को दर्शाते हैं, उनके कारण को नहीं। सारांश और ट्रायल को रखने, बढ़ाने या वापस लेने के कमांड देखने के लिए `-Json` और आउटपुट पाइप हटा दें। जांच के दौरान सेवा या पीढ़ी में बदलाव तुलना को अमान्य कर देता है। सक्रियण के बाद रद्दीकरण या विफलता मूल समाप्ति समय को लागू रखती है। प्रबंधक कभी भी ट्रायल की स्वतः पुष्टि नहीं करता।

### प्रबंधित नीतियाँ (`policy.ini`)

`-SettingsDirectory PATH` के माध्यम से `policy.ini` और सापेक्ष `.txt` सूचियों वाली नीति निर्देशिका प्रदान करें, और इसे `goodbyedpi-control.exe --preview-policy-json PATH\policy.ini` से ऑफ़लाइन सत्यापित करें:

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

- आउटबाउंड TCP पेलोड सबसे कम `priority` वाले नियम से पहले मेल खाते हैं (`inherit`, `pass`, या `http-host-case`); बिना मिलान वाला ट्रैफ़िक `unmatched` का उपयोग करता है।
- लाइव सक्रियण के साथ केवल-नीति अपडेट का पूर्वावलोकन करें और लागू करें (यदि `preset`, `observe-tls` और कैप्चर फ़िल्टर अपरिवर्तित हैं तो सेवा पुनरारंभ की आवश्यकता नहीं):

```powershell
.\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -Json
.\manage.ps1 -Action ActivatePolicy -SettingsDirectory PATH -ExpectedReview TOKEN -ExpectedGeneration GENERATION
```

लाइव बदलाव अगली नीति जाँच से लागू होते हैं, मौजूदा कनेक्शन पर भी। यह पहले से संसाधित पैकेटों को नहीं बदल सकता। पुनरारंभ बाध्य करने के लिए `-Restart` का उपयोग करें। PreviewUpdate और Update के लिए v2.1 प्रबंधक का उपयोग करें। यह इंस्टॉल की गई v2 नीति की एक प्रति परिवर्तित करता है, प्रभावी सेटिंग्स और क्रमबद्ध नियमों की तुलना करता है, और चल रही सेवा को पुनरारंभ करता है। Rollback पिछले बिल्ड और मूल नीति को पुनर्स्थापित करता है। आयातित प्रोफ़ाइल को अभी भी पुनरारंभ की आवश्यकता होती है।

### अस्थायी नीतियाँ और अभिसरण (v2.1)

चल रही प्रबंधित v2.1+ सेवा पर, ट्रे में **Try policy for 5 minutes** चुनें या लाइव-संगत नीति के लिए 10–86400 सेकंड निर्दिष्ट करें। समीक्षा टोकन अवधि को बांधता है। ट्रायल के दौरान पुनरारंभ की आवश्यकता वाली सेटिंग्स बदलना असमर्थित है।

```powershell
$review = .\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -TemporarySeconds 300 -Json | ConvertFrom-Json
$trial = .\manage.ps1 -Action ActivatePolicy -SettingsDirectory PATH -TemporarySeconds 300 -ExpectedReview $review.ReviewToken -ExpectedGeneration $review.ActiveGeneration -WaitForConvergence -Json | ConvertFrom-Json
```

परिणाम जांचने के बाद, समाप्ति से पहले **Keep temporary policy** चुनें या `.\manage.ps1 -Action ConfirmPolicy -ExpectedGeneration $trial.AppliedGeneration` चलाएँ। ट्रायल को समय से पहले समाप्त करने के लिए `Rollback` का उपयोग करें। अन्य डिप्लॉयमेंट को पुष्टि या पुनर्स्थापना की प्रतीक्षा करनी होगी। सेवा पुनरारंभ के बाद भी UTC समयसीमा बनाए रखती है और प्रबंधन लॉक उपलब्ध होने पर एक नई पीढ़ी के तहत पिछली नीति पुनर्स्थापित करती है, जिसमें बंद रहने के दौरान समयसीमा बीत जाने पर स्टार्टअप के समय भी शामिल है।

सक्रियण या उसी-बिल्ड नीति रोलबैक पर `-WaitForConvergence` चल रहे इंजन द्वारा कॉन्फ़िगर की गई पीढ़ी को स्वीकार करने की प्रतीक्षा करता है। अस्थायी सक्रियण हमेशा प्रतीक्षा करता है। JSON रसीद में `Converged` और `ExpiresAtUnixMs` या कंट्रोलर स्थिति में `policy.state`, `policy.converged` और `policy.expires_at_unix_ms` देखें। अभिसरण केवल स्थानीय सक्रियण की पुष्टि करता है; कनेक्टिविटी की जांच अलग से करें।

#### सक्रिय ट्रायल बढ़ाएं (v2.2)

ट्रे में **Extend trial by 5 minutes** चुनें या नवीनतम ट्रायल रसीद का उपयोग करें। सेवा पुनरारंभ किए बिना, नई पीढ़ी प्रकाशित किए बिना या रोलबैक लक्ष्य बदले बिना मौजूदा UTC समयसीमा में समय जोड़ती है। 24 घंटे से अधिक शेष नहीं रह सकते। प्रबंधक पुरानी समयसीमा (`stale_expiry`) वाले दोहराए गए अनुरोध को अस्वीकार करता है। फिर से प्रयास करने से पहले कंट्रोलर स्थिति से पीढ़ी और समाप्ति समय ताज़ा करें।

```powershell
$trial = .\manage.ps1 -Action ExtendPolicy -ExpectedGeneration $trial.AppliedGeneration -ExpectedExpiryMs $trial.ExpiresAtUnixMs -TemporarySeconds 300 -Json | ConvertFrom-Json
```

सेवा डिप्लॉयमेंट रजिस्ट्री कुंजी पर नज़र रखती है और ट्रायल समयसीमा के लिए जांच शेड्यूल करती है। यह निष्क्रिय रहने पर कम से कम हर पाँच सेकंड में फिर से जांचती है और सूचनाएँ उपलब्ध न होने पर 250 ms पोलिंग पर वापस आती है।

#### डिप्लॉयमेंट स्नैपशॉट (v2.3)

एलिवेटेड PowerShell सत्र का उपयोग करें। 42 को History की किसी पुरानी पीढ़ी से बदलें। पुनर्स्थापना सक्रिय डिप्लॉयमेंट के साथ चयनित बिल्ड और नीति की तुलना करती है, फिर एक नई पीढ़ी प्रकाशित करती है। बिल्ड बदलने से सेवा पुनरारंभ हो सकती है। History रिकवरी स्नैपशॉट सहित सहेजे गए स्नैपशॉट सूचीबद्ध करता है, और सफल सक्रियण का ऑडिट लॉग नहीं है।

```powershell
.\manage.ps1 -Action History -Json
$review = .\manage.ps1 -Action PreviewRestore -Generation 42 -Json | ConvertFrom-Json
# पुनर्स्थापित करने से पहले $review की जांच करें
.\manage.ps1 -Action Restore -Generation 42 -ExpectedGeneration $review.ActiveGeneration -ExpectedReview $review.ReviewToken -Json

$plan = .\manage.ps1 -Action PreviewPrune -KeepLast 10 -KeepGeneration 42 -Json | ConvertFrom-Json
# स्नैपशॉट और असंदर्भित फ़ाइलें हटाने से पहले $plan की जांच करें
.\manage.ps1 -Action Prune -KeepLast 10 -KeepGeneration 42 -ExpectedReview $plan.ReviewToken -Json
```

सफ़ाई मैन्युअल और अपरिवर्तनीय है। इसके लिए मिलान वाला पूर्वावलोकन टोकन आवश्यक है, यह डिफ़ॉल्ट रूप से दस नवीनतम स्नैपशॉट रखता है, और सक्रिय डिप्लॉयमेंट, उसके रोलबैक लक्ष्य, पंजीकृत WinDivert ड्राइवरों को होस्ट करने वाले संशोधनों और रखे गए स्नैपशॉट द्वारा संदर्भित फ़ाइलों की सुरक्षा करता है। प्रत्येक पूर्वावलोकन और सफ़ाई पर किसी भी अतिरिक्त पिन (`-KeepGeneration 42,53`) को दोहराएँ। पुनर्स्थापित या प्रून करने से पहले ट्रायल समाप्त करें या लंबित परिवर्तन पुनर्प्राप्त करें। पुराने केवल-प्रोफ़ाइल इंस्टॉल इतिहास का समर्थन नहीं करते।

विकास `packaging/management` में निजी स्क्रिप्ट का उपयोग करता है। पैकेजिंग हैश और साइन करने से पहले उन्हें एक `manage.ps1` में इनलाइन करती है।

v1.4.0 में, नेटिव नीति पूर्वावलोकन में `reload_contract.comparison_key` शामिल है। प्रबंधक और चल रहा इंजन एक ही प्रीसेट, TLS ऑब्जर्वर सेटिंग और संकलित कैप्चर फ़िल्टर की तुलना करते हैं। जिस चल रहे इंजन के पूर्वावलोकन में तुलना कुंजी नहीं होती वह सेवा पुनरारंभ के माध्यम से नीति परिवर्तन लागू करता है।

यह देखने के लिए कि कौन सा नियम किसी होस्ट से मेल खाता है, `goodbyedpi-control.exe --explain-policy-json PATH\policy.ini http "Example.test.:443"` चलाएँ। सर्वर नाम के साथ `tls` का उपयोग करें, या अनुपलब्ध होस्टनाम के लिए डिफ़ॉल्ट जांचने हेतु होस्ट को छोड़ दें। JSON चयनित नियम और प्राथमिकता, या बेमेल नीति मोड की रिपोर्ट करता है। आयातित प्रोफ़ाइल के लिए, `inherit` प्रोफ़ाइल की मौजूदा सेटिंग्स को सौंपता है। कमांड सत्यापन के लिए बंडल किए गए WinDivert DLL का उपयोग करता है और ड्राइवर को लोड किए बिना ऑफ़लाइन चलता है।

संस्करणित संचालन परिणाम के लिए `Install`, `Update`, `ActivatePolicy`, `Rollback` या `Recover` के साथ `-Json` का उपयोग करें। ज्ञात होने पर `RequestedGeneration`, `ConfiguredGeneration` और `AppliedGeneration` दशमलव स्ट्रिंग होते हैं। रुकी हुई या असत्यापित सेवा के लिए, `AppliedGeneration` null होता है। `Result` `applied`, `configured` (सेवा रुकी रहती है), `recovered`, `no_change` या `failed` रिपोर्ट करता है। `Code` `ok` या `stale_review`, `stale_generation`, `policy_load_failed`, `restart_required` या `activation_timeout` जैसा स्थिर कारण बताता है। `Recovery` `none`, `restored`, `committed` या `failed` रिपोर्ट करता है। अस्वीकृत सक्रियण रिकवरी के बाद एक अलग लागू पीढ़ी की रिपोर्ट कर सकता है। विफलताओं में शून्येतर प्रक्रिया निकास कोड और stderr पर पठनीय त्रुटि बनी रहती है।

v1.6.0 से, जब चल रहा इंजन लाइव सक्रियण की रिपोर्ट करता है तब `goodbyedpi-control.exe --status --json` में `policy_activation.metrics` शामिल होता है। समय माइक्रोसेकंड में होते हैं। `processing_us` तब शुरू होता है जब वर्कर अनुरोध देखता है, फिर तैयारी, लॉक प्रतीक्षा और लॉक के तहत कार्य को कवर करता है। स्कीमा 3 `policy.configured_generation` और `policy.active_generation` को अलग-अलग रिपोर्ट करता है। चल रहे इंजन के सत्यापित होने तक बाद वाला null रहता है। स्लॉट और ट्रैकर मेट्रिक्स हटा दिए गए।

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
- **नीति मिलान**: कैश मिस पर 1, 8 और 32 नियमों के साथ पहला मिलान, अंतिम मिलान और मिस की तुलना करने के लिए `goodbyedpi-benchmark.exe policy-lookup reference` और `goodbyedpi-benchmark.exe policy-lookup current` चलाएँ।
- **लोड के तहत नीति रीलोड**: `service-load-test` बिल्ड करें और उसी आर्किटेक्चर के लिए निकाले गए बिना हस्ताक्षरित बिल्ड वाले एलिवेटेड डिस्पोज़ेबल VM में `tests/measure-live-reload.ps1 -PackageDirectory PATH -LoadTestEngine PATH\goodbyedpi-load-test.exe` चलाएँ। फ़िक्सचर लूपबैक पोर्ट 17616 पर TCP कैप्चर करता है और स्थापित तथा नए कनेक्शनों पर चार क्रमिक परिवर्तनों के दौरान IPv4 और IPv6 स्ट्रीम सक्रिय रखता है। रिपोर्ट में सत्यापित एक्सचेंज, वर्कर समय और एंड-टू-एंड प्रबंधन समय शामिल होते हैं।
- **सामान्य रिलीज़**: `src/version.h` से मेल खाने वाले टैग पर **Verify and publish a GoodbyeDPI release** चलाएँ। यह नवीनतम प्रकाशित रिलीज़ के विरुद्ध अलग-अलग Windows VM पर x64 और x86 ZIP का परीक्षण करता है और सटीक ZIP तथा `.verification.json` रिपोर्ट को प्रमाणित (attest) करता है। रिपोर्ट Windows बिल्ड और OS आर्किटेक्चर, पैकेज आर्किटेक्चर, बेसलाइन ZIP डाइजेस्ट और सेवा प्रारंभ/रोक, अपग्रेड/रोलबैक तथा IPv4/IPv6 लूपबैक HTTP जैसी जांच दर्ज करती हैं। `publish` चुनने पर ये फ़ाइलें चेकसम और बिल्ड मेटाडेटा के साथ प्रकाशित भी हो जाती हैं।
- `TAG` के स्थान पर रिलीज़ टैग का उपयोग करके नियमित रिलीज़ ZIP या उसकी सत्यापन रिपोर्ट के उद्गम की पुष्टि करें:
  ```sh
  gh attestation verify FILE -R 0disoft/GoodbyeDPI --signer-workflow 0disoft/GoodbyeDPI/.github/workflows/release.yml --source-ref refs/tags/TAG --deny-self-hosted-runners
  ```
- **Authenticode-हस्ताक्षरित रिलीज़**: `src/version.h` से मेल खाने वाले टैग से **Sign and verify a GoodbyeDPI release** ट्रिगर करें, या हस्ताक्षरित डाउनलोड को इसके माध्यम से सत्यापित करें:
  ```sh
  gh attestation verify ZIP -R 0disoft/GoodbyeDPI --signer-workflow 0disoft/GoodbyeDPI/.github/workflows/signed-release.yml --source-ref refs/tags/TAG --deny-self-hosted-runners
  ```

### नीति प्रदर्शन (v2.6)

चार या अधिक नियमों वाले नेटिव स्नैपशॉट पहले नियम को सीधे जांचते हैं, फिर शेष उम्मीदवारों को सीमित करने के लिए प्रत्यय सूचकांक (suffix index) का उपयोग करते हैं। बकेट संग्रहण प्रति स्नैपशॉट 256 KiB तक सीमित है। मूल मिलानकर्ता बहिष्करण सहित प्राथमिकता क्रम में उम्मीदवारों की पुष्टि करता है। छोटी नीतियाँ और आवंटन विफलताएँ रैखिक खोज का उपयोग करती हैं। अभिसरण नीति मूल्यांकन को कवर करता है; स्विच से पहले मूल्यांकित पैकेट बाद में संचरण समाप्त कर सकता है।

```powershell
python tests/compare-policy-benchmark.py .\candidate\goodbyedpi-benchmark.exe --baseline .\baseline\goodbyedpi-benchmark.exe --repeats 7 --require-targets
```

दोनों संस्करणों के लिए पैकेट बेंचमार्क बिल्ड करें और एक ही आर्किटेक्चर का उपयोग करें। रिपोर्ट माध्यिका लुकअप लागत, पैकेट CPU, निजी मेमोरी और p95 संक्रमण समय की तुलना करती है, और भिन्न हस्ताक्षरों को अस्वीकार करती है। `--baseline` के बिना, टूल उसी बिल्ड की रैखिक खोज से तुलना करता है। CI 32-नियम अंतिम मिलान और मिस के लिए `--require-scaling` का उपयोग करता है। शांत होस्ट पर निरपेक्ष लक्ष्य चलाएँ। लाइव p95 माप के लिए, प्रत्येक बिल्ड हेतु `-RuleCount 32 -SwitchCount 20` के साथ डिस्पोज़ेबल VM में `tests/measure-live-reload.ps1` चलाएँ, फिर तुलना में `--live before.json after.json` जोड़ें।

## ज्ञात समस्याएँ

- **Intel/Qualcomm Killer NIC**: Killer Control Center में `Advanced Stream Detect` को अक्षम करें ([विवरण](https://github.com/ValdikSS/GoodbyeDPI/issues/541#issuecomment-2296038239))।
- **QUIK ट्रेडिंग सॉफ़्टवेयर**: GoodbyeDPI से पहले QUIK शुरू करें ([विवरण](https://github.com/ValdikSS/GoodbyeDPI/issues/677#issuecomment-2390595606))।
- ~~कुछ SSL/TLS स्टैक खंडित ClientHello पैकेट संसाधित करने में असमर्थ थे ([#4](https://github.com/ValdikSS/GoodbyeDPI/issues/4), [#64](https://github.com/ValdikSS/GoodbyeDPI/issues/64))~~ — v0.1.7 में ठीक किया गया।
- ~~WinDivert के साथ ESET एंटीवायरस की असंगतता ([#91](https://github.com/ValdikSS/GoodbyeDPI/issues/91))~~।

## समान प्रोजेक्ट और श्रेय

- समान टूल: [zapret](https://github.com/bol-van/zapret) · [Green Tunnel](https://github.com/SadeghHayeri/GreenTunnel) · [DPI Tunnel (CLI](https://github.com/nomoresat/DPITunnel-cli) / [Android)](https://github.com/nomoresat/DPITunnel-android) · [PowerTunnel (Desktop](https://github.com/krlvm/PowerTunnel) / [Android)](https://github.com/krlvm/PowerTunnel-Android) · [SpoofDPI](https://github.com/xvzc/SpoofDPI) / [SpoofDPI-Platform](https://github.com/r3pr3ss10n/SpoofDPI-Platform) · [GhosTCP](https://github.com/macronut/ghostcp) · [ByeDPI](https://github.com/hufrea/byedpi) / [ByeDPIAndroid](https://github.com/dovecoteescapee/ByeDPIAndroid/) / [ByeByeDPI](https://github.com/romanvht/ByeByeDPI/) · [youtubeUnblock](https://github.com/Waujito/youtubeUnblock/)
- श्रेय: [WinDivert](https://github.com/basil00/Divert) के लिए @basil00, और [BlockCheck](https://github.com/ValdikSS/blockcheck) के योगदानकर्ता।
