# GoodbyeDPI

[English](README.md) | [한국어](README.ko.md) | [Español](README.es.md) | [中文](README.zh.md) | **Français** | [हिन्दी](README.hi.md)

> Fork non officiel de [ValdikSS/GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI).

Utilitaire Windows pour contourner l'inspection approfondie des paquets (DPI), couvrant à la fois le DPI passif (redirections HTTP / paquets TCP RST injectés) et le DPI actif en ligne.

Fournit des builds Windows x64 et x86. L'exécution du moteur de paquets ou la gestion du service Windows nécessite des privilèges administrateur et Windows PowerShell 5.1 (la compatibilité avec Windows 7/8/8.1 n'est pas vérifiée).

## Démarrage rapide

1. Téléchargez l'archive ZIP correspondant à votre architecture et son fichier `.zip.sha256` depuis la [dernière version](https://github.com/0disoft/GoodbyeDPI/releases/latest).
2. Vérifiez la somme de contrôle et extrayez tous les fichiers dans un même dossier (conservez la DLL et les fichiers du pilote `WinDivert` à côté des exécutables) :
   ```powershell
   Get-FileHash -Algorithm SHA256 PATH_TO_ZIP
   ```
3. Lancez `goodbyedpi-control.exe` :
   - Dans un paquet portable neuf, **Setup** s'ouvre automatiquement. Utilisez **Check settings** pour valider votre profil ou **Run once** pour démarrer le moteur portable (`Filters active. GoodbyeDPI is running.` ; appuyez sur `Ctrl+C` dans la console pour l'arrêter).
   - **Choose profile** propose **TCP compatibility** (`default`, le préréglage `-9` avec blocage QUIC) et **Keep HTTP/3** (`keep-http3`, qui laisse QUIC activé).
   - Vous pouvez rouvrir Setup à tout moment depuis la zone de notification ou via `goodbyedpi-control.exe --setup` (`--setup --json` / `--setup-run` pour les scripts).

> [!NOTE]
> La version `v1.3.0` distribue des exécutables non signés. Pour installer le service à partir d'un paquet non signé, exécutez `.\manage.ps1 -Action Install -AllowUnsigned` (voir [Service Windows et zone de notification](#service-windows-et-zone-de-notification)) ; pour un paquet signé, utilisez **Install service** dans Setup.

Vous pouvez également exécuter `start.cmd` et `goodbyedpi.exe` directement depuis un terminal avec élévation de privilèges. Par défaut, les paramètres DNS restent inchangés sauf si vous passez une option de redirection DNS.

## Utilisation et options CLI

Validez ou inspectez la configuration effective sans ouvrir le pilote :

```sh
goodbyedpi.exe --version
goodbyedpi.exe --check-config -9
goodbyedpi.exe --preview-config -9 --keep-quic
goodbyedpi.exe --preview-config-json -9 --keep-quic
```

Placez `--check-config`, `--preview-config` ou `--preview-config-json` en premier, suivi des options à évaluer. `goodbyedpi-control.exe` prend en charge `--preview-config` et `--preview-config-json` sans élévation de privilèges.

### Arguments pris en charge

Exécutez `goodbyedpi.exe --help` pour afficher les options reconnues par votre build :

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

## Profils locaux (`profiles.ini`)

Créez un fichier de profil `version = 1` pour réutiliser des jeux d'options et des listes de domaines :

```ini
version = 1

[profile default]
arg = -8
include = domains.txt
exclude = exceptions.txt

[profile legacy]
arg = -4
```

Validez ou exécutez un profil :

```sh
goodbyedpi.exe --check-config --config profiles.ini --profile default
goodbyedpi.exe --config profiles.ini --profile default
```

- Les arguments du profil sont évalués avant les options CLI (par exemple, `--keep-quic` après `-9` désactive le blocage QUIC).
- Les fichiers de domaines (`include`, `exclude` ou `--blacklist`) acceptent un domaine ASCII par ligne (commentaires `#` et BOM UTF-8 pris en charge), sont insensibles à la casse (sous-domaines inclus) et donnent la priorité aux exclusions.
- Les règles de domaine s'appliquent lorsqu'un paquet expose un en-tête HTTP `Host` lisible ou un SNI TLS ClientHello. Encrypted ClientHello (ECH, [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html)) masque le nom d'hôte aux règles basées sur le SNI.
- `--observe-tls` ajoute une télémétrie bornée de ClientHello (comptages uniquement, jusqu'à 64 flux / 5 s) à la sortie de fin en console et aux instantanés gérés `--status --json` / `--diagnose --json` (`engine.tls_observation`).

## Service Windows et zone de notification

### Installation et gestion du service (`manage.ps1`)

Exécutez depuis une session Windows PowerShell 5.1 avec élévation de privilèges dans le répertoire extrait et vérifié par somme de contrôle :

```powershell
# Version signée :
.\manage.ps1 -Action Install

# Version non signée (ex. v1.3.0) :
.\manage.ps1 -Action Install -AllowUnsigned
```

- **Mises à niveau et épinglage d'éditeur** : par défaut, les builds signés n'acceptent que les mises à jour du même éditeur ; utilisez `-ExpectedPublisher THUMBPRINT` pour épingler ou renouveler un certificat de signature, ou `-AllowUnsigned` lors de la mise à jour d'une installation non signée.
- **Migration depuis 0.x** : exécutez `.\manage.ps1 -Action PreviewUpdate -Json` (ajoutez `-AllowUnsigned` si non signé) pour copier les profils INI existants vers une révision gérée `imported-profile`.
- **Récupération, restauration et désinstallation** :
  - `.\manage.ps1 -Action Recover -Json` — vérifie et résout tout changement de service interrompu (`none`, `restored`, `committed`).
  - `.\manage.ps1 -Action Rollback` — restaure le build et la stratégie précédents.
  - `.\manage.ps1 -Action Uninstall` — supprime l'enregistrement du service Windows (les fichiers restent dans `Program Files\GoodbyeDPI`).

### Diagnostics du contrôleur et vérifications de connexion

Exécutez `goodbyedpi-control.exe` pour ouvrir l'icône de notification, ou interrogez l'état et la connectivité en ligne de commande :

| Commande | Usage |
| --- | --- |
| `goodbyedpi-control.exe --status [--json]` | État du service, `policy_generation` active, disponibilité du pilote et compteurs de paquets (schéma 2 sur v1.x gérée ; `--json-v1` pour l'ancien format) |
| `goodbyedpi-control.exe --diagnose [--json]` | Élévation, architecture, fichiers intégrés, BFE, WinDivert et disponibilité du service géré (sans élévation requise) |
| `goodbyedpi-control.exe --probe URL [--json]` | Test WinHTTP direct sur TCP affichant les étapes DNS/TCP/TLS/HTTP (code de sortie `0` sur réponse HTTP, `1` en cas d'échec, `87` si arguments invalides) |
| `goodbyedpi-control.exe --compat-report URL` | Enregistre un JSON local anonymisé de compatibilité (omet l'URL, les adresses, les chemins et les noms de profil) |

### Stratégies gérées (`policy.ini`)

Fournissez un répertoire contenant `policy.ini` et des listes `.txt` relatives via `-SettingsDirectory PATH`, et validez-le hors ligne avec `goodbyedpi-control.exe --preview-policy-json PATH\policy.ini` :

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

- Les charges utiles TCP sortantes correspondent d'abord à la règle ayant la plus faible valeur `priority` (`inherit`, `pass` ou `http-host-case`) ; le trafic sans correspondance utilise `unmatched`.
- Prévisualisez et appliquez les mises à jour de stratégie uniquement avec activation à chaud (jusqu'à 16 384 connexions suivies et 4 emplacements de stratégie ; aucun redémarrage du service requis si `preset`, `observe-tls` et les filtres de capture restent inchangés) :

```powershell
.\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -Json
.\manage.ps1 -Action ActivatePolicy -SettingsDirectory PATH -ExpectedReview TOKEN -ExpectedGeneration GENERATION
```

Ajoutez `-Restart` pour forcer le redémarrage du service si tous les emplacements de stratégie sont occupés par des connexions actives. `--status --json` rapporte le résultat sous `policy_activation`.

### Enregistrement manuel du service

Depuis une invite de commandes avec élévation de privilèges (validez d'abord les options avec `--check-config`) :

```batch
sc.exe create GoodbyeDPI binPath= "\"C:\Tools\GoodbyeDPI\goodbyedpi.exe\" -9" start= demand
sc.exe start GoodbyeDPI
sc.exe query GoodbyeDPI
```

Arrêtez et supprimez le service avec `sc.exe stop GoodbyeDPI` suivi de `sc.exe delete GoodbyeDPI`.

## Fonctionnement

- **DPI passif** : supprime les redirections HTTP `302` injectées et les paquets TCP `RST` portant l'IP ID `0x0000` / `0x0001`.
- **DPI actif** : utilise la fragmentation TCP (premier paquet et HTTP persistant), des ajustements de casse/espacement de l'en-tête `Host` (`-a` ajoute un espace dans la ligne de requête, ce que les serveurs stricts conformes à [RFC 9112 §3](https://www.rfc-editor.org/rfc/rfc9112.html#section-3) peuvent rejeter) et de faux paquets HTTP/HTTPS (TTL, somme de contrôle erronée ou séquence/ACK TCP passée).
- La capture et la réinjection de paquets s'appuient sur [WinDivert](https://github.com/basil00/Divert) via Windows Filtering Platform.

## Compilation et tests depuis les sources

Nécessite C17, **GNU Make**, [MinGW-w64 GCC](https://mingw-w64.org) et Python 3.

```sh
# 1. Préparer les en-têtes et binaires WinDivert vérifiés
python3 tools/release.py prepare .windivert

# 2. Compiler les exécutables (exécutez `make -C src clean` avant de basculer entre x64 <-> x86)
make -C src CPREFIX=x86_64-w64-mingw32- BIT64=1 WINDIVERTHEADERS="$PWD/.windivert/WinDivert-2.2.0-D/include"
make -C src CPREFIX=i686-w64-mingw32- WINDIVERTHEADERS="$PWD/.windivert/WinDivert-2.2.0-D/include"

# 3. Empaqueter le ZIP portable + SHA-256 + .build.json
python3 tools/release.py package .windivert src/goodbyedpi.exe x64 dist
```

- **Tests de l'analyseur/suivi d'hôtes** : `make -C src core-test`
- **Suite de régression Windows simulée** : compilez `default test-exe`, placez la DLL `WinDivert.dll` correspondante à côté des binaires, puis exécutez `python tests/smoke.py src/goodbyedpi-test.exe --control src/goodbyedpi-control.exe`.
- **Validations sur VM jetable et tests de stratégie en direct** : `.\tests\verify-release.ps1 -PreviousPackage ... -CurrentPackage ... -Architecture x64 -SourceCommit ...`, `tests/live-service.ps1`, `tests/live-policy.ps1` et `tests/live-reload.ps1`.
- **Benchmarks** : compilez `packet-benchmark` et utilisez `tests/compare-packet-benchmark.py` ou `tests/compare-driver-tcp.ps1`.
- **Versions signées** : déclenchez **Sign and verify a GoodbyeDPI release** depuis le tag correspondant à `src/version.h`, ou vérifiez les téléchargements signés avec :
  ```sh
  gh attestation verify ZIP -R 0disoft/GoodbyeDPI --signer-workflow 0disoft/GoodbyeDPI/.github/workflows/signed-release.yml --source-ref refs/tags/TAG --deny-self-hosted-runners
  ```

## Problèmes connus

- **Cartes réseau Intel/Qualcomm Killer** : désactivez `Advanced Stream Detect` dans Killer Control Center ([détails](https://github.com/ValdikSS/GoodbyeDPI/issues/541#issuecomment-2296038239)).
- **Logiciel de trading QUIK** : lancez QUIK avant GoodbyeDPI ([détails](https://github.com/ValdikSS/GoodbyeDPI/issues/677#issuecomment-2390595606)).
- ~~Certaines piles SSL/TLS incapables de traiter les paquets ClientHello fragmentés ([#4](https://github.com/ValdikSS/GoodbyeDPI/issues/4), [#64](https://github.com/ValdikSS/GoodbyeDPI/issues/64))~~ — corrigé dans la v0.1.7.
- ~~Incompatibilité de l'antivirus ESET avec WinDivert ([#91](https://github.com/ValdikSS/GoodbyeDPI/issues/91))~~.

## Projets similaires et crédits

- Outils similaires : [zapret](https://github.com/bol-van/zapret) · [Green Tunnel](https://github.com/SadeghHayeri/GreenTunnel) · [DPI Tunnel (CLI](https://github.com/nomoresat/DPITunnel-cli) / [Android)](https://github.com/nomoresat/DPITunnel-android) · [PowerTunnel (Desktop](https://github.com/krlvm/PowerTunnel) / [Android)](https://github.com/krlvm/PowerTunnel-Android) · [SpoofDPI](https://github.com/xvzc/SpoofDPI) / [SpoofDPI-Platform](https://github.com/r3pr3ss10n/SpoofDPI-Platform) · [GhosTCP](https://github.com/macronut/ghostcp) · [ByeDPI](https://github.com/hufrea/byedpi) / [ByeDPIAndroid](https://github.com/dovecoteescapee/ByeDPIAndroid/) / [ByeByeDPI](https://github.com/romanvht/ByeByeDPI/) · [youtubeUnblock](https://github.com/Waujito/youtubeUnblock/)
- Crédits : @basil00 pour [WinDivert](https://github.com/basil00/Divert), ainsi que les contributeurs de [BlockCheck](https://github.com/ValdikSS/blockcheck).
