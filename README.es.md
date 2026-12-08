# GoodbyeDPI

[English](README.md) | [한국어](README.ko.md) | **Español** | [中文](README.zh.md) | [Français](README.fr.md) | [हिन्दी](README.hi.md)

> Bifurcación no oficial de [ValdikSS/GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI).

Utilidad para Windows que elude la Inspección Profunda de Paquetes (DPI), cubriendo tanto el DPI pasivo (redirecciones HTTP / reinicios TCP inyectados) como el DPI activo en línea.

Incluye compilaciones para Windows x64 y x86. Ejecutar el motor de paquetes o administrar el servicio de Windows requiere privilegios de administrador y Windows PowerShell 5.1 (la compatibilidad con Windows 7/8/8.1 no está verificada).

## Inicio rápido

1. Descarga el archivo ZIP correspondiente a tu arquitectura y su archivo `.zip.sha256` desde la [última versión](https://github.com/0disoft/GoodbyeDPI/releases/latest).
2. Verifica la suma de comprobación y extrae todos los archivos en una sola carpeta (mantén los archivos DLL y del controlador `WinDivert` junto a los ejecutables):
   ```powershell
   Get-FileHash -Algorithm SHA256 PATH_TO_ZIP
   ```
3. Inicia `goodbyedpi-control.exe`:
   - En un paquete portátil nuevo, **Setup** se abre automáticamente. Usa **Check settings** para validar tu perfil o **Run once** para iniciar el motor portátil (`Filters active. GoodbyeDPI is running.`; pulsa `Ctrl+C` en la ventana de consola para detenerlo).
   - **Choose profile** ofrece **TCP compatibility** (`default`, el preajuste `-9` con bloqueo de QUIC) y **Keep HTTP/3** (`keep-http3`, que mantiene QUIC habilitado).
   - Puedes volver a abrir Setup en cualquier momento desde la bandeja del sistema o con `goodbyedpi-control.exe --setup` (`--setup --json` / `--setup-run` para scripts).

> [!NOTE]
> La versión `v1.3.0` distribuye ejecutables sin firmar. Para instalar el servicio con un paquete sin firmar, ejecuta `.\manage.ps1 -Action Install -AllowUnsigned` (consulta [Servicio y bandeja de Windows](#servicio-y-bandeja-de-windows)); para un paquete firmado, usa **Install service** en Setup.

También puedes ejecutar `start.cmd` y `goodbyedpi.exe` directamente desde un terminal con privilegios elevados. De forma predeterminada, la configuración DNS no se modifica a menos que pases un indicador de redirección DNS.

## Uso y opciones de CLI

Valida o inspecciona la configuración efectiva sin abrir el controlador:

```sh
goodbyedpi.exe --version
goodbyedpi.exe --check-config -9
goodbyedpi.exe --preview-config -9 --keep-quic
goodbyedpi.exe --preview-config-json -9 --keep-quic
```

Coloca primero `--check-config`, `--preview-config` o `--preview-config-json`, seguido de las opciones que deseas evaluar. `goodbyedpi-control.exe` admite `--preview-config` y `--preview-config-json` sin privilegios elevados.

### Argumentos admitidos

Ejecuta `goodbyedpi.exe --help` para ver las opciones reconocidas por tu compilación:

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

## Perfiles locales (`profiles.ini`)

Crea un archivo de perfil con `version = 1` para reutilizar conjuntos de opciones y listas de dominios:

```ini
version = 1

[profile default]
arg = -8
include = domains.txt
exclude = exceptions.txt

[profile legacy]
arg = -4
```

Valida o ejecuta un perfil:

```sh
goodbyedpi.exe --check-config --config profiles.ini --profile default
goodbyedpi.exe --config profiles.ini --profile default
```

- Los argumentos del perfil se evalúan antes que los indicadores de la CLI (por ejemplo, `--keep-quic` después de `-9` desactiva el bloqueo de QUIC).
- Los archivos de dominios (`include`, `exclude` o `--blacklist`) admiten un dominio ASCII por línea (compatibles con comentarios `#` y BOM UTF-8), coinciden sin distinguir mayúsculas/minúsculas incluyendo subdominios y dan prioridad a las exclusiones.
- Las reglas de dominio se aplican cuando un paquete expone una cabecera HTTP `Host` o un SNI TLS ClientHello legible. Encrypted ClientHello (ECH, [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html)) oculta el nombre de host frente a las reglas basadas en SNI.
- `--observe-tls` añade telemetría acotada de ClientHello (solo conteos, hasta 64 flujos / 5 s) a la salida al cerrar la consola y a las instantáneas administradas `--status --json` / `--diagnose --json` (`engine.tls_observation`).

## Servicio y bandeja de Windows

### Instalación y administración del servicio (`manage.ps1`)

Ejecuta desde una sesión con privilegios elevados de Windows PowerShell 5.1 dentro del directorio extraído y verificado por suma de comprobación:

```powershell
# Versión firmada:
.\manage.ps1 -Action Install

# Versión sin firmar (p. ej., v1.3.0):
.\manage.ps1 -Action Install -AllowUnsigned
```

- **Actualizaciones y fijación de editor**: Las compilaciones firmadas exigen por defecto actualizaciones del mismo editor; usa `-ExpectedPublisher THUMBPRINT` para fijar o rotar un certificado de firma, o `-AllowUnsigned` al actualizar una instalación sin firmar.
- **Migración desde 0.x**: Ejecuta `.\manage.ps1 -Action PreviewUpdate -Json` (agrega `-AllowUnsigned` si no está firmada) para copiar los perfiles INI heredados a una revisión administrada `imported-profile`.
- **Recuperación, reversión y desinstalación**:
  - `.\manage.ps1 -Action Recover -Json` — comprueba y resuelve cualquier cambio de servicio interrumpido (`none`, `restored`, `committed`).
  - `.\manage.ps1 -Action Rollback` — restaura la compilación y la directiva anteriores.
  - `.\manage.ps1 -Action Uninstall` — elimina el registro del servicio de Windows (los archivos permanecen en `Program Files\GoodbyeDPI`).

### Diagnósticos del controlador y comprobaciones de conexión

Ejecuta `goodbyedpi-control.exe` para abrir la bandeja, o consulta el estado y la conectividad desde la línea de comandos:

| Comando | Propósito |
| --- | --- |
| `goodbyedpi-control.exe --status [--json]` | Estado del servicio, `policy_generation` activa, disponibilidad del controlador y contadores de paquetes (esquema 2 en v1.x administrada; `--json-v1` para formato heredado) |
| `goodbyedpi-control.exe --diagnose [--json]` | Privilegios, arquitectura, archivos incluidos, BFE, WinDivert y disponibilidad del servicio administrado (no requiere elevación) |
| `goodbyedpi-control.exe --probe URL [--json]` | Comprobación directa con WinHTTP sobre TCP que muestra las etapas DNS/TCP/TLS/HTTP (código de salida `0` en respuesta HTTP, `1` en fallo, `87` en argumentos no válidos) |
| `goodbyedpi-control.exe --compat-report URL` | Guarda un archivo JSON local anonimizado de compatibilidad (omite la URL, direcciones, rutas y nombres de perfil) |

### Directivas administradas (`policy.ini`)

Proporciona un directorio de directivas que contenga `policy.ini` y listas `.txt` relativas mediante `-SettingsDirectory PATH`, y valídalo sin conexión con `goodbyedpi-control.exe --preview-policy-json PATH\policy.ini`:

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

- Las cargas útiles TCP salientes coinciden primero con la regla de menor `priority` (`inherit`, `pass` o `http-host-case`); el tráfico sin coincidencias usa `unmatched`.
- Previsualiza y aplica actualizaciones solo de directiva con activación en vivo (hasta 16.384 conexiones rastreadas y 4 ranuras de directiva; no requiere reiniciar el servicio si `preset`, `observe-tls` y los filtros de captura no cambian):

```powershell
.\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -Json
.\manage.ps1 -Action ActivatePolicy -SettingsDirectory PATH -ExpectedReview TOKEN -ExpectedGeneration GENERATION
```

Agrega `-Restart` para forzar el reinicio del servicio si todas las ranuras de directiva están ocupadas por conexiones activas. `--status --json` informa el resultado bajo `policy_activation`.

### Registro manual del servicio

Desde un Símbolo del sistema con privilegios elevados (valida primero los indicadores con `--check-config`):

```batch
sc.exe create GoodbyeDPI binPath= "\"C:\Tools\GoodbyeDPI\goodbyedpi.exe\" -9" start= demand
sc.exe start GoodbyeDPI
sc.exe query GoodbyeDPI
```

Detén y elimina el servicio con `sc.exe stop GoodbyeDPI` seguido de `sc.exe delete GoodbyeDPI`.

## Cómo funciona

- **DPI pasivo**: Descarta redirecciones HTTP `302` inyectadas y paquetes TCP `RST` con IP ID `0x0000` / `0x0001`.
- **DPI activo**: Utiliza fragmentación TCP (primer paquete y HTTP persistente), ajustes de mayúsculas/minúsculas y espacios en la cabecera `Host` (`-a` agrega un espacio en la línea de solicitud, lo que servidores estrictos con [RFC 9112 §3](https://www.rfc-editor.org/rfc/rfc9112.html#section-3) pueden rechazar) y paquetes falsos HTTP/HTTPS (TTL, suma de comprobación incorrecta o secuencia/ACK TCP en el pasado).
- La captura y reinyección de paquetes se realizan mediante [WinDivert](https://github.com/basil00/Divert) sobre Windows Filtering Platform.

## Compilación y pruebas desde el código fuente

Requiere C17, **GNU Make**, [MinGW-w64 GCC](https://mingw-w64.org) y Python 3.

```sh
# 1. Preparar encabezados y binarios verificados de WinDivert
python3 tools/release.py prepare .windivert

# 2. Compilar ejecutables (ejecuta `make -C src clean` antes de cambiar entre x64 <-> x86)
make -C src CPREFIX=x86_64-w64-mingw32- BIT64=1 WINDIVERTHEADERS="$PWD/.windivert/WinDivert-2.2.0-D/include"
make -C src CPREFIX=i686-w64-mingw32- WINDIVERTHEADERS="$PWD/.windivert/WinDivert-2.2.0-D/include"

# 3. Empaquetar ZIP portátil + SHA-256 + .build.json
python3 tools/release.py package .windivert src/goodbyedpi.exe x64 dist
```

- **Pruebas del analizador/rastreador de hosts**: `make -C src core-test`
- **Suite de regresión simulada en Windows**: compila `default test-exe`, coloca el archivo `WinDivert.dll` correspondiente junto a los binarios y ejecuta `python tests/smoke.py src/goodbyedpi-test.exe --control src/goodbyedpi-control.exe`.
- **Puertas de versión en VM desechable y directiva en vivo**: `.\tests\verify-release.ps1 -PreviousPackage ... -CurrentPackage ... -Architecture x64 -SourceCommit ...`, `tests/live-service.ps1`, `tests/live-policy.ps1` y `tests/live-reload.ps1`.
- **Benchmarks**: compila `packet-benchmark` y usa `tests/compare-packet-benchmark.py` o `tests/compare-driver-tcp.ps1`.
- **Versiones firmadas**: ejecuta **Sign and verify a GoodbyeDPI release** desde la etiqueta que coincida con `src/version.h`, o verifica las descargas firmadas con:
  ```sh
  gh attestation verify ZIP -R 0disoft/GoodbyeDPI --signer-workflow 0disoft/GoodbyeDPI/.github/workflows/signed-release.yml --source-ref refs/tags/TAG --deny-self-hosted-runners
  ```

## Problemas conocidos

- **Tarjetas de red Intel/Qualcomm Killer**: Desactiva `Advanced Stream Detect` en Killer Control Center ([detalles](https://github.com/ValdikSS/GoodbyeDPI/issues/541#issuecomment-2296038239)).
- **Software de trading QUIK**: Inicia QUIK antes que GoodbyeDPI ([detalles](https://github.com/ValdikSS/GoodbyeDPI/issues/677#issuecomment-2390595606)).
- ~~Algunas pilas SSL/TLS no podían procesar paquetes ClientHello fragmentados ([#4](https://github.com/ValdikSS/GoodbyeDPI/issues/4), [#64](https://github.com/ValdikSS/GoodbyeDPI/issues/64))~~ — corregido en v0.1.7.
- ~~Incompatibilidad del antivirus ESET con WinDivert ([#91](https://github.com/ValdikSS/GoodbyeDPI/issues/91))~~.

## Proyectos similares y créditos

- Herramientas similares: [zapret](https://github.com/bol-van/zapret) · [Green Tunnel](https://github.com/SadeghHayeri/GreenTunnel) · [DPI Tunnel (CLI](https://github.com/nomoresat/DPITunnel-cli) / [Android)](https://github.com/nomoresat/DPITunnel-android) · [PowerTunnel (Desktop](https://github.com/krlvm/PowerTunnel) / [Android)](https://github.com/krlvm/PowerTunnel-Android) · [SpoofDPI](https://github.com/xvzc/SpoofDPI) / [SpoofDPI-Platform](https://github.com/r3pr3ss10n/SpoofDPI-Platform) · [GhosTCP](https://github.com/macronut/ghostcp) · [ByeDPI](https://github.com/hufrea/byedpi) / [ByeDPIAndroid](https://github.com/dovecoteescapee/ByeDPIAndroid/) / [ByeByeDPI](https://github.com/romanvht/ByeByeDPI/) · [youtubeUnblock](https://github.com/Waujito/youtubeUnblock/)
- Créditos: @basil00 por [WinDivert](https://github.com/basil00/Divert), y los colaboradores de [BlockCheck](https://github.com/ValdikSS/blockcheck).
