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
> Las versiones regulares distribuyen ejecutables sin firmar, salvo las generadas mediante el flujo de lanzamiento con firma Authenticode. Para instalar el servicio con un paquete sin firmar, ejecuta `.\manage.ps1 -Action Install -AllowUnsigned` (consulta [Servicio y bandeja de Windows](#servicio-y-bandeja-de-windows)); para un paquete firmado, usa **Install service** en Setup.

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

# Versión sin firmar:
.\manage.ps1 -Action Install -AllowUnsigned
```

- **Actualizaciones y fijación de editor**: Las compilaciones firmadas exigen por defecto actualizaciones del mismo editor; usa `-ExpectedPublisher THUMBPRINT` para fijar o rotar un certificado de firma, o `-AllowUnsigned` al actualizar una instalación sin firmar.
- **Migración desde 0.x**: Ejecuta `.\manage.ps1 -Action PreviewUpdate -Json` (agrega `-AllowUnsigned` si no está firmada) para copiar los perfiles INI heredados a una revisión administrada `imported-profile`.
- **Recuperación, reversión y desinstalación**:
  - `.\manage.ps1 -Action Recover -Json` — comprueba y resuelve cualquier cambio de servicio interrumpido (`none`, `restored`, `committed`).
  - `.\manage.ps1 -Action PreviewRollback -Json` — muestra la compilación y directiva anteriores y si restaurarlas reinicia un servicio v3 administrado.
  - `.\manage.ps1 -Action Rollback` — restaura la compilación y la directiva anteriores.
  - `.\manage.ps1 -Action Uninstall` — elimina el registro del servicio de Windows (los archivos permanecen en `Program Files\GoodbyeDPI`).

### Diagnósticos del controlador y comprobaciones de conexión

Ejecuta `goodbyedpi-control.exe` para abrir la bandeja. Para un servicio instalado v1.5.0 o superior, elige **Review and apply policy…** y selecciona la carpeta que contiene `policy.ini` y sus listas de dominios. Elige **Review rollback…** para inspeccionar la compilación y directiva anteriores. Tras aprobar la elevación de administrador, la revisión muestra los cambios y si el servicio se reiniciará. El administrador vuelve a verificar los archivos revisados y la generación activa tras confirmar. El cuadro de resultado muestra la generación confirmada por el motor y cualquier resultado de recuperación.

Para automatización, pasa `-ExpectedGeneration` y `-ExpectedReview` de `PreviewPolicy -Json` a `ActivatePolicy`, o de `PreviewRollback -Json` a `Rollback`. Vuelve a revisar si el servicio o los archivos revisados cambiaron.

El controlador también proporciona comprobaciones de estado y conectividad desde la línea de comandos.

| Comando | Propósito |
| --- | --- |
| `goodbyedpi-control.exe --status [--json]` | Estado del servicio, `policy_generation` activa, disponibilidad del controlador y contadores de paquetes (esquema 3 en v2.x administrada; `--json-v1` para formato heredado) |
| `goodbyedpi-control.exe --diagnose [--json]` | Privilegios, arquitectura, archivos incluidos, BFE, WinDivert y disponibilidad del servicio administrado (no requiere elevación) |
| `goodbyedpi-control.exe --probe URL [--json]` | Comprobación directa con WinHTTP sobre TCP que muestra las etapas DNS/TCP/TLS/HTTP (código de salida `0` en respuesta HTTP, `1` en fallo, `87` en argumentos no válidos) |
| `goodbyedpi-control.exe --compat-report URL` | Guarda un archivo JSON local anonimizado de compatibilidad (omite la URL, direcciones, rutas y nombres de perfil) |

En la bandeja, abre **Check connection…** y prueba la misma URL antes y después de cambiar la directiva. Los resultados muestran la disponibilidad de WinDivert del servicio, el resultado de la última activación de directiva y las generaciones configurada y aplicada al inicio y al final de cada prueba. Una comprobación cuyo proceso de servicio o generación cambie, o cuya identidad de servicio en ejecución no pueda confirmarse, no se puede comparar.

**Save comparison** incluye la URL para que puedas seguir probando el mismo destino después de volver a abrir el archivo. **Open comparison** no realiza ninguna solicitud de red. Usa **Export report** para generar un JSON censurado con ambos resultados y su estado de comparación. Omite la URL, direcciones, rutas, nombres de perfil e identificadores de proceso.

### Centro de control y copias de seguridad selectivas (v2.13)

**Overview** muestra el estado de implementación, controles de prueba, comprobaciones de conexión, redes y la actividad reciente de esta ventana. Closed indica que se cerró un diálogo o proceso; revisa el recibo y el estado actual para ver el resultado. **Policy editor** conserva el borrador mientras navegas. **Tools and recovery** agrupa historial, reversión, copias de seguridad, actualizaciones y reparación.

Elige **Policy backups and restore** con una instalación administrada v2.13+ o ejecuta `.\manage.ps1 Backups` como administrador. Selecciona entre 1 y 32 generaciones v3 nativas, hasta 16 MiB en conjunto. Mantén el archivo privado: contiene directivas normalizadas y listas de dominios referenciadas sin binarios, ID de enlace ni datos del registro. Para restaurar, selecciona una generación y revisa los cambios frente a la directiva actual. Los paquetes simples existentes siguen funcionando sin especificar generación.

```powershell
.\manage.ps1 History
.\manage.ps1 ExportBundle -BackupGeneration 3,5 -BundlePath .\backup.json
$plan = .\manage.ps1 PreviewImport -BundlePath .\backup.json -Generation 3
$plan | ConvertTo-Json -Depth 12
```

Reemplaza los números de ejemplo por generaciones de History. Tras revisar, aplica con `.\manage.ps1 ImportBundle -BundlePath .\backup.json -Generation 3 -ExpectedGeneration $plan.ActiveGeneration -ExpectedReview $plan.ReviewToken`. El administrador vuelve a verificar la generación seleccionada, el contenido y la implementación actual. Una restauración crea una nueva implementación usando la compilación instalada; no se importan otras instantáneas.

Los requisitos versionados en `packaging/release-checks.json` están integrados en el administrador. Los resultados opcionales en `optional_checks` no pueden sustituir a las comprobaciones obligatorias. El diálogo de actualización distingue entre GitHub Latest, SHA-256, Authenticode y procedencia. No verifica automáticamente las atestaciones de GitHub. Para verificar un ZIP publicado desde el árbol de código usando una CLI de GitHub autenticada, ejecuta `python tools/release.py verify-origin ARCHIVE.zip v2.13.0 COMMIT_SHA` con la ruta real del archivo y el commit completo de la etiqueta revisado de forma independiente. Para el flujo firmado añade `--workflow signed-release`. La falta de atestaciones o los errores de verificación dejan el origen sin confirmar.

### Centro de control y editor de reglas (v2.5)

Elige **Control center** en el menú de la bandeja o ejecuta `goodbyedpi-control.exe --dashboard`. Comprueba la disponibilidad del servicio, inicia o detén el servicio, abre Setup o ejecuta una comprobación de conexión. **Deployment history** abre el administrador v2.5+ instalado. Selecciona una generación guardada y revisa la restauración antes de aceptarla.

**New** inicia un borrador local. **Open policy** lee un archivo v3 nativo y sus listas de dominios. Los perfiles importados siguen usando las herramientas de perfil existentes. Agrega o edita reglas, introduce un dominio por línea y usa **Move up** o **Move down** para cambiar la precedencia. Las exclusiones prevalecen dentro de cada regla. Una advertencia nunca elimina una regla; una superposición puede ser intencional. Una regla eclipsada no tiene coincidencias restantes después de reglas anteriores.

**Save copy** solicita un nuevo nombre de carpeta. Escribe listas normalizadas y valida la directiva generada. Los comentarios, nombres originales de archivo de lista y grafías duplicadas no se conservan. Nunca se sobrescriben directorios existentes. Guarda los cambios antes de elegir **Try for 5 minutes** o **Review and apply**. La activación usa el administrador de servicios instalado y requiere aprobación de administrador. Una prueba se revierte salvo confirmación.

Comandos sin conexión del controlador (sin activación del controlador):

```powershell
.\goodbyedpi-control.exe --analyze-policy-json .\source\policy.ini
.\goodbyedpi-control.exe --copy-policy .\source\policy.ini .\new-folder
```

### Diagnósticos de instalación y JSON de administración (v2.9)

Abre **Control center → Diagnose** desde un paquete v2.9+ confiable y completamente extraído. Verifica la ruta del script mostrada antes de conceder derechos de administrador. Este punto de entrada funciona incluso si faltan el registro del servicio instalado o el motor. La inspección lee información del servicio, implementación y archivos sin crear archivos de instalación, iniciar el motor ni aplicar recuperación. Se requieren una revisión y aprobación separadas para reparar una instalación dañada usando el paquete original coincidente.

```powershell
$r = .\manage.ps1 Diagnose -JsonV2 | ConvertFrom-Json
$r.data.State
$r.data.Files
$r.next_action
```

Una inspección exitosa puede informar `damaged`, `registration_missing`, `not_installed`, `stopped` o `running`. El estado en ejecución describe el servicio y los archivos del paquete; usa las comprobaciones de conexión para probar el comportamiento de red. Una implementación pendiente recomienda `Recover`. Finaliza cualquier directiva temporal antes de solicitar una reparación. Un fallo de inspección o un bloqueo ocupado no autoriza cambios.

La salida existente `-Json` permanece sin cambios. Para acciones no interactivas, usa `-JsonV2` solo para recibir un único envoltorio con `schema_version`, `action`, `result`, `code`, `stage`, `retryable`, `next_action`, `message` y `data`. Los recibos de operación y detalles de vista previa se anidan en `data`. Para automatización de procesos, lee stdout por separado de stderr y verifica el código de salida. Una revisión rechazada requiere una nueva vista previa y aprobación. Nunca reintentes una escritura únicamente porque `retryable` sea verdadero. Los errores de inicio de PowerShell, elevación y enlace de parámetros ocurren antes de que el administrador pueda emitir JSON.

### Actualizaciones y reparación de la instalación (v2.8)

Abre **Control center → Tools and recovery → Update and repair** o ejecuta `.\manage.ps1 Maintenance` desde una ventana elevada de PowerShell. **Check for updates** consulta la última versión estable de `0disoft/GoodbyeDPI`. Revisa las notas antes de descargar. El administrador comprueba la suma de comprobación del ZIP, los resúmenes de recursos de GitHub cuando se proporcionan, identidad de compilación, arquitectura, manifiesto y hashes de archivo. Un informe de verificación publicado debe coincidir con el ZIP. GitHub Latest, el editor Authenticode y las comprobaciones de servicio informadas son señales independientes. Los paquetes sin firmar requieren permiso explícito antes de que la validación candidata ejecute código. Una instalación firmada no puede cambiar a un paquete sin firmar.

Revisa la compatibilidad de la directiva y el requisito de reinicio antes de confirmar la instalación. Un servicio en ejecución debe informar disponibilidad o el administrador intenta la recuperación. Un servicio detenido permanece detenido. Cierra y vuelve a abrir el controlador desde la revisión actualizada. Usa `CheckUpdate -Json` para sondeo automatizado; nunca descarga un paquete ni inicia una instalación. No hay ningún temporizador en segundo plano de forma predeterminada.

**Diagnose and repair** compara los archivos instalados con el manifiesto local y comprueba el registro del servicio v3. Si el panel no está disponible, usa el paquete original extraído confiable como administrador.

```powershell
.\manage.ps1 CheckUpdate -Json
$plan = .\manage.ps1 PreviewRepair -Json | ConvertFrom-Json
$plan | ConvertTo-Json -Depth 6
```

Tras revisar el plan, proporciona el paquete original exacto. Cierra las aplicaciones que mantengan abiertos los archivos afectados y detén el servicio si es necesario.

```powershell
.\manage.ps1 Repair -PackageDirectory .\original -ExpectedReview $plan.ReviewToken -Json
```

La reparación restaura solo los miembros del manifiesto que faltan o han cambiado y puede recrear un servicio faltante en estado detenido y manual. Cada reemplazo de archivo es atómico. Si se interrumpe, vuelve a previsualizar para terminar los archivos restantes. Los archivos de directiva, enlaces de red e historial permanecen intactos. Un manifiesto ausente, un comando de servicio en conflicto o un historial de activación inconsistente requieren investigación manual. Usa `Recover` para una implementación interrumpida.

A partir de v2.8, el esquema 2 de `.verification.json` registra 15 comprobaciones, incluyendo extensión de prueba, restauración de historial, enlace de red, transferencia de configuración y reparación. Los informes anteriores usan el esquema 1. El esquema de metadatos de compilación permanece en 1.

### Supervisión de red y configuración portátil (v2.10)

En el menú de la bandeja de GoodbyeDPI, elige **Networks** y aprueba el administrador instalado. La lista muestra perfiles de Windows conectados y enlaces sin conexión, sus etiquetas de directiva, modo de cambio y el resultado más reciente de esta sesión. Pasa el cursor para ver los ID. Selecciona un perfil conectado, introduce etiquetas opcionales y haz clic en **Bind active policy** para guardar la instantánea v3 nativa actual. **Unbind** también funciona sin conexión. La coincidencia usa el ID de perfil local, incluso cuando los nombres para mostrar son idénticos.

**Keep monitoring when closed** está desactivado por defecto. Con esta opción habilitada, el monitor elevado permanece activo tras cerrar la ventana. Vuelve a abrirlo desde la bandeja. **Stop monitoring** o salir de la bandeja finaliza la sesión. Un panel independiente o `./manage.ps1 WatchNetwork` supervisa solo mientras su ventana está abierta. No se instala ninguna tarea de inicio.

El monitor escucha cambios de dirección, disponibilidad y energía y vuelve a comprobar cada minuto. Espera cinco segundos estables antes de considerar un cambio. El comportamiento predeterminado es una sugerencia. Selecciona **Allow automatic live switching** antes de enlazar para habilitar el cambio automático. El cambio automático requiere un único perfil conectado, una implementación sin cambios y una directiva compatible en vivo. Una directiva temporal bloquea la visita. Un cambio manual se conserva hasta una nueva visita. Para cambiar con múltiples redes, selecciona una y revisa manualmente el cambio propuesto. La directiva del servicio se aplica a toda la máquina.

Para scripts, usa `Networks -Json`, luego `BindNetwork -NetworkId <id> -NetworkAlias Home -PolicyLabel Primary` (`-Automatic` opcional). Usa `CheckNetwork -NetworkId <id> -Json` y revisa la propuesta devuelta antes de llamar a `ApplyNetwork -NetworkId $p.NetworkId -ExpectedReview $p.Review.ReviewToken` para una propuesta guardada en `$p`. Usa `UnbindNetwork -NetworkId <id>` para eliminarla. Las etiquetas se almacenan con el enlace de la máquina y se excluyen de los paquetes exportados.

La exportación crea un nuevo archivo JSON (esquema 1, hasta 16 MiB) que contiene archivos de directiva normalizados y listas de dominios. Los ID de red, enlaces y binarios permanecen en la máquina. Las comprobaciones SHA-256 detectan cambios en archivos individuales pero no pueden autenticar al remitente.

```powershell
.\manage.ps1 ExportBundle -BundlePath .\home.json
$r = .\manage.ps1 PreviewImport -BundlePath .\home.json -Json | ConvertFrom-Json
$r | ConvertTo-Json -Depth 12
```

Revisa la directiva, los hashes de archivo y el requisito de reinicio antes de aplicar. Una generación o revisión modificada requiere una nueva vista previa.

```powershell
.\manage.ps1 ImportBundle -BundlePath .\home.json -ExpectedGeneration $r.ActiveGeneration -ExpectedReview $r.ReviewToken
```

Para reutilizar listas y reglas ordenadas entre variantes, guarda esto como `recipe.json`. Una variante puede sobrescribir `preset`, `unmatched` o `observe-tls`. BuildPolicy valida las reglas seleccionadas (hasta 256) con el controlador incluido y escribe un directorio v3 independiente. Vuelve a compilar en un nuevo directorio para recoger los cambios.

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

### Directivas grandes (v2.12)

Las directivas v3 nativas, el editor y las recetas aceptan hasta 256 reglas ordenadas. Los paquetes pueden contener `policy.ini` y hasta 512 archivos de lista normalizados dentro del límite de bytes existente. Actualiza el servicio y el controlador antes de aplicar más de 32 reglas. Conserva una instantánea con un máximo de 32 reglas y restáurala antes de degradar a v2.11.

El editor comprueba conflictos en segundo plano. Tras editar, conserva los resultados anteriores a la primera posición modificada. Espera a que termine **Analyzing rules...** antes de revisar conflictos. En el motor, las reglas 33–256 usan palabras de 32 bits adicionales en cada depósito de índice. El presupuesto combinado de depósitos sigue siendo de 256 KiB.

Usa `--large` con `tests/compare-policy-benchmark.py` para comparar también 33, 64, 128 y 256 reglas con la referencia secuencial del candidato. Con una compilación anterior, `--require-targets` también comprueba la variación porcentual mediana en nueve casos de búsqueda heredados frente a un límite de regresión del 5%. En una VM desechable ejecuta `tests/measure-live-reload.ps1` con el directorio del paquete, el ejecutable de prueba de carga y `-RuleCount 256 -SwitchCount 100` para registrar los bytes privados del proceso por cambio y el crecimiento desde el cuarto cambio. Las ejecuciones cortas no pueden establecer estabilidad de memoria a largo plazo.

### Explicar un borrador y comparar comprobaciones repetidas (v2.11)

Usa **Explain...** en el editor para comprobar sin conexión una directiva sin guardar. Para una directiva guardada ejecuta `goodbyedpi-control.exe --trace-policy-json PATH\policy.ini tls example.org`. Los pasos muestran por qué se omitieron reglas y se detienen en la primera coincidencia. La consulta no realiza ninguna conexión.

En PowerShell con elevación de privilegios, previsualiza el candidato como se describe abajo. Usa solo destinos GET repetibles. Cinco muestras realizan diez solicitudes por destino a lo largo de un cambio temporal.

```powershell
.\manage.ps1 -Action ComparePolicy -SettingsDirectory .\candidate -TemporarySeconds 300 -Targets 'https://example.com/' -ExpectedStatus 200 -Samples 5 -Json | Set-Content .\comparison.json -Encoding UTF8
.\manage.ps1 -Action SupportReport -ReportPath .\support.json -IncludeRuntime -ComparisonPath .\comparison.json -Json
```

Una muestra mantiene el esquema 1. Con 2–9 muestras, el esquema 2 informa la tasa de coincidencia de cada lado, la mediana y el p95 de rango más cercano entre todos los intentos incluidos los fallos. Con este tamaño p95 es el máximo. Con al menos tres muestras por lado, dos tasas perfectas no cambian y una brecha de al menos 50 puntos porcentuales indica mejora o empeoramiento. Otros resultados son no concluyentes. Esta heurística no puede establecer causalidad. Los cambios detectados de dirección o perfil conectado invalidan la comparación. Pulsar Ctrl+C tras la activación mantiene vigente la expiración de la prueba.

SupportReport crea un nuevo archivo local con un resumen de la instalación. Opta de forma independiente por incluir métricas en tiempo de ejecución, un lote guardado o comparación (`-ComparisonPath`), o un recibo de administración (`-ReceiptPath`). Selecciona campos sin copiar URL, rutas ni mensajes de texto libre. Revisa el archivo antes de compartirlo; no se sube nada.

### Comprobaciones multidestino y comparación de prueba (v2.4)

`--probe-batch` acepta 1–12 URL HTTP(S) explícitas. Valida toda la lista antes de realizar solicitudes GET directas con WinHTTP, con tres comprobaciones simultáneas y un límite de diez segundos por solicitud. No se siguen redirecciones. Un lote completado devuelve JSON en orden de entrada y código de salida 0 incluso si hay destinos fallidos. Inspecciona cada resultado y explicación. Una entrada no válida devuelve 87. Pulsa Ctrl+C para cancelar en consola.

```powershell
$urls = @('https://example.org/', 'https://example.com/')
.\goodbyedpi-control.exe --probe-batch @urls
$review = .\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -TemporarySeconds 300 -Json | ConvertFrom-Json
.\manage.ps1 -Action ComparePolicy -SettingsDirectory PATH -TemporarySeconds 300 -Targets $urls -ExpectedGeneration $review.ActiveGeneration -ExpectedReview $review.ReviewToken -Json | Set-Content -Encoding UTF8 comparison.json
```

Para comparar, usa una sesión elevada de PowerShell con un servicio administrado v2.4+ en ejecución y una directiva compatible en vivo. Inspecciona la vista previa antes de continuar. Cada URL se comprueba antes y después de la activación temporal. Usa solo destinos GET seguros y repetibles. El informe omite URL, direcciones, rutas, nombres de perfil e ID de proceso. Las líneas de comando y el historial del shell aún pueden contener URL, así que omite secretos.

Por defecto una coincidencia significa HTTP 2xx. Usa `-ExpectedStatus 204` para todos los destinos o `-ExpectedStatus 204,403` en orden de entrada. Los cambios indican respuestas observadas, no su causa. Omite `-Json` y la tubería de salida para ver el resumen y los comandos para mantener, extender o revertir la prueba. Un cambio de servicio o generación durante una comprobación invalida la comparación. La cancelación o el fallo tras la activación mantiene vigente la expiración original. El administrador nunca confirma automáticamente una prueba.

### Directivas administradas (`policy.ini`)

Proporciona un directorio de directivas que contenga `policy.ini` y listas `.txt` relativas mediante `-SettingsDirectory PATH`, y valídalo sin conexión con `goodbyedpi-control.exe --preview-policy-json PATH\policy.ini`:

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

- Las cargas útiles TCP salientes coinciden primero con la regla de menor `priority` (`inherit`, `pass` o `http-host-case`); el tráfico sin coincidencias usa `unmatched`.
- Previsualiza y aplica actualizaciones solo de directiva con activación en vivo (no requiere reiniciar el servicio si `preset`, `observe-tls` y los filtros de captura no cambian):

```powershell
.\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -Json
.\manage.ps1 -Action ActivatePolicy -SettingsDirectory PATH -ExpectedReview TOKEN -ExpectedGeneration GENERATION
```

Un cambio en vivo entra en vigor en la siguiente evaluación de directiva, incluso en conexiones existentes. No puede cambiar paquetes ya procesados. Usa `-Restart` para forzar un reinicio. Usa el administrador v2.1 para PreviewUpdate y Update: convierte una copia de la directiva v2 instalada, compara configuraciones efectivas y reglas ordenadas, y reinicia un servicio en ejecución. Rollback restaura la compilación anterior y la directiva original. Los perfiles importados siguen requiriendo reinicio.

### Directivas temporales y convergencia (v2.1)

En un servicio administrado v2.1+ en ejecución, elige **Try policy for 5 minutes** en la bandeja o especifica 10–86400 segundos para una directiva compatible en vivo. El token de revisión vincula la duración. Cambiar configuraciones que requieren reinicio no está soportado durante una prueba.

```powershell
$review = .\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -TemporarySeconds 300 -Json | ConvertFrom-Json
$trial = .\manage.ps1 -Action ActivatePolicy -SettingsDirectory PATH -TemporarySeconds 300 -ExpectedReview $review.ReviewToken -ExpectedGeneration $review.ActiveGeneration -WaitForConvergence -Json | ConvertFrom-Json
```

Tras verificar el resultado, elige **Keep temporary policy** o ejecuta `.\manage.ps1 -Action ConfirmPolicy -ExpectedGeneration $trial.AppliedGeneration` antes de que expire. Usa `Rollback` para finalizar la prueba antes de tiempo. Otras implementaciones deben esperar confirmación o restauración. El servicio conserva la fecha límite UTC entre reinicios y restaura la directiva anterior bajo una nueva generación cuando el bloqueo de administración está disponible, incluso al iniciar si la fecha límite pasó mientras estaba detenido.

`-WaitForConvergence` en activación o reversión de directiva en la misma compilación espera a que el motor en ejecución reconozca la generación configurada. La activación temporal siempre espera. Comprueba `Converged` y `ExpiresAtUnixMs` en el recibo JSON o `policy.state`, `policy.converged` y `policy.expires_at_unix_ms` en el estado del controlador. La convergencia confirma únicamente la activación local; comprueba la conectividad por separado.

#### Extender una prueba activa (v2.2)

Elige **Extend trial by 5 minutes** en la bandeja o usa el recibo de prueba más reciente. El servicio añade tiempo a la fecha límite UTC existente sin reiniciar, publicar una nueva generación ni cambiar el destino de reversión. No pueden quedar más de 24 horas. El administrador rechaza una solicitud repetida con una fecha límite desactualizada (`stale_expiry`). Actualiza la generación y la expiración desde el estado del controlador antes de intentarlo de nuevo.

```powershell
$trial = .\manage.ps1 -Action ExtendPolicy -ExpectedGeneration $trial.AppliedGeneration -ExpectedExpiryMs $trial.ExpiresAtUnixMs -TemporarySeconds 300 -Json | ConvertFrom-Json
```

El servicio observa la clave del registro de implementación y programa una comprobación para la fecha límite de la prueba. Vuelve a comprobar al menos cada cinco segundos en reposo y recurre a sondeo cada 250 ms cuando las notificaciones no están disponibles.

#### Instantáneas de implementación (v2.3)

Usa una sesión elevada de PowerShell. Reemplaza 42 por una generación anterior de History. Una restauración compara la compilación y directiva seleccionadas con la implementación activa y publica una generación nueva. Un cambio de compilación puede reiniciar el servicio. History enumera instantáneas guardadas, incluidas instantáneas de recuperación, y no es un registro de auditoría de activaciones exitosas.

```powershell
.\manage.ps1 -Action History -Json
$review = .\manage.ps1 -Action PreviewRestore -Generation 42 -Json | ConvertFrom-Json
# Inspecciona $review antes de restaurar
.\manage.ps1 -Action Restore -Generation 42 -ExpectedGeneration $review.ActiveGeneration -ExpectedReview $review.ReviewToken -Json

$plan = .\manage.ps1 -Action PreviewPrune -KeepLast 10 -KeepGeneration 42 -Json | ConvertFrom-Json
# Inspecciona $plan antes de eliminar instantáneas y archivos sin referencias
.\manage.ps1 -Action Prune -KeepLast 10 -KeepGeneration 42 -ExpectedReview $plan.ReviewToken -Json
```

La limpieza es manual e irreversible. Requiere un token de vista previa coincidente, conserva las diez instantáneas más recientes por defecto y protege la implementación activa, su destino de reversión, las revisiones que alojan controladores WinDivert registrados y los archivos referenciados por instantáneas conservadas. Repite cualquier fijación adicional (`-KeepGeneration 42,53`) en cada vista previa y limpieza. Finaliza una prueba o recupera un cambio pendiente antes de restaurar o podar. Las instalaciones anteriores basadas solo en perfiles no admiten historial.

El desarrollo utiliza scripts privados en `packaging/management`. El empaquetado los combina en un único `manage.ps1` antes de calcular el hash y firmar.

En v1.4.0, la vista previa de directiva nativa incluye `reload_contract.comparison_key`. El administrador y el motor en ejecución comparan el mismo preajuste, configuración del observador TLS y filtros de captura compilados. Un motor en ejecución cuya vista previa omita la clave de comparación aplica los cambios de directiva mediante un reinicio del servicio.

Para ver qué regla coincide con un host, ejecuta `goodbyedpi-control.exe --explain-policy-json PATH\policy.ini http "Example.test.:443"`. Usa `tls` con un nombre de servidor, u omite el host para comprobar el valor predeterminado cuando el nombre de host no está disponible. El JSON informa la regla seleccionada y su prioridad, o el modo de directiva sin coincidencia. Para un perfil importado, `inherit` delega en la configuración existente del perfil. El comando usa la DLL WinDivert incluida para validación y se ejecuta sin conexión sin cargar el controlador.

Usa `-Json` con `Install`, `Update`, `ActivatePolicy`, `Rollback` o `Recover` para obtener un resultado de operación versionado. `RequestedGeneration`, `ConfiguredGeneration` y `AppliedGeneration` son cadenas decimales cuando se conocen. Para un servicio detenido o sin verificar, `AppliedGeneration` es null. `Result` informa `applied`, `configured` (el servicio permanece detenido), `recovered`, `no_change` o `failed`. `Code` informa `ok` o un motivo estable como `stale_review`, `stale_generation`, `policy_load_failed`, `restart_required` o `activation_timeout`. `Recovery` informa `none`, `restored`, `committed` o `failed`. Una activación rechazada puede informar una generación aplicada diferente tras la recuperación. Los fallos mantienen un código de salida distinto de cero y un error legible en stderr.

Desde v1.6.0, `goodbyedpi-control.exe --status --json` incluye `policy_activation.metrics` cuando el motor en ejecución informa una activación en vivo. Los tiempos están en microsegundos. `processing_us` comienza cuando el trabajador ve la solicitud y cubre preparación, espera de bloqueo y trabajo bajo el bloqueo. El esquema 3 informa `policy.configured_generation` y `policy.active_generation` por separado; el segundo es null hasta verificar un motor en ejecución. Se retiraron las métricas de ranuras y rastreadores.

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
- **Coincidencia de directivas**: ejecuta `goodbyedpi-benchmark.exe policy-lookup reference` y `goodbyedpi-benchmark.exe policy-lookup current` para comparar primera coincidencia, última coincidencia y fallo con 1, 8 y 32 reglas en un fallo de caché.
- **Recarga de directiva bajo carga**: compila `service-load-test` y ejecuta `tests/measure-live-reload.ps1 -PackageDirectory PATH -LoadTestEngine PATH\goodbyedpi-load-test.exe` en una VM desechable elevada con una compilación sin firmar extraída para la misma arquitectura. El banco de pruebas captura TCP en el puerto loopback 17616 y mantiene flujos IPv4 e IPv6 activos durante cuatro cambios consecutivos en conexiones establecidas y nuevas. El informe incluye intercambios verificados, tiempos del trabajador y tiempo de administración de extremo a extremo.
- **Versiones regulares**: ejecuta **Verify and publish a GoodbyeDPI release** en la etiqueta que coincida con `src/version.h`. Prueba los ZIP x64 y x86 en VMs Windows separadas frente a la última versión publicada y atesta los ZIP exactos y los informes `.verification.json`. Los informes registran la compilación de Windows y arquitectura del SO, arquitectura del paquete, resumen del ZIP base y comprobaciones como inicio/detención del servicio, actualización/reversión y HTTP loopback IPv4/IPv6. Seleccionar `publish` también publica estos archivos junto con las sumas de comprobación y metadatos de compilación.
- Verifica la procedencia de un ZIP de lanzamiento regular o su informe de verificación sustituyendo `TAG` por la etiqueta de lanzamiento:
  ```sh
  gh attestation verify FILE -R 0disoft/GoodbyeDPI --signer-workflow 0disoft/GoodbyeDPI/.github/workflows/release.yml --source-ref refs/tags/TAG --deny-self-hosted-runners
  ```
- **Versiones con firma Authenticode**: ejecuta **Sign and verify a GoodbyeDPI release** desde la etiqueta que coincida con `src/version.h`, o verifica las descargas firmadas con:
  ```sh
  gh attestation verify ZIP -R 0disoft/GoodbyeDPI --signer-workflow 0disoft/GoodbyeDPI/.github/workflows/signed-release.yml --source-ref refs/tags/TAG --deny-self-hosted-runners
  ```

### Rendimiento de directivas (v2.6)

Las instantáneas nativas con cuatro o más reglas comprueban primero la primera regla directamente y luego usan un índice de sufijos para reducir los candidatos restantes. El almacenamiento de depósitos está limitado a 256 KiB por instantánea. El comparador original verifica candidatos en orden de prioridad, incluidas las exclusiones. Las directivas pequeñas y los fallos de asignación usan búsqueda lineal. La convergencia cubre la evaluación de directivas; un paquete evaluado antes de un cambio puede terminar su transmisión después.

```powershell
python tests/compare-policy-benchmark.py .\candidate\goodbyedpi-benchmark.exe --baseline .\baseline\goodbyedpi-benchmark.exe --repeats 7 --require-targets
```

Compila el benchmark de paquetes para ambas versiones y usa la misma arquitectura. El informe compara costes medianos de búsqueda, CPU de paquetes, memoria privada y tiempos de transición p95, y rechaza firmas divergentes. Sin `--baseline`, la herramienta compara con la búsqueda lineal de la misma compilación. CI usa `--require-scaling` para la última coincidencia y el fallo con 32 reglas. Ejecuta objetivos absolutos en un host tranquilo. Para mediciones p95 en vivo, ejecuta `tests/measure-live-reload.ps1` en una VM desechable con `-RuleCount 32 -SwitchCount 20` para cada compilación y luego añade `--live before.json after.json` a la comparación.

## Problemas conocidos

- **Tarjetas de red Intel/Qualcomm Killer**: Desactiva `Advanced Stream Detect` en Killer Control Center ([detalles](https://github.com/ValdikSS/GoodbyeDPI/issues/541#issuecomment-2296038239)).
- **Software de trading QUIK**: Inicia QUIK antes que GoodbyeDPI ([detalles](https://github.com/ValdikSS/GoodbyeDPI/issues/677#issuecomment-2390595606)).
- ~~Algunas pilas SSL/TLS no podían procesar paquetes ClientHello fragmentados ([#4](https://github.com/ValdikSS/GoodbyeDPI/issues/4), [#64](https://github.com/ValdikSS/GoodbyeDPI/issues/64))~~ — corregido en v0.1.7.
- ~~Incompatibilidad del antivirus ESET con WinDivert ([#91](https://github.com/ValdikSS/GoodbyeDPI/issues/91))~~.

## Proyectos similares y créditos

- Herramientas similares: [zapret](https://github.com/bol-van/zapret) · [Green Tunnel](https://github.com/SadeghHayeri/GreenTunnel) · [DPI Tunnel (CLI](https://github.com/nomoresat/DPITunnel-cli) / [Android)](https://github.com/nomoresat/DPITunnel-android) · [PowerTunnel (Desktop](https://github.com/krlvm/PowerTunnel) / [Android)](https://github.com/krlvm/PowerTunnel-Android) · [SpoofDPI](https://github.com/xvzc/SpoofDPI) / [SpoofDPI-Platform](https://github.com/r3pr3ss10n/SpoofDPI-Platform) · [GhosTCP](https://github.com/macronut/ghostcp) · [ByeDPI](https://github.com/hufrea/byedpi) / [ByeDPIAndroid](https://github.com/dovecoteescapee/ByeDPIAndroid/) / [ByeByeDPI](https://github.com/romanvht/ByeByeDPI/) · [youtubeUnblock](https://github.com/Waujito/youtubeUnblock/)
- Créditos: @basil00 por [WinDivert](https://github.com/basil00/Divert), y los colaboradores de [BlockCheck](https://github.com/ValdikSS/blockcheck).
