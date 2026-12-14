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
> Les versions standard distribuent des exécutables non signés, sauf si elles proviennent du workflow de publication avec signature Authenticode. Pour installer le service à partir d'un paquet non signé, exécutez `.\manage.ps1 -Action Install -AllowUnsigned` (voir [Service Windows et zone de notification](#service-windows-et-zone-de-notification)) ; pour un paquet signé, utilisez **Install service** dans Setup.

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

# Version non signée :
.\manage.ps1 -Action Install -AllowUnsigned
```

- **Mises à niveau et épinglage d'éditeur** : par défaut, les builds signés n'acceptent que les mises à jour du même éditeur ; utilisez `-ExpectedPublisher THUMBPRINT` pour épingler ou renouveler un certificat de signature, ou `-AllowUnsigned` lors de la mise à jour d'une installation non signée.
- **Migration depuis 0.x** : exécutez `.\manage.ps1 -Action PreviewUpdate -Json` (ajoutez `-AllowUnsigned` si non signé) pour copier les profils INI existants vers une révision gérée `imported-profile`.
- **Récupération, restauration et désinstallation** :
  - `.\manage.ps1 -Action Recover -Json` — vérifie et résout tout changement de service interrompu (`none`, `restored`, `committed`).
  - `.\manage.ps1 -Action PreviewRollback -Json` — affiche le build et la stratégie précédents et indique si leur restauration redémarre un service v3 géré.
  - `.\manage.ps1 -Action Rollback` — restaure le build et la stratégie précédents.
  - `.\manage.ps1 -Action Uninstall` — supprime l'enregistrement du service Windows (les fichiers restent dans `Program Files\GoodbyeDPI`).

### Diagnostics du contrôleur et vérifications de connexion

Exécutez `goodbyedpi-control.exe` pour ouvrir l'icône de notification. Pour un service installé v1.5.0 ou plus récent, choisissez **Review and apply policy…** et sélectionnez le dossier contenant `policy.ini` et ses listes de domaines. Choisissez **Review rollback…** pour inspecter le build et la stratégie précédents. Après approbation administrateur, l'aperçu affiche les modifications et indique si le service va redémarrer. Le gestionnaire revérifie les fichiers examinés et la génération active après confirmation. La fenêtre de résultat indique la génération reconnue par le moteur et tout résultat de récupération.

Pour l'automatisation, transmettez `-ExpectedGeneration` et `-ExpectedReview` issus de `PreviewPolicy -Json` à `ActivatePolicy`, ou issus de `PreviewRollback -Json` à `Rollback`. Effectuez une nouvelle vérification si le service ou les fichiers examinés ont changé.

Le contrôleur fournit également des vérifications d'état et de connectivité en ligne de commande.

| Commande | Usage |
| --- | --- |
| `goodbyedpi-control.exe --status [--json]` | État du service, `policy_generation` active, disponibilité du pilote et compteurs de paquets (schéma 3 sur v2.x gérée ; `--json-v1` pour l'ancien format) |
| `goodbyedpi-control.exe --diagnose [--json]` | Élévation, architecture, fichiers intégrés, BFE, WinDivert et disponibilité du service géré (sans élévation requise) |
| `goodbyedpi-control.exe --probe URL [--json]` | Test WinHTTP direct sur TCP affichant les étapes DNS/TCP/TLS/HTTP (code de sortie `0` sur réponse HTTP, `1` en cas d'échec, `87` si arguments invalides) |
| `goodbyedpi-control.exe --compat-report URL` | Enregistre un JSON local anonymisé de compatibilité (omet l'URL, les adresses, les chemins et les noms de profil) |

Dans la zone de notification, ouvrez **Check connection…** et testez la même URL avant et après le changement de stratégie. Les résultats affichent la disponibilité WinDivert du service, le résultat de la dernière activation de stratégie, ainsi que les générations configurée et appliquée au début et à la fin de chaque test. Un test dont le processus de service ou la génération change, ou dont l'identité du service actif ne peut pas être confirmée, ne peut pas être comparé.

**Save comparison** inclut l'URL afin que vous puissiez continuer à tester la même cible après réouverture du fichier. **Open comparison** n'effectue aucune requête réseau. Utilisez **Export report** pour produire un JSON expurgé contenant les deux résultats et leur statut de comparaison. Il omet l'URL, les adresses, les chemins, les noms de profil et les identifiants de processus.

### Centre de contrôle et sauvegardes sélectives (v2.13)

**Overview** affiche l'état du déploiement, les contrôles d'essai, les vérifications de connexion, les réseaux et l'activité récente de cette fenêtre. Closed signifie qu'une boîte de dialogue ou un processus s'est terminé ; consultez le reçu et l'état actuel pour connaître le résultat. **Policy editor** conserve le brouillon pendant que vous naviguez. **Tools and recovery** regroupe l'historique, la restauration, les sauvegardes, les mises à jour et la réparation.

Choisissez **Policy backups and restore** sur une installation gérée v2.13+ ou exécutez `.\manage.ps1 Backups` en tant qu'administrateur. Sélectionnez 1 à 32 générations v3 natives, jusqu'à 16 Mio au total. Conservez ce fichier en lieu sûr : il contient les stratégies normalisées et les listes de domaines référencées sans binaires, identifiants de liaison ni données du registre. Pour restaurer, sélectionnez une génération et examinez les différences par rapport à la stratégie actuelle. Les paquets uniques existants fonctionnent toujours sans spécifier de génération.

```powershell
.\manage.ps1 History
.\manage.ps1 ExportBundle -BackupGeneration 3,5 -BundlePath .\backup.json
$plan = .\manage.ps1 PreviewImport -BundlePath .\backup.json -Generation 3
$plan | ConvertTo-Json -Depth 12
```

Remplacez les numéros d'exemple par des générations issues de History. Après examen, appliquez avec `.\manage.ps1 ImportBundle -BundlePath .\backup.json -Generation 3 -ExpectedGeneration $plan.ActiveGeneration -ExpectedReview $plan.ReviewToken`. Le gestionnaire revérifie la génération sélectionnée, le contenu et le déploiement actuel. Une restauration crée un nouveau déploiement utilisant le build installé ; aucun autre instantané n'est importé.

Les exigences versionnées de `packaging/release-checks.json` sont intégrées dans le gestionnaire. Les résultats facultatifs de `optional_checks` ne peuvent pas remplacer les vérifications obligatoires. La boîte de dialogue de mise à jour distingue GitHub Latest, SHA-256, Authenticode et la provenance. Elle ne vérifie pas automatiquement les attestations GitHub. Pour vérifier un ZIP publié depuis l'arborescence source avec une CLI GitHub authentifiée, exécutez `python tools/release.py verify-origin ARCHIVE.zip v2.13.0 COMMIT_SHA` avec le chemin réel de l'archive et le commit complet du tag vérifié indépendamment. Pour le workflow signé, ajoutez `--workflow signed-release`. Des attestations manquantes ou des erreurs de vérification laissent l'origine non confirmée.

### Centre de contrôle et éditeur de règles (v2.5)

Choisissez **Control center** dans le menu de notification ou exécutez `goodbyedpi-control.exe --dashboard`. Vérifiez la disponibilité du service, démarrez ou arrêtez le service, ouvrez Setup ou lancez un test de connexion. **Deployment history** ouvre le gestionnaire v2.5+ installé. Sélectionnez une génération enregistrée et examinez la restauration avant de l'accepter.

**New** démarre un brouillon local. **Open policy** lit un fichier v3 natif et ses listes de domaines. Les profils importés continuent d'utiliser les outils de profil existants. Ajoutez ou modifiez des règles, saisissez un domaine par ligne et utilisez **Move up** ou **Move down** pour modifier la priorité. Les exclusions l'emportent au sein de chaque règle. Un avertissement ne supprime jamais une règle ; un chevauchement peut être intentionnel. Une règle masquée n'a plus aucune correspondance restante après les règles précédentes.

**Save copy** demande un nouveau nom de dossier. Il écrit des listes normalisées et valide la stratégie générée. Les commentaires, les noms de fichiers de liste d'origine et les graphies en double ne sont pas conservés. Les répertoires existants ne sont jamais écrasés. Enregistrez les modifications avant de choisir **Try for 5 minutes** ou **Review and apply**. L'activation utilise le gestionnaire de service installé et nécessite l'approbation de l'administrateur. Un essai revient en arrière sauf confirmation.

Commandes hors ligne du contrôleur (sans activation du pilote) :

```powershell
.\goodbyedpi-control.exe --analyze-policy-json .\source\policy.ini
.\goodbyedpi-control.exe --copy-policy .\source\policy.ini .\new-folder
```

### Diagnostics d'installation et JSON de gestion (v2.9)

Ouvrez **Control center → Diagnose** depuis un paquet v2.9+ fiable et entièrement extrait. Vérifiez le chemin du script affiché avant d'accorder les droits administrateur. Ce point d'entrée fonctionne même si l'enregistrement du service installé ou le moteur est manquant. L'inspection lit les informations du service, du déploiement et des fichiers sans créer de fichiers d'installation, démarrer le moteur ni appliquer de récupération. Un examen et une approbation distincts sont nécessaires pour réparer une installation endommagée à l'aide du paquet d'origine correspondant.

```powershell
$r = .\manage.ps1 Diagnose -JsonV2 | ConvertFrom-Json
$r.data.State
$r.data.Files
$r.next_action
```

Une inspection réussie peut signaler `damaged`, `registration_missing`, `not_installed`, `stopped` ou `running`. L'état `running` décrit le service et les fichiers du paquet ; utilisez les vérifications de connexion pour tester le comportement réseau. Un déploiement en attente recommande `Recover`. Terminez toute stratégie temporaire avant de demander une réparation. Un échec d'inspection ou un verrou occupé n'autorise aucune modification.

La sortie `-Json` existante est inchangée. Pour les actions non interactives, utilisez `-JsonV2` seul pour recevoir une enveloppe unique contenant `schema_version`, `action`, `result`, `code`, `stage`, `retryable`, `next_action`, `message` et `data`. Les reçus d'opération et détails d'aperçu sont imbriqués dans `data`. Pour l'automatisation des processus, lisez stdout séparément de stderr et vérifiez le code de sortie. Une révision rejetée nécessite un nouvel aperçu et une nouvelle approbation. Ne rejouez jamais une écriture uniquement parce que `retryable` vaut true. Les erreurs de démarrage PowerShell, d'élévation et de liaison de paramètres surviennent avant que le gestionnaire ne puisse émettre du JSON.

### Mises à jour et réparation de l'installation (v2.8)

Ouvrez **Control center → Tools and recovery → Update and repair** ou exécutez `.\manage.ps1 Maintenance` depuis une fenêtre PowerShell avec élévation de privilèges. **Check for updates** interroge la dernière version stable de `0disoft/GoodbyeDPI`. Lisez les notes avant de télécharger. Le gestionnaire vérifie la somme de contrôle du ZIP, les empreintes d'actifs GitHub lorsqu'elles sont fournies, l'identité du build, l'architecture, le manifeste et les hachages de fichiers. Un rapport de vérification publié doit correspondre au ZIP. GitHub Latest, l'éditeur Authenticode et les contrôles de service signalés sont des signaux distincts. Les paquets non signés nécessitent une autorisation explicite avant que la validation du candidat n'exécute du code. Une installation signée ne peut pas basculer vers un paquet non signé.

Vérifiez la compatibilité de la stratégie et la nécessité d'un redémarrage avant de confirmer l'installation. Un service en cours d'exécution doit signaler sa disponibilité, sinon le gestionnaire tente une récupération. Un service arrêté reste arrêté. Fermez et rouvrez le contrôleur depuis la révision mise à jour. Utilisez `CheckUpdate -Json` pour une interrogation automatisée ; il ne télécharge jamais de paquet et ne lance jamais d'installation. Il n'y a pas de minuteur en arrière-plan par défaut.

**Diagnose and repair** compare les fichiers installés avec le manifeste local et vérifie l'enregistrement du service v3. Si le tableau de bord est indisponible, utilisez le paquet d'origine extrait et fiable en tant qu'administrateur.

```powershell
.\manage.ps1 CheckUpdate -Json
$plan = .\manage.ps1 PreviewRepair -Json | ConvertFrom-Json
$plan | ConvertTo-Json -Depth 6
```

Après avoir examiné le plan, fournissez exactement le paquet d'origine. Fermez les applications verrouillant les fichiers concernés et arrêtez le service si nécessaire.

```powershell
.\manage.ps1 Repair -PackageDirectory .\original -ExpectedReview $plan.ReviewToken -Json
```

La réparation ne restaure que les éléments manquants ou modifiés du manifeste et peut recréer un service manquant à l'état arrêté et manuel. Chaque remplacement de fichier est atomique. En cas d'interruption, prévisualisez à nouveau pour terminer les fichiers restants. Les fichiers de stratégie, liaisons réseau et l'historique restent intacts. Un manifeste manquant, une commande de service conflictuelle ou un historique d'activation incohérent nécessite une investigation manuelle. Utilisez `Recover` pour un déploiement interrompu.

À partir de la v2.8, le schéma 2 de `.verification.json` enregistre 15 vérifications, dont l'extension d'essai, la restauration d'historique, la liaison réseau, le transfert de paramètres et la réparation. Les rapports antérieurs utilisent le schéma 1. Le schéma des métadonnées de build reste à 1.

### Surveillance réseau et paramètres portables (v2.10)

Depuis le menu de notification de GoodbyeDPI, choisissez **Networks** et approuvez le gestionnaire installé. La liste affiche les profils Windows connectés et les liaisons hors ligne, leurs libellés de stratégie, le mode de bascule et le résultat le plus récent de cette session. Survolez pour voir les identifiants. Sélectionnez un profil connecté, saisissez des libellés facultatifs et cliquez sur **Bind active policy** pour enregistrer l'instantané v3 natif actuel. **Unbind** fonctionne également hors ligne. La correspondance utilise l'ID de profil local, même lorsque les noms d'affichage sont identiques.

**Keep monitoring when closed** est désactivé par défaut. Avec cette option activée, le moniteur élevé reste actif après la fermeture de la fenêtre. Rouvrez-le depuis la zone de notification. **Stop monitoring** ou la fermeture de l'icône de notification met fin à la session. Un tableau de bord autonome ou `./manage.ps1 WatchNetwork` ne surveille que tant que sa fenêtre est ouverte. Aucune tâche de démarrage n'est installée.

Le moniteur écoute les changements d'adresse, de disponibilité et d'alimentation et revérifie chaque minute. Il attend cinq secondes stables avant d'envisager un basculement. Le mode par défaut est une suggestion. Sélectionnez **Allow automatic live switching** avant de lier pour activer le mode automatique. Le basculement automatique exige un seul profil connecté, un déploiement inchangé et une stratégie compatible à chaud. Une stratégie temporaire bloque la visite. Un changement manuel est conservé jusqu'à une nouvelle visite. Pour basculer avec plusieurs réseaux, sélectionnez-en un et examinez manuellement le changement proposé. La stratégie du service s'applique à toute la machine.

Pour les scripts, utilisez `Networks -Json`, puis `BindNetwork -NetworkId <id> -NetworkAlias Home -PolicyLabel Primary` (`-Automatic` facultatif). Utilisez `CheckNetwork -NetworkId <id> -Json` et examinez la proposition renvoyée avant d'appeler `ApplyNetwork -NetworkId $p.NetworkId -ExpectedReview $p.Review.ReviewToken` pour une proposition stockée dans `$p`. Utilisez `UnbindNetwork -NetworkId <id>` pour la supprimer. Les libellés sont stockés avec la liaison machine et exclus des paquets exportés.

L'exportation crée un nouveau fichier JSON (schéma 1, jusqu'à 16 Mio) contenant les fichiers de stratégie normalisés et les listes de domaines. Les ID réseau, liaisons et binaires restent sur la machine. Les contrôles SHA-256 détectent les modifications de fichiers individuels mais ne peuvent pas authentifier l'expéditeur.

```powershell
.\manage.ps1 ExportBundle -BundlePath .\home.json
$r = .\manage.ps1 PreviewImport -BundlePath .\home.json -Json | ConvertFrom-Json
$r | ConvertTo-Json -Depth 12
```

Examinez la stratégie, les hachages de fichiers et la nécessité de redémarrage avant d'appliquer. Une génération ou une révision modifiée nécessite un nouvel aperçu.

```powershell
.\manage.ps1 ImportBundle -BundlePath .\home.json -ExpectedGeneration $r.ActiveGeneration -ExpectedReview $r.ReviewToken
```

Pour réutiliser des listes et des règles ordonnées entre variantes, enregistrez ceci sous `recipe.json`. Une variante peut remplacer `preset`, `unmatched` ou `observe-tls`. BuildPolicy valide les règles sélectionnées (jusqu'à 256) avec le contrôleur intégré et écrit un répertoire v3 autonome. Reconstruisez dans un nouveau répertoire pour intégrer vos modifications.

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

### Grandes stratégies (v2.12)

Les stratégies v3 natives, l'éditeur et les recettes acceptent jusqu'à 256 règles ordonnées. Les paquets peuvent contenir `policy.ini` et jusqu'à 512 fichiers de liste normalisés dans la limite d'octets existante. Mettez à jour le service et le contrôleur avant d'appliquer plus de 32 règles. Conservez un instantané comportant au plus 32 règles et restaurez-le avant de rétrograder vers la v2.11.

L'éditeur vérifie les conflits en arrière-plan. Après modification, il conserve les résultats antérieurs à la première position modifiée. Attendez la fin de **Analyzing rules...** avant d'examiner les conflits. Dans le moteur, les règles 33–256 utilisent des mots de 32 bits supplémentaires dans chaque compartiment d'index. Le budget combiné des compartiments reste de 256 Kio.

Utilisez `--large` avec `tests/compare-policy-benchmark.py` pour comparer également 33, 64, 128 et 256 règles avec la référence séquentielle du candidat. Avec un build précédent, `--require-targets` vérifie également la variation médiane en pourcentage sur neuf cas de recherche historiques par rapport à une limite de régression de 5 %. Dans une VM jetable, exécutez `tests/measure-live-reload.ps1` avec le répertoire du paquet, l'exécutable de test de charge et `-RuleCount 256 -SwitchCount 100` pour enregistrer les octets privés du processus par bascule et la croissance depuis la quatrième bascule. Les exécutions courtes ne permettent pas d'établir une stabilité mémoire à long terme.

### Expliquer un brouillon et comparer des vérifications répétées (v2.11)

Utilisez **Explain...** dans l'éditeur pour vérifier hors ligne une stratégie non enregistrée. Pour une stratégie enregistrée, exécutez `goodbyedpi-control.exe --trace-policy-json PATH\policy.ini tls example.org`. Les étapes indiquent pourquoi les règles ont été ignorées et s'arrêtent à la première correspondance. La requête n'établit aucune connexion.

Dans PowerShell avec élévation de privilèges, prévisualisez le candidat comme décrit ci-dessous. N'utilisez que des cibles GET répétables. Cinq échantillons effectuent dix requêtes par cible lors d'une bascule temporaire.

```powershell
.\manage.ps1 -Action ComparePolicy -SettingsDirectory .\candidate -TemporarySeconds 300 -Targets 'https://example.com/' -ExpectedStatus 200 -Samples 5 -Json | Set-Content .\comparison.json -Encoding UTF8
.\manage.ps1 -Action SupportReport -ReportPath .\support.json -IncludeRuntime -ComparisonPath .\comparison.json -Json
```

Un échantillon conserve le schéma 1. Avec 2–9 échantillons, le schéma 2 signale le taux de réussite de chaque côté, la médiane et le p95 au rang le plus proche sur l'ensemble des tentatives, échecs inclus. À cette taille, p95 correspond au maximum. Avec au moins trois échantillons par côté, deux taux parfaits sont inchangés et un écart d'au moins 50 points de pourcentage indique une amélioration ou une dégradation. Les autres résultats sont non concluants. Cette heuristique ne permet pas d'établir un lien de causalité. Les changements détectés d'adresse ou de profil connecté invalident la comparaison. Appuyer sur Ctrl+C après activation laisse l'expiration de l'essai active.

SupportReport crée un nouveau fichier local contenant un résumé de l'installation. Choisissez indépendamment d'inclure les métriques d'exécution, un lot enregistré ou une comparaison (`-ComparisonPath`), ou un reçu de gestion (`-ReceiptPath`). Il sélectionne les champs sans copier d'URL, chemins ni messages libres. Vérifiez le fichier avant de le partager ; rien n'est envoyé.

### Vérifications multi-cibles et comparaison d'essai (v2.4)

`--probe-batch` accepte 1–12 URL HTTP(S) explicites. Il valide toute la liste avant d'effectuer des requêtes GET WinHTTP directes, avec trois vérifications simultanées et un délai limite de dix secondes par requête. Les redirections ne sont pas suivies. Un lot terminé renvoie du JSON dans l'ordre d'entrée et le code de sortie 0 même si des cibles échouent. Examinez chaque résultat et explication. Une entrée invalide renvoie 87. Appuyez sur Ctrl+C pour annuler en console.

```powershell
$urls = @('https://example.org/', 'https://example.com/')
.\goodbyedpi-control.exe --probe-batch @urls
$review = .\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -TemporarySeconds 300 -Json | ConvertFrom-Json
.\manage.ps1 -Action ComparePolicy -SettingsDirectory PATH -TemporarySeconds 300 -Targets $urls -ExpectedGeneration $review.ActiveGeneration -ExpectedReview $review.ReviewToken -Json | Set-Content -Encoding UTF8 comparison.json
```

Pour la comparaison, utilisez une session PowerShell élevée avec un service géré v2.4+ actif et une stratégie compatible à chaud. Examinez l'aperçu avant de poursuivre. Chaque URL est testée avant et après l'activation temporaire. N'utilisez que des cibles GET sûres et répétables. Le rapport omet les URL, adresses, chemins, noms de profil et ID de processus. Les lignes de commande et l'historique du shell peuvent encore contenir des URL, omettez donc les secrets.

Par défaut, une correspondance signifie HTTP 2xx. Utilisez `-ExpectedStatus 204` pour toutes les cibles ou `-ExpectedStatus 204,403` dans l'ordre d'entrée. Les changements indiquent des réponses observées, non leur cause. Omettez `-Json` et le tube de sortie pour voir le résumé et les commandes permettant de conserver, prolonger ou annuler l'essai. Un changement de service ou de génération pendant un test invalide la comparaison. L'annulation ou l'échec après activation laisse l'expiration d'origine en vigueur. Le gestionnaire ne confirme jamais automatiquement un essai.

### Stratégies gérées (`policy.ini`)

Fournissez un répertoire contenant `policy.ini` et des listes `.txt` relatives via `-SettingsDirectory PATH`, et validez-le hors ligne avec `goodbyedpi-control.exe --preview-policy-json PATH\policy.ini` :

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

- Les charges utiles TCP sortantes correspondent d'abord à la règle ayant la plus faible valeur `priority` (`inherit`, `pass` ou `http-host-case`) ; le trafic sans correspondance utilise `unmatched`.
- Prévisualisez et appliquez les mises à jour de stratégie uniquement avec activation à chaud (aucun redémarrage du service requis si `preset`, `observe-tls` et les filtres de capture restent inchangés) :

```powershell
.\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -Json
.\manage.ps1 -Action ActivatePolicy -SettingsDirectory PATH -ExpectedReview TOKEN -ExpectedGeneration GENERATION
```

Une modification à chaud prend effet lors de l'évaluation de stratégie suivante, y compris sur les connexions existantes. Elle ne peut pas modifier les paquets déjà traités. Utilisez `-Restart` pour forcer un redémarrage. Utilisez le gestionnaire v2.1 pour PreviewUpdate et Update : il convertit une copie de la stratégie v2 installée, compare les paramètres effectifs et les règles ordonnées, et redémarre un service actif. Rollback restaure le build précédent et la stratégie d'origine. Les profils importés nécessitent toujours un redémarrage.

### Stratégies temporaires et convergence (v2.1)

Sur un service géré v2.1+ actif, choisissez **Try policy for 5 minutes** dans la zone de notification ou spécifiez 10–86400 secondes pour une stratégie compatible à chaud. Le jeton de révision lie la durée. Modifier des paramètres nécessitant un redémarrage n'est pas pris en charge pendant un essai.

```powershell
$review = .\manage.ps1 -Action PreviewPolicy -SettingsDirectory PATH -TemporarySeconds 300 -Json | ConvertFrom-Json
$trial = .\manage.ps1 -Action ActivatePolicy -SettingsDirectory PATH -TemporarySeconds 300 -ExpectedReview $review.ReviewToken -ExpectedGeneration $review.ActiveGeneration -WaitForConvergence -Json | ConvertFrom-Json
```

Après vérification du résultat, choisissez **Keep temporary policy** ou exécutez `.\manage.ps1 -Action ConfirmPolicy -ExpectedGeneration $trial.AppliedGeneration` avant expiration. Utilisez `Rollback` pour terminer l'essai plus tôt. Les autres déploiements doivent attendre la confirmation ou la restauration. Le service conserve l'échéance UTC entre les redémarrages et restaure la stratégie précédente sous une nouvelle génération lorsque le verrou de gestion est disponible, y compris au démarrage si l'échéance est dépassée pendant l'arrêt.

`-WaitForConvergence` lors de l'activation ou d'une restauration de stratégie sur le même build attend que le moteur actif reconnaisse la génération configurée. L'activation temporaire attend toujours. Vérifiez `Converged` et `ExpiresAtUnixMs` dans le reçu JSON ou `policy.state`, `policy.converged` et `policy.expires_at_unix_ms` dans l'état du contrôleur. La convergence confirme uniquement l'activation locale ; vérifiez la connectivité séparément.

#### Prolonger un essai actif (v2.2)

Choisissez **Extend trial by 5 minutes** dans la zone de notification ou utilisez le dernier reçu d'essai. Le service ajoute du temps à l'échéance UTC existante sans redémarrer, publier une nouvelle génération ni modifier la cible de restauration. Il ne peut rester plus de 24 heures. Le gestionnaire rejette une demande répétée avec une échéance obsolète (`stale_expiry`). Actualisez la génération et l'expiration depuis l'état du contrôleur avant de réessayer.

```powershell
$trial = .\manage.ps1 -Action ExtendPolicy -ExpectedGeneration $trial.AppliedGeneration -ExpectedExpiryMs $trial.ExpiresAtUnixMs -TemporarySeconds 300 -Json | ConvertFrom-Json
```

Le service surveille la clé de registre du déploiement et planifie une vérification pour l'échéance de l'essai. Il revérifie au moins toutes les cinq secondes à l'état inactif et bascule vers une interrogation toutes les 250 ms lorsque les notifications sont indisponibles.

#### Instantanés de déploiement (v2.3)

Utilisez une session PowerShell élevée. Remplacez 42 par une génération plus ancienne issue de History. Une restauration compare le build et la stratégie sélectionnés au déploiement actif, puis publie une nouvelle génération. Un changement de build peut redémarrer le service. History liste les instantanés stockés, y compris les instantanés de récupération, et n'est pas un journal d'audit des activations réussies.

```powershell
.\manage.ps1 -Action History -Json
$review = .\manage.ps1 -Action PreviewRestore -Generation 42 -Json | ConvertFrom-Json
# Examinez $review avant de restaurer
.\manage.ps1 -Action Restore -Generation 42 -ExpectedGeneration $review.ActiveGeneration -ExpectedReview $review.ReviewToken -Json

$plan = .\manage.ps1 -Action PreviewPrune -KeepLast 10 -KeepGeneration 42 -Json | ConvertFrom-Json
# Examinez $plan avant de supprimer les instantanés et fichiers non référencés
.\manage.ps1 -Action Prune -KeepLast 10 -KeepGeneration 42 -ExpectedReview $plan.ReviewToken -Json
```

Le nettoyage est manuel et irréversible. Il exige un jeton d'aperçu correspondant, conserve les dix instantanés les plus récents par défaut, et protège le déploiement actif, sa cible de restauration, les révisions hébergeant des pilotes WinDivert enregistrés et les fichiers référencés par les instantanés conservés. Répétez tout épinglage supplémentaire (`-KeepGeneration 42,53`) à chaque aperçu et nettoyage. Terminez un essai ou récupérez un changement en attente avant de restaurer ou purger. Les anciennes installations uniquement basées sur les profils ne prennent pas en charge l'historique.

Le développement utilise des scripts privés dans `packaging/management`. L'empaquetage les intègre dans un unique `manage.ps1` avant le hachage et la signature.

Dans la v1.4.0, l'aperçu de stratégie native inclut `reload_contract.comparison_key`. Le gestionnaire et le moteur actif comparent le même préréglage, le paramètre d'observateur TLS et les filtres de capture compilés. Un moteur actif dont l'aperçu omet la clé de comparaison applique les changements de stratégie via un redémarrage du service.

Pour voir quelle règle correspond à un hôte, exécutez `goodbyedpi-control.exe --explain-policy-json PATH\policy.ini http "Example.test.:443"`. Utilisez `tls` avec un nom de serveur, ou omettez l'hôte pour vérifier le comportement par défaut pour un nom d'hôte indisponible. Le JSON signale la règle sélectionnée et sa priorité, ou le mode de stratégie sans correspondance. Pour un profil importé, `inherit` délègue aux paramètres existants du profil. La commande utilise la DLL WinDivert intégrée pour validation et s'exécute hors ligne sans charger le pilote.

Utilisez `-Json` avec `Install`, `Update`, `ActivatePolicy`, `Rollback` ou `Recover` pour obtenir un résultat d'opération versionné. `RequestedGeneration`, `ConfiguredGeneration` et `AppliedGeneration` sont des chaînes décimales lorsqu'elles sont connues. Pour un service arrêté ou non vérifié, `AppliedGeneration` est null. `Result` indique `applied`, `configured` (le service reste arrêté), `recovered`, `no_change` ou `failed`. `Code` indique `ok` ou une raison stable telle que `stale_review`, `stale_generation`, `policy_load_failed`, `restart_required` ou `activation_timeout`. `Recovery` indique `none`, `restored`, `committed` ou `failed`. Une activation rejetée peut signaler une génération appliquée différente après récupération. Les échecs conservent un code de sortie non nul et une erreur lisible sur stderr.

Depuis la v1.6.0, `goodbyedpi-control.exe --status --json` inclut `policy_activation.metrics` lorsque le moteur actif signale une activation à chaud. Les temps sont en microsecondes. `processing_us` commence lorsque le worker reçoit la requête, puis couvre la préparation, l'attente de verrou et le travail sous verrou. Le schéma 3 signale `policy.configured_generation` et `policy.active_generation` séparément ; ce dernier vaut null tant qu'un moteur actif n'est pas vérifié. Les métriques d'emplacements et de suivi ont été retirées.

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
- **Correspondance de stratégie** : exécutez `goodbyedpi-benchmark.exe policy-lookup reference` et `goodbyedpi-benchmark.exe policy-lookup current` pour comparer première correspondance, dernière correspondance et absence de correspondance avec 1, 8 et 32 règles sur un défaut de cache.
- **Rechargement de stratégie sous charge** : compilez `service-load-test` et exécutez `tests/measure-live-reload.ps1 -PackageDirectory PATH -LoadTestEngine PATH\goodbyedpi-load-test.exe` dans une VM jetable avec élévation et un build non signé extrait pour la même architecture. Le banc capture le TCP sur le port de bouclage 17616 et maintient des flux IPv4 et IPv6 actifs sur quatre changements consécutifs pour des connexions établies et nouvelles. Le rapport inclut les échanges vérifiés, les temps du worker et le temps de gestion de bout en bout.
- **Versions standard** : exécutez **Verify and publish a GoodbyeDPI release** sur le tag correspondant à `src/version.h`. Il teste les ZIP x64 et x86 sur des VM Windows distinctes par rapport à la dernière version publiée et atteste exactement ces ZIP et les rapports `.verification.json`. Les rapports enregistrent le build Windows et l'architecture du système, l'architecture du paquet, le condensat du ZIP de référence et les vérifications dont démarrage/arrêt du service, mise à niveau/restauration et HTTP sur boucle locale IPv4/IPv6. Sélectionner `publish` publie aussi ces fichiers avec les sommes de contrôle et métadonnées de build.
- Vérifiez la provenance d'un ZIP de version standard ou de son rapport de vérification en remplaçant `TAG` par le tag de publication :
  ```sh
  gh attestation verify FILE -R 0disoft/GoodbyeDPI --signer-workflow 0disoft/GoodbyeDPI/.github/workflows/release.yml --source-ref refs/tags/TAG --deny-self-hosted-runners
  ```
- **Versions avec signature Authenticode** : déclenchez **Sign and verify a GoodbyeDPI release** depuis le tag correspondant à `src/version.h`, ou vérifiez les téléchargements signés avec :
  ```sh
  gh attestation verify ZIP -R 0disoft/GoodbyeDPI --signer-workflow 0disoft/GoodbyeDPI/.github/workflows/signed-release.yml --source-ref refs/tags/TAG --deny-self-hosted-runners
  ```

### Performances des stratégies (v2.6)

Les instantanés natifs comportant quatre règles ou plus vérifient directement la première règle, puis utilisent un index de suffixes pour réduire les candidats restants. Le stockage des compartiments est plafonné à 256 Kio par instantané. Le comparateur d'origine vérifie les candidats par ordre de priorité, exclusions comprises. Les petites stratégies et échecs d'allocation utilisent une recherche linéaire. La convergence couvre l'évaluation des stratégies ; un paquet évalué avant une bascule peut achever sa transmission ensuite.

```powershell
python tests/compare-policy-benchmark.py .\candidate\goodbyedpi-benchmark.exe --baseline .\baseline\goodbyedpi-benchmark.exe --repeats 7 --require-targets
```

Compilez le benchmark de paquets pour les deux versions avec la même architecture. Le rapport compare les coûts médians de recherche, le CPU par paquet, la mémoire privée et les temps de transition p95, et rejette les signatures divergentes. Sans `--baseline`, l'outil compare avec la recherche linéaire du même build. L'intégration continue utilise `--require-scaling` pour la dernière correspondance et l'échec sur 32 règles. Exécutez les objectifs absolus sur un hôte calme. Pour les mesures p95 en direct, exécutez `tests/measure-live-reload.ps1` dans une VM jetable avec `-RuleCount 32 -SwitchCount 20` pour chaque build, puis ajoutez `--live before.json after.json` à la comparaison.

## Problèmes connus

- **Cartes réseau Intel/Qualcomm Killer** : désactivez `Advanced Stream Detect` dans Killer Control Center ([détails](https://github.com/ValdikSS/GoodbyeDPI/issues/541#issuecomment-2296038239)).
- **Logiciel de trading QUIK** : lancez QUIK avant GoodbyeDPI ([détails](https://github.com/ValdikSS/GoodbyeDPI/issues/677#issuecomment-2390595606)).
- ~~Certaines piles SSL/TLS incapables de traiter les paquets ClientHello fragmentés ([#4](https://github.com/ValdikSS/GoodbyeDPI/issues/4), [#64](https://github.com/ValdikSS/GoodbyeDPI/issues/64))~~ — corrigé dans la v0.1.7.
- ~~Incompatibilité de l'antivirus ESET avec WinDivert ([#91](https://github.com/ValdikSS/GoodbyeDPI/issues/91))~~.

## Projets similaires et crédits

- Outils similaires : [zapret](https://github.com/bol-van/zapret) · [Green Tunnel](https://github.com/SadeghHayeri/GreenTunnel) · [DPI Tunnel (CLI](https://github.com/nomoresat/DPITunnel-cli) / [Android)](https://github.com/nomoresat/DPITunnel-android) · [PowerTunnel (Desktop](https://github.com/krlvm/PowerTunnel) / [Android)](https://github.com/krlvm/PowerTunnel-Android) · [SpoofDPI](https://github.com/xvzc/SpoofDPI) / [SpoofDPI-Platform](https://github.com/r3pr3ss10n/SpoofDPI-Platform) · [GhosTCP](https://github.com/macronut/ghostcp) · [ByeDPI](https://github.com/hufrea/byedpi) / [ByeDPIAndroid](https://github.com/dovecoteescapee/ByeDPIAndroid/) / [ByeByeDPI](https://github.com/romanvht/ByeByeDPI/) · [youtubeUnblock](https://github.com/Waujito/youtubeUnblock/)
- Crédits : @basil00 pour [WinDivert](https://github.com/basil00/Divert), ainsi que les contributeurs de [BlockCheck](https://github.com/ValdikSS/blockcheck).
