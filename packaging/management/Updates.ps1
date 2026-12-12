# Only request metadata and assets from the fixed upstream. Do not inherit user credentials.
function Save-OfficialFile([uri] $Uri, [string] $Path, [long] $Limit) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    for ($hop = 0; $hop -lt 5; ++$hop) {
        if ($Uri.Scheme -ne 'https' -or !$Uri.IsDefaultPort -or $Uri.UserInfo -or
            $Uri.Host -notin 'api.github.com','github.com','release-assets.githubusercontent.com','objects.githubusercontent.com') {
            throw 'Unexpected release download host.'
        }
        $request = [Net.HttpWebRequest]::Create($Uri)
        $request.AllowAutoRedirect = $false
        $request.UserAgent = 'GoodbyeDPI-Update'
        $request.Timeout = 15000
        $request.ReadWriteTimeout = 15000
        $response = $request.GetResponse()
        try {
            if ([int]$response.StatusCode -in 301,302,303,307,308) {
                $Uri = [uri]::new($Uri, $response.Headers['Location'])
                continue
            }
            if ([int]$response.StatusCode -ne 200 -or $response.ContentLength -gt $Limit) { throw 'Invalid download size or status.' }
            $stream = $response.GetResponseStream()
            $file = [IO.File]::Open($Path,'CreateNew','Write','None')
            try {
                $buffer = [byte[]]::new(65536)
                while (($n = $stream.Read($buffer,0,$buffer.Length)) -gt 0) {
                    if ($file.Length + $n -gt $Limit -or $clock.Elapsed.TotalSeconds -gt 90) { throw 'Release download limit reached.' }
                    $file.Write($buffer,0,$n)
                }
                if (!$file.Length -or ($response.ContentLength -ge 0 -and $file.Length -ne $response.ContentLength)) {
                    throw 'Incomplete release download.'
                }
            } finally { $file.Dispose() }
            return
        } finally { $response.Dispose() }
    }
    throw 'Too many redirects.'
}

function Get-OfficialRelease($Installed, $Release) {
    $tag = $Release.tag_name
    if ($tag -isnot [string] -or $tag -cnotmatch '\Av[0-9]+\.[0-9]+\.[0-9]+\z' -or
        $Release.draft -ne $false -or $Release.prerelease -ne $false -or $Installed.architecture -cnotin 'x64','x86') {
        throw 'Invalid stable release metadata.'
    }
    $name = "goodbyedpi-$tag-windows-$($Installed.architecture)"
    $assets = @{}
    foreach ($asset in $Release.assets) {
        if ($asset.name -cin "$name.zip","$name.zip.sha256","$name.build.json","$name.verification.json") {
            if ($assets.ContainsKey($asset.name)) { throw 'Duplicate release asset.' }
            $assets[$asset.name] = $asset.digest
        }
    }
    [pscustomobject]@{
        SchemaVersion = 1; Installed = $Installed.version; Latest = $tag; Architecture = $Installed.architecture
        Available = [version]$tag.Substring(1) -gt [version]$Installed.version.Substring(1)
        Notes = [string]$Release.body; Name = $name; Assets = $assets
        Page = "https://github.com/0disoft/GoodbyeDPI/releases/tag/$tag"
    }
}

function Expand-OfficialArchive([string] $Archive, [string] $Destination, [string] $Arch) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $allowed = $packageFiles + @($manifestName,$sealName)
    if ($Arch -ceq 'x86') { $allowed += 'WinDivert32.sys' }
    $zip = [IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        $seen = @{}
        $size = 0L
        foreach ($entry in $zip.Entries) {
            $size += $entry.Length
            if ($entry.FullName -cnotin $allowed -or $seen[$entry.FullName] -or $size -gt 128MB) {
                throw 'Unexpected, duplicate or oversized ZIP entry.'
            }
            $seen[$entry.FullName] = $true
            $stream = $entry.Open()
            try {
                $out = [IO.File]::Open((Join-Path $Destination $entry.FullName),'CreateNew','Write','None')
                try {
                    $buffer = [byte[]]::new(65536)
                    while (($n = $stream.Read($buffer,0,$buffer.Length)) -gt 0) {
                        if ($out.Length + $n -gt $entry.Length) { throw 'ZIP length mismatch.' }
                        $out.Write($buffer,0,$n)
                    }
                    if ($out.Length -ne $entry.Length) { throw 'Incomplete ZIP entry.' }
                } finally { $out.Dispose() }
            } finally { $stream.Dispose() }
        }
    } finally { $zip.Dispose() }
}

function Receive-OfficialRelease($Offer, [string] $Directory) {
    $name = $Offer.Name
    $base = "https://github.com/0disoft/GoodbyeDPI/releases/download/$($Offer.Latest)"
    foreach ($suffix in '.zip.sha256','.build.json','.verification.json','.zip') {
        $asset = $name + $suffix
        if (!$Offer.Assets.ContainsKey($asset)) {
            if ($suffix -eq '.verification.json') { continue }
            throw "Missing release asset: $asset"
        }
        $limit = if ($suffix -eq '.zip') { 64MB } else { 1MB }
        $path = Join-Path $Directory $asset
        Save-OfficialFile "$base/$asset" $path $limit
        $hash = (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant()
        if ($Offer.Assets[$asset] -and $Offer.Assets[$asset] -cne "sha256:$hash") { throw "GitHub asset digest mismatch: $asset" }
    }
    $sum = [IO.File]::ReadAllText((Join-Path $Directory "$name.zip.sha256")).TrimEnd()
    $metadata = Get-Content -LiteralPath (Join-Path $Directory "$name.build.json") -Raw | ConvertFrom-Json
    if ($metadata.schema_version -ne 1 -or $sum -cne "$hash  $name.zip" -or $metadata.archive -cne "$name.zip" -or $metadata.sha256 -cne $hash -or
        $metadata.version -cne $Offer.Latest -or $metadata.architecture -cne $Offer.Architecture -or
        $metadata.source_commit -cnotmatch '^[0-9a-f]{40}$') { throw 'Release metadata or checksum mismatch.' }
    $evidence = 'not published'
    $report = Join-Path $Directory "$name.verification.json"
    if (Test-Path -LiteralPath $report) {
        $proof = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
        foreach ($key in 'archive','sha256','source_commit','version','architecture') {
            if ($proof.$key -cne $metadata.$key) { throw 'Verification report does not match the ZIP.' }
        }
        $required = @('driver_open_close','service_start_stop','managed_upgrade_rollback','standard_user_status',
                      'ipv4_loopback_http','ipv6_loopback_http','live_policy_reload','temporary_policy','trial_extension',
                      'history_restore_prune','policy_comparison','network_binding','settings_transfer','reviewed_update','installation_repair')
        if ($proof.schema_version -ne 2 -or $proof.checks -isnot [array] -or $proof.checks.Count -ne $required.Count -or
            ($required | Where-Object { $_ -cnotin $proof.checks })) { throw 'Incomplete release evidence.' }
        $evidence = '15 checks reported for this ZIP'
    }
    $destination = Join-Path $Directory 'package'
    New-Item -ItemType Directory -Path $destination | Out-Null
    Expand-OfficialArchive (Join-Path $Directory "$name.zip") $destination $Offer.Architecture
    $paths = @{ Directory = $destination; Engine = Join-Path $destination 'goodbyedpi.exe' }
    Test-ReleasePayload $paths -RequireManifest
    $manifest = Get-Content -LiteralPath (Join-Path $destination $manifestName) -Raw | ConvertFrom-Json
    foreach ($key in 'source_commit','version','architecture') {
        if ($manifest.$key -cne $metadata.$key) { throw 'Package manifest does not match the release.' }
    }
    [pscustomobject]@{ Directory = $destination; Publisher = Get-ReleasePublisher $paths; Evidence = $evidence; SHA256 = $hash }
}
