param(
    [Parameter(Mandatory)][string] $Package,
    [Parameter(Mandatory)][ValidateSet('x64','x86')][string] $Architecture,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string] $SourceCommit,
    [ValidatePattern('^[0-9a-fA-F]{40}$')][string] $SignerThumbprint
)

$ErrorActionPreference = 'Stop'
$archive = Get-Item -LiteralPath $Package
$metadataPath = [IO.Path]::ChangeExtension($archive.FullName, '.build.json')
$build = Get-Content -LiteralPath $metadataPath -Raw | ConvertFrom-Json
if ($build.schema_version -ne 1 -or $build.version -cnotmatch '^v\d+\.\d+\.\d+$' -or
    $build.source_commit -cne $SourceCommit -or $build.architecture -cne $Architecture -or
    $build.archive -cne $archive.Name -or $archive.Name -cne "goodbyedpi-$($build.version)-windows-$Architecture.zip" -or
    $build.sha256 -cnotmatch '^[0-9a-f]{64}$') {
    throw "Build metadata does not identify the expected package: $metadataPath"
}
$checksum = (Get-Content -LiteralPath ($archive.FullName + '.sha256') -Raw).TrimEnd()
if ($checksum -cne "$($build.sha256)  $($archive.Name)" -or
    (Get-FileHash -LiteralPath $archive.FullName -Algorithm SHA256).Hash -ne $build.sha256) {
    throw "Package checksum mismatch: $($archive.Name)"
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
$temp = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ('gdpi-pe-' + [Guid]::NewGuid().ToString('N')))
$zip = $null
$expectedVersion = $build.version.Substring(1) + '.0'
$sealName = 'package-integrity.psd1'
$sealRequired = $SignerThumbprint -and [version]$build.version.Substring(1) -ge [version]'0.15'
$executables = @('goodbyedpi.exe','goodbyedpi-control.exe')
$verifiedFiles = if ($SignerThumbprint) { $executables + 'manage.ps1' } else { $executables }
if ($sealRequired) { $verifiedFiles += $sealName }
try {
    $zip = [IO.Compression.ZipFile]::OpenRead($archive.FullName)
    if ([version]$build.version.Substring(1) -ge [version]'0.9') {
        $manifestEntry = $zip.GetEntry('package-manifest.json')
        if (!$manifestEntry) { throw 'Missing package-manifest.json.' }
        $reader = [IO.StreamReader]::new($manifestEntry.Open())
        try { $manifest = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
        if ($manifest.schema_version -ne 1 -or $manifest.version -cne $build.version -or
            $manifest.source_commit -cne $build.source_commit -or $manifest.architecture -cne $Architecture) {
            throw 'The package manifest and build metadata disagree.'
        }
        $files = @($manifest.files.PSObject.Properties)
        $extraEntries = if ($zip.GetEntry($sealName)) { 2 } else { 1 }
        if ($files.Count + $extraEntries -ne $zip.Entries.Count) {
            throw 'The package manifest does not cover the ZIP.'
        }
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            if ($sealRequired) {
                $stream = $manifestEntry.Open()
                try { $manifestHash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '').ToLowerInvariant() }
                finally { $stream.Dispose() }
            }
            foreach ($file in $files) {
                $entry = $zip.GetEntry($file.Name)
                if (!$entry -or $entry.FullName -cin $manifestEntry.FullName,$sealName) {
                    throw "Unexpected entry $($file.Name)."
                }
                $stream = $entry.Open()
                try { $hash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '').ToLowerInvariant() }
                finally { $stream.Dispose() }
                if ($hash -cne $file.Value) { throw "Manifest checksum mismatch: $($file.Name)." }
            }
        } finally {
            $sha.Dispose()
        }
    }
    foreach ($name in $verifiedFiles) {
        $entry = $zip.GetEntry($name)
        if (!$entry) { throw "Missing $name in $($archive.Name)." }
        $file = Join-Path $temp.FullName $name
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $file)
        if ($name -in $executables) {
            $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($file))
            try {
                if ($reader.ReadUInt16() -ne 0x5a4d) { throw "Invalid DOS header: $name" }
                $reader.BaseStream.Position = 60
                $reader.BaseStream.Position = $reader.ReadUInt32()
                $machine = if ($Architecture -ceq 'x64') { 0x8664 } else { 0x14c }
                if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne $machine) {
                    throw ('The executable architecture does not match {0}: {1}' -f $Architecture, $name)
                }
            } finally { $reader.Dispose() }
            $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($file)
            if ($version.ProductVersion -ne $expectedVersion -or $version.FileVersion -ne $expectedVersion) {
                throw "$name does not report product and file version $expectedVersion."
            }
        }
        if ($SignerThumbprint) {
            $signature = Get-AuthenticodeSignature -LiteralPath $file
            if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
                $signature.SignerCertificate.Thumbprint -ne $SignerThumbprint -or !$signature.TimeStamperCertificate) {
                throw "$name requires a valid embedded, timestamped Authenticode signature from $SignerThumbprint."
            }
            if ($name -ceq $sealName -and (Get-Content -LiteralPath $file -TotalCount 1) -cne "# SHA256: $manifestHash") {
                throw 'The signed package integrity file does not match the manifest.'
            }
        }
    }
} finally {
    if ($zip) { $zip.Dispose() }
    foreach ($name in $verifiedFiles) {
        [IO.File]::Delete((Join-Path $temp.FullName $name))
    }
    [IO.Directory]::Delete($temp.FullName)
}
$build
