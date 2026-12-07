param(
    [Parameter(Mandatory)][string] $Package,
    [Parameter(Mandatory)][ValidateSet('x64','x86')][string] $Architecture,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string] $SourceCommit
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
try {
    $zip = [IO.Compression.ZipFile]::OpenRead($archive.FullName)
    foreach ($name in 'goodbyedpi.exe','goodbyedpi-control.exe') {
        $entry = $zip.GetEntry($name)
        if (!$entry) { throw "Missing $name in $($archive.Name)." }
        $file = Join-Path $temp.FullName $name
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $file)
        $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($file)
        if ($version.ProductVersion -ne $expectedVersion -or $version.FileVersion -ne $expectedVersion) {
            throw "$name does not report product and file version $expectedVersion."
        }
    }
} finally {
    if ($zip) { $zip.Dispose() }
    foreach ($name in 'goodbyedpi.exe','goodbyedpi-control.exe') {
        [IO.File]::Delete((Join-Path $temp.FullName $name))
    }
    [IO.Directory]::Delete($temp.FullName)
}
$build
