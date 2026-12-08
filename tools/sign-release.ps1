#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $Package,
    [Parameter(Mandatory)][ValidateSet('x64','x86')][string] $Architecture,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string] $SourceCommit,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{40}$')][string] $SignerThumbprint,
    [Parameter(Mandatory)][uri] $TimestampServer,
    [Parameter(Mandatory)][string] $OutputDirectory,
    [string] $SignTool = 'signtool.exe',
    [switch] $MachineStore
)

$ErrorActionPreference = 'Stop'
if (!$TimestampServer.IsAbsoluteUri -or $TimestampServer.Scheme -ne 'https' -or
    !$TimestampServer.Host -or $TimestampServer.UserInfo) {
    throw 'An HTTPS RFC 3161 timestamp server is required.'
}
$archive = Get-Item -LiteralPath $Package
$root = Split-Path -Parent $PSScriptRoot
$verify = Join-Path $root 'tests\verify-package.ps1'
$build = & $verify -Package $archive.FullName -Architecture $Architecture -SourceCommit $SourceCommit
$executable = (Get-Command $SignTool -CommandType Application -ErrorAction Stop).Source
$store = if ($MachineStore) { 'LocalMachine' } else { 'CurrentUser' }
$certificate = Get-Item -LiteralPath "Cert:\$store\My\$SignerThumbprint"
if (!$certificate.HasPrivateKey) { throw 'The configured code-signing certificate has no accessible private key.' }

$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$destination = Join-Path $output $build.archive
if (($archive.FullName -ieq $destination) -or (Test-Path -LiteralPath $destination)) {
    throw 'Choose a fresh output directory for the signed package.'
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
$stage = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ('gdpi-sign-' + [Guid]::NewGuid().ToString('N')))
$files = 'goodbyedpi.exe','goodbyedpi-control.exe','manage.ps1'
$cache = Join-Path $stage.FullName 'cache'
$candidate = Join-Path $stage.FullName 'candidate'
$seal = Join-Path $stage.FullName 'package-integrity.psd1'
try {
    $zip = [IO.Compression.ZipFile]::OpenRead($archive.FullName)
    try {
        foreach ($file in $files) {
            $entry = $zip.GetEntry($file)
            if (!$entry) { throw "Missing signing input $file." }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $stage.FullName $file))
        }
    } finally {
        $zip.Dispose()
    }
    $arguments = @('sign','/fd','SHA256','/sha1',$SignerThumbprint,'/tr',
        $TimestampServer.AbsoluteUri,'/td','SHA256')
    if ($MachineStore) { $arguments += '/sm' }
    foreach ($name in $files) {
        $file = Join-Path $stage.FullName $name
        & $executable @arguments $file
        if ($LASTEXITCODE) { throw "Authenticode signing failed for $name (exit $LASTEXITCODE)." }
    }

    New-Item -ItemType Directory -Path $cache | Out-Null
    $packager = Join-Path $PSScriptRoot 'release.py'
    $packageArguments = @($packager, 'package', $cache, (Join-Path $stage.FullName 'goodbyedpi.exe'),
        $Architecture, $candidate, '--source-commit', $SourceCommit,
        '--management-script', (Join-Path $stage.FullName 'manage.ps1'))
    & python @packageArguments
    if ($LASTEXITCODE) { throw "Signed package creation failed (exit $LASTEXITCODE)." }
    $bundle = [IO.Compression.ZipFile]::OpenRead((Join-Path $candidate $build.archive))
    try {
        $manifest = $bundle.GetEntry('package-manifest.json').Open()
        try { $digest = (Get-FileHash -InputStream $manifest -Algorithm SHA256).Hash.ToLowerInvariant() }
        finally { $manifest.Dispose() }
    } finally {
        $bundle.Dispose()
    }
    @("# SHA256: $digest", '@{}') | Set-Content -LiteralPath $seal -Encoding ASCII
    & $executable @arguments $seal
    if ($LASTEXITCODE) { throw "Authenticode signing failed for the manifest digest (exit $LASTEXITCODE)." }
    & python @packageArguments --manifest-seal $seal
    if ($LASTEXITCODE) { throw "Sealed package creation failed (exit $LASTEXITCODE)." }
    $signed = @{ Package = Join-Path $candidate $build.archive; Architecture = $Architecture
        SourceCommit = $SourceCommit; SignerThumbprint = $SignerThumbprint }
    & $verify @signed | Out-Null
    New-Item -ItemType Directory -Path $output -Force | Out-Null
    foreach ($name in ($build.archive + '.sha256'), ([IO.Path]::ChangeExtension($build.archive, '.build.json')), $build.archive) {
        [IO.File]::Move((Join-Path $candidate $name), (Join-Path $output $name))
    }
} finally {
    foreach ($file in $files) { [IO.File]::Delete((Join-Path $stage.FullName $file)) }
    # All nested content was created beneath this random temporary directory.
    $path = [IO.Path]::GetFullPath($stage.FullName)
    $parent = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')
    if ([IO.Path]::GetDirectoryName($path) -ieq $parent -and [IO.Path]::GetFileName($path) -cmatch '^gdpi-sign-[0-9a-f]{32}$') {
        [IO.Directory]::Delete($path, $true)
    }
}
