# Run on a disposable elevated Windows VM.
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string] $PreviousPackage,
    [Parameter(Mandatory)][string] $CurrentPackage,
    [Parameter(Mandatory)][ValidateSet('x64','x86')][string] $Architecture,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string] $SourceCommit,
    [ValidatePattern('^[0-9a-fA-F]{40}$')][string] $SignerThumbprint
)

$ErrorActionPreference = 'Stop'
$previous = Get-Item -LiteralPath $PreviousPackage
$current = Get-Item -LiteralPath $CurrentPackage
$verification = @{ Package = $current.FullName; Architecture = $Architecture; SourceCommit = $SourceCommit }
if ($SignerThumbprint) { $verification.SignerThumbprint = $SignerThumbprint }
$build = & "$PSScriptRoot\verify-package.ps1" @verification
$oldSum = (Get-Content -LiteralPath ($previous.FullName + '.sha256') -Raw).TrimEnd()
$oldDigest = (Get-FileHash -LiteralPath $previous.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
if ($oldSum -cne "$oldDigest  $($previous.Name)") {
    throw "Previous package checksum mismatch: $($previous.Name)"
}
if ($previous.Name -cnotmatch "-windows-$Architecture\.zip$" -or $previous.Name -ceq $current.Name) {
    throw 'Choose a different earlier release with the same architecture.'
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
$workspace = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ('gdpi-release-' + [Guid]::NewGuid().ToString('N')))
$before = Join-Path $workspace.FullName 'previous'
$after = Join-Path $workspace.FullName 'current'
[IO.Compression.ZipFile]::ExtractToDirectory($previous.FullName, $before)
[IO.Compression.ZipFile]::ExtractToDirectory($current.FullName, $after)

& "$PSScriptRoot\live-service.ps1" -Executable (Join-Path $after 'goodbyedpi.exe')
$allowUnsigned = !$SignerThumbprint -and [version]$build.version.Substring(1) -ge [version]'0.15'
if ([version]$build.version.Substring(1) -ge [version]'1.0') {
    & "$PSScriptRoot\live-policy.ps1" -PreviousPackage $before -CurrentPackage $after -AllowUnsignedCandidate:$allowUnsigned
    if ([version]$build.version.Substring(1) -ge [version]'1.1') {
        & "$PSScriptRoot\live-reload.ps1" -CurrentPackage $after -AllowUnsignedCandidate:$allowUnsigned
    }
} else {
    & "$PSScriptRoot\live-management.ps1" -PreviousPackage $before -CurrentPackage $after `
        -ExpectedFileVersion ($build.version.Substring(1) + '.0') -AllowUnsignedCandidate:$allowUnsigned
}
Write-Output "Release compatibility checks passed for $($build.archive)."
