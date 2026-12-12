# Run on a disposable elevated Windows VM.
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string] $PreviousPackage,
    [Parameter(Mandatory)][string] $CurrentPackage,
    [Parameter(Mandatory)][ValidateSet('x64','x86')][string] $Architecture,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string] $SourceCommit,
    [ValidatePattern('^[0-9a-fA-F]{40}$')][string] $SignerThumbprint,
    [string] $EvidencePath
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
if ($previous.Name -cnotmatch "^goodbyedpi-(v[0-9]+\.[0-9]+\.[0-9]+)-windows-$Architecture\.zip$") {
    throw 'Choose a different earlier release with the same architecture.'
}
$priorVersion = $Matches[1]
if ([version]$priorVersion.Substring(1) -ge [version]$build.version.Substring(1)) {
    throw 'The previous package version must precede the candidate.'
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
$workspace = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ('gdpi-release-' + [Guid]::NewGuid().ToString('N')))
$before = Join-Path $workspace.FullName 'previous'
$after = Join-Path $workspace.FullName 'current'
[IO.Compression.ZipFile]::ExtractToDirectory($previous.FullName, $before)
[IO.Compression.ZipFile]::ExtractToDirectory($current.FullName, $after)

$completed = [Collections.Generic.List[string]]::new()
. "$PSScriptRoot\..\packaging\management\ReleaseChecks.ps1"
$spec = Get-ReleaseChecks $build.version
$optional = @()
$checks = @('driver_open_close', 'service_start_stop')
& "$PSScriptRoot\live-service.ps1" -Executable (Join-Path $after 'goodbyedpi.exe')
$allowUnsigned = !$SignerThumbprint -and [version]$build.version.Substring(1) -ge [version]'0.15'
if ([version]$build.version.Substring(1) -ge [version]'1.0') {
    & "$PSScriptRoot\live-policy.ps1" -PreviousPackage $before -CurrentPackage $after -AllowUnsignedCandidate:$allowUnsigned -CompletedChecks $completed
    $checks += @('managed_upgrade_rollback', 'standard_user_status', 'ipv4_loopback_http', 'ipv6_loopback_http')
    if ([version]$build.version.Substring(1) -ge [version]'1.1') {
        & "$PSScriptRoot\live-reload.ps1" -CurrentPackage $after -AllowUnsignedCandidate:$allowUnsigned -CompletedChecks $completed
        $checks += 'live_policy_reload'
        if ($spec.Schema -ge 2) {
            $optional = @($completed | Where-Object { $_ -cin $spec.Optional })
            $checks += @($completed | Where-Object { $_ -cnotin $spec.Optional })
        }
    }
} else {
    & "$PSScriptRoot\live-management.ps1" -PreviousPackage $before -CurrentPackage $after `
        -ExpectedFileVersion ($build.version.Substring(1) + '.0') -AllowUnsignedCandidate:$allowUnsigned
    $checks += 'managed_upgrade_rollback'
}
if ((Get-FileHash -LiteralPath $current.FullName -Algorithm SHA256).Hash -ne $build.sha256 -or
    (Get-FileHash -LiteralPath $previous.FullName -Algorithm SHA256).Hash -ne $oldDigest) {
    throw 'A package changed during live verification.'
}
Assert-ReleaseChecks $spec ([pscustomobject]@{ schema_version = $spec.Schema; checks = $checks; optional_checks = $optional })
if ($EvidencePath) {
    $windows = Get-CimInstance -ClassName Win32_OperatingSystem
    $registryVersion = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    [ordered]@{
        schema_version = $spec.Schema
        version = $build.version
        architecture = $Architecture
        source_commit = $SourceCommit
        archive = $current.Name
        sha256 = $build.sha256
        previous = [ordered]@{ version = $priorVersion; archive = $previous.Name; sha256 = $oldDigest }
        windows = [ordered]@{
            version = $windows.Version
            build = $windows.BuildNumber
            revision = $registryVersion.UBR
            architecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
        }
        checks = $checks
        optional_checks = $optional
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $EvidencePath -Encoding ASCII
}
Write-Output "Release compatibility checks passed for $($build.archive)."
