param([Parameter(Mandatory)][string] $Archive)
$ErrorActionPreference = 'Stop'
foreach ($part in 'Service','Package','ReleaseChecks','Updates') { . "$PSScriptRoot\..\packaging\management\$part.ps1" }
$packageFiles = @('goodbyedpi.exe','WinDivert.dll','WinDivert64.sys','LICENSE','WinDivert-LICENSE.txt',
    'THIRD_PARTY_NOTICES.txt','WinDivert-2.2.0-source.tar.gz','goodbyedpi-control.exe','README.md','start.cmd','manage.ps1')
$sealName = 'package-integrity.psd1'
$manifestName = 'package-manifest.json'
foreach ($tag in 'v1.9.0','v2.8.0','v2.13.0') {
    $spec = Get-ReleaseChecks $tag
    $expectedCount = if ($tag -eq 'v1.9.0') { 7 } else { 15 }
    if ($spec.Required.Count -ne $expectedCount) { throw 'Unexpected release check count.' }
    $proof = [pscustomobject]@{ schema_version=$spec.Schema; checks=$spec.Required; optional_checks=@('future_check') }
    Assert-ReleaseChecks $spec $proof
    $proof.optional_checks = @($spec.Required[0])
    try { Assert-ReleaseChecks $spec $proof; throw 'Repeated check accepted.' }
    catch { if ($_.Exception.Message -notmatch 'duplicate release check') { throw } }
    $proof.checks = @($spec.Required | Select-Object -Skip 1)
    try { Assert-ReleaseChecks $spec $proof; throw 'Optional check replaced a required check.' }
    catch { if ($_.Exception.Message -notmatch 'Incomplete release evidence') { throw } }
}
$zip = Get-Item -LiteralPath $Archive
$build = Get-Content -LiteralPath ([IO.Path]::ChangeExtension($zip.FullName,'.build.json')) -Raw | ConvertFrom-Json
$release = @{ tag_name = $build.version; draft = $false; prerelease = $false; body = 'Fixture'; assets = @() }
foreach ($suffix in '.zip','.zip.sha256','.build.json') {
    $leaf = $zip.BaseName + $suffix
    $digest = (Get-FileHash -LiteralPath (Join-Path $zip.DirectoryName $leaf)).Hash.ToLowerInvariant()
    $release.assets += @{ name = $leaf; digest = "sha256:$digest" }
}
$installed = @{ version = 'v1.9.0'; architecture = $build.architecture }
$offer = Get-OfficialRelease $installed $release
if (!$offer.Available -or $offer.Name -cne $zip.BaseName) { throw 'Missed stable release.' }
$installed.version = $build.version
if ((Get-OfficialRelease $installed $release).Available) { throw 'Reoffered current version.' }
$release.prerelease = $true
try { Get-OfficialRelease $installed $release; throw 'Accepted prerelease.' }
catch { if ($_.Exception.Message -notmatch 'Invalid stable') { throw } }
try { Save-OfficialFile 'https://example.invalid/asset' 'never' 1; throw 'Accepted external asset host.' }
catch { if ($_.Exception.Message -notmatch 'Unexpected release download host') { throw } }

# Replace only HTTP. Exercise the real downloader's archive, manifest and publisher checks.
function Save-OfficialFile([uri] $Uri, [string] $Path, [long] $Limit) {
    $leaf = $Uri.Segments[-1]
    if ($Uri.AbsoluteUri -cne "https://github.com/0disoft/GoodbyeDPI/releases/download/$($build.version)/$leaf") {
        throw 'Unexpected release URL.'
    }
    [IO.File]::Copy((Join-Path $zip.DirectoryName $leaf),$Path)
}
$work = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString('N')))
try {
    $result = Receive-OfficialRelease $offer $work.FullName
    if ($result.SourceCommit -cne $build.source_commit -or $result.Provenance -cne 'Not verified locally' -or
        $result.SHA256 -cne $build.sha256 -or $result.Evidence -ne 'not published' -or
        !(Test-Path -LiteralPath (Join-Path $result.Directory 'manage.ps1'))) { throw 'Incorrect package result.' }
    $bad = New-Item -ItemType Directory -Path (Join-Path $work.FullName 'bad')
    $offer.Assets[$zip.Name] = 'sha256:' + ('0' * 64)
    try { Receive-OfficialRelease $offer $bad.FullName; throw 'Accepted mismatched ZIP.' }
    catch { if ($_.Exception.Message -notmatch 'digest mismatch') { throw } }
    $unsafe = Join-Path $work.FullName 'unsafe.zip'
    $writer = [IO.Compression.ZipFile]::Open($unsafe,'Create')
    try { $null = $writer.CreateEntry('../outside.txt') } finally { $writer.Dispose() }
    try { Expand-OfficialArchive $unsafe $bad.FullName $build.architecture; throw 'Accepted unsafe path.' }
    catch { if ($_.Exception.Message -notmatch 'ZIP entry') { throw } }
} finally { Remove-Item -LiteralPath $work.FullName -Recurse -Force }
Write-Output "Update package checks passed for $($zip.Name)."
