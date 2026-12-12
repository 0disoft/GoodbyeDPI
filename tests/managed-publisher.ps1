# Exercise policy branches independently of the machine's signing certificates.
$ErrorActionPreference = 'Stop'
$manifestName = 'package-manifest.json'
$sealName = 'package-integrity.psd1'
$manager = Join-Path $PSScriptRoot '..\packaging\manage.ps1'
$tokens = $errors = $null
$sources = @($manager) + @(Get-ChildItem "$PSScriptRoot\..\packaging\management" -Filter '*.ps1' | ForEach-Object FullName)
$ast = [Management.Automation.Language.Parser]::ParseInput(((Get-Content -LiteralPath $sources -Raw) -join [Environment]::NewLine), [ref] $tokens, [ref] $errors)
if ($errors) { throw ($errors | Out-String) }
foreach ($name in 'Assert-RegularFile','Get-ReleasePublisher','Test-PackagePublisher') {
    $definition = $ast.Find({ param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $false)
    . ([scriptblock]::Create($definition.Extent.Text))
}

function New-Signature([string] $Publisher, [string] $Status = 'Valid',
                       [string] $Type = 'Authenticode', [bool] $Timestamp = $true) {
    [pscustomobject]@{
        Status = $Status
        SignatureType = $Type
        SignerCertificate = @{ Thumbprint = $Publisher }
        TimeStamperCertificate = if ($Timestamp) { @{ Thumbprint = 'timestamp' } }
    }
}

function Get-AuthenticodeSignature([string] $LiteralPath) {
    $leaf = Split-Path -Leaf $LiteralPath
    if ($signatures.ContainsKey($leaf)) { return $signatures[$leaf] }
    return New-Signature '' 'NotSigned' 'None' $false
}

function Assert-Rejected([string] $Message, [scriptblock] $Command) {
    try { & $Command } catch {
        if ($_.Exception.Message -notlike "*$Message*") { throw }
        return
    }
    throw "Expected publisher verification to reject the package: $Message"
}

$fixture = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ('gdpi-publisher-' + [Guid]::NewGuid().ToString('N')))
$paths = @{ Directory = $fixture.FullName }
$files = 'goodbyedpi.exe','goodbyedpi-control.exe','manage.ps1'
$manifest = Join-Path $fixture.FullName $manifestName
$seal = Join-Path $fixture.FullName $sealName
$publisher = '1' * 40
$replacement = '2' * 40
$signatures = @{}
$ExpectedPublisher = $null
$AllowUnsigned = $false
try {
    foreach ($name in $files + $manifestName) {
        [IO.File]::WriteAllText((Join-Path $fixture.FullName $name), 'fixture')
    }
    Assert-Rejected 'Unsigned development package' { Test-PackagePublisher $paths }
    $AllowUnsigned = $true
    Test-PackagePublisher $paths
    Assert-Rejected 'requires a signed update' { Test-PackagePublisher $paths $publisher }

    $signatures[$files[0]] = New-Signature $publisher
    Assert-Rejected 'missing required publisher signatures' { Test-PackagePublisher $paths }
    foreach ($name in $files + $sealName) { $signatures[$name] = New-Signature $publisher }
    $digest = (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllLines($seal, @("# SHA256: $digest", '@{}'))
    $AllowUnsigned = $false
    Test-PackagePublisher $paths
    Test-PackagePublisher $paths $publisher
    Assert-Rejected 'Publisher mismatch' { Test-PackagePublisher $paths $replacement }
    $ExpectedPublisher = $publisher
    Test-PackagePublisher $paths $replacement
    $ExpectedPublisher = $replacement
    Assert-Rejected 'Publisher mismatch' { Test-PackagePublisher $paths }
    $ExpectedPublisher = $null

    $signatures[$files[1]] = New-Signature $replacement
    Assert-Rejected 'different publishers' { Test-PackagePublisher $paths }
    $signatures[$files[1]] = New-Signature $publisher 'Valid' 'Authenticode' $false
    Assert-Rejected 'timestamped Authenticode signature' { Test-PackagePublisher $paths }
    $signatures[$files[1]] = New-Signature $publisher 'Valid' 'Catalog'
    Assert-Rejected 'embedded' { Test-PackagePublisher $paths }
    $signatures[$files[1]] = New-Signature $publisher 'HashMismatch'
    Assert-Rejected 'HashMismatch' { Test-PackagePublisher $paths }
    $signatures[$files[1]] = New-Signature $publisher
    [IO.File]::AppendAllText($manifest, 'changed')
    Assert-Rejected 'does not match the manifest' { Test-PackagePublisher $paths }
} finally {
    foreach ($name in $files + $manifestName + $sealName) { [IO.File]::Delete((Join-Path $fixture.FullName $name)) }
    [IO.Directory]::Delete($fixture.FullName)
}
Write-Output 'Managed publisher policy passed.'
