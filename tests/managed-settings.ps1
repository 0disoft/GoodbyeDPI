param([string] $Package)
$ErrorActionPreference = 'Stop'
foreach ($part in 'Service','Profiles','Package','Policy','Networks','Bundles') {
    . "$PSScriptRoot\..\packaging\management\$part.ps1"
}

$state = @{}
$a = @{ Id = 'a' * 32; Name = 'Lab' }
$b = @{ Id = 'b' * 32; Name = 'Lab' }
if ((Update-NetworkObservation $state @($a) 0) -or
    (Update-NetworkObservation $state @($a) 4999) -or
    !(Update-NetworkObservation $state @($a) 5000)) { throw 'Unstable connection accepted or stable connection ignored.' }
$state.Handled = $true
if ((Update-NetworkObservation $state @($a) 6000) -or
    (Update-NetworkObservation $state @($b) 7000) -or
    (Update-NetworkObservation $state @($a,$b) 13000) -or
    (Update-NetworkObservation $state @($b) 14000) -or
    !(Update-NetworkObservation $state @($b) 19000) -or
    (Update-NetworkObservation $state @() 20000)) { throw 'Incorrect profile transition.' }

$temp = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString('N')))
try {
    $doc = Join-Path $temp.FullName 'recipe.json'
    '{"SchemaVersion":1,"Defaults":{"preset":"keep-http3","unmatched":"pass"},"Lists":{"lab":["example.test"],"extra":["extra.test"]},"Rules":{"web":{"Protocol":"http","Mode":"pass","Include":["lab","extra"]}},"Policies":{"home":{"Rules":["web"]},"work":{"Rules":["web"],"preset":"default"}}}' |
        Set-Content -LiteralPath $doc -Encoding ASCII
    $recipe = Read-SettingsDocument $doc
    Write-RecipeFiles $recipe home $temp.FullName
    $ini = Join-Path $temp.FullName 'policy.ini'
    $content = Get-Content -LiteralPath $ini -Raw
    if ($content -notmatch 'preset = keep-http3' -or $content -notmatch 'include = list-extra.txt') { throw 'Missing recipe defaults or lists.' }
    if ($Package) {
        $outputDir = Join-Path $temp.FullName 'built'
        $null = Build-RecipePolicy $doc work $outputDir $Package
        if ((Get-Content "$outputDir\policy.ini" -Raw) -notmatch 'preset = default' -or
            (Get-Content "$outputDir\rule-01-include.txt").Count -ne 2) { throw 'Recipe did not resolve both lists or preset override.' }
    }
    $entry = @{ Name = 'policy.ini'; SHA256 = (Get-FileHash $ini).Hash.ToLowerInvariant()
                Content = [Convert]::ToBase64String([IO.File]::ReadAllBytes($ini)) }
    $bundle = @{ SchemaVersion = 1; PolicyVersion = 3; Files = @($entry) }
    foreach ($case in 'valid','duplicate','path','checksum') {
        $stage = New-Item -ItemType Directory -Path (Join-Path $temp.FullName $case)
        $bundle.Files = @($entry.Clone())
        switch ($case) {
            duplicate { $bundle.Files += $entry }
            path { $bundle.Files[0].Name = '../outside.txt' }
            checksum { $bundle.Files[0].SHA256 = '0' * 64 }
        }
        $bundle | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $doc -Encoding UTF8
        try { Expand-PolicyBundle $doc $stage.FullName }
        catch {
            if ($case -eq 'valid' -or $_.Exception.Message -notmatch 'Invalid or duplicate|checksum mismatch') { throw }
            continue
        }
        if ($case -ne 'valid' -or (Get-FileHash "$stage\policy.ini").Hash -ne $entry.SHA256) { throw "Unexpected bundle result: $case" }
    }
} finally { Remove-Item -LiteralPath $temp.FullName -Recurse -Force }
Write-Output 'Network stability, policy recipe and bundle validation passed.'
