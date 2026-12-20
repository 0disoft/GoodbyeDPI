param([string] $Package)
$ErrorActionPreference = 'Stop'
foreach ($part in 'Service','Profiles','Package','Policy','Networks','Bundles','Presentation') {
    . "$PSScriptRoot\..\packaging\management\$part.ps1"
}

& {
    $before = Get-PolicyFields ('{"rules":[{"id":"alpha","priority":1},{"id":"removed"}]}' | ConvertFrom-Json)
    $after = Get-PolicyFields ('{"rules":[{"id":"Alpha","priority":2},{"id":"added"}]}' | ConvertFrom-Json)
    $changes = @(Get-ReviewDifferences $before $after)
    $renamed = @($changes | Where-Object Name -CEQ 'Rule Alpha')
    if ($changes.Count -ne 3 -or $renamed.Count -ne 1 -or
        $renamed[0].Current.id -cne 'alpha' -or $renamed[0].Candidate.id -cne 'Alpha' -or
        $renamed[0].Current.priority -ne 1 -or $renamed[0].Candidate.priority -ne 2 -or
        'Rule removed' -cnotin $changes.Name -or 'Rule added' -cnotin $changes.Name) {
        throw 'Expected a single change for a case-renamed rule plus one removal and one addition.'
    }
    if ((Format-PolicyChange $renamed[0]) -cnotlike 'Rule alpha -> Alpha:*priority 1* -> *priority 2*') {
        throw 'Review lost the original rule ID or the priority change.'
    }
    $renamed[0].Candidate.priority = 1
    if ((Format-PolicyChange $renamed[0]) -cne 'Rule alpha -> Alpha') {
        throw 'Case-only rule rename was displayed as identical values.'
    }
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

$overlap = @{}
if ((Update-NetworkObservation $overlap @($a) 0 first) -or
    (Update-NetworkObservation $overlap @($a,$b) 1000 first) -or
    (Update-NetworkObservation $overlap @($a,$b) 61000 manual) -or
    (Update-NetworkObservation $overlap @($a) 62000 manual) -or
    (Update-NetworkObservation $overlap @($a) 67000 manual) -or $overlap.Phase -ne 'held') {
    throw 'A second adapter erased a manual policy change during the first visit.'
}
if ((Update-NetworkObservation $overlap @() 68000 manual) -or
    (Update-NetworkObservation $overlap @($a) 69000 manual) -or
    !(Update-NetworkObservation $overlap @($a) 74000 manual)) {
    throw 'A manual change during adapter overlap blocked a new visit.'
}
$newArrival = @{}
if ((Update-NetworkObservation $newArrival @($a) 0 first) -or
    (Update-NetworkObservation $newArrival @($a,$b) 1000 manual) -or
    (Update-NetworkObservation $newArrival @($b) 2000 manual) -or
    !(Update-NetworkObservation $newArrival @($b) 7000 manual)) {
    throw 'A new profile inherited another visit''s hold.'
}

$visit = @{}
if ((Update-NetworkObservation $visit @($a) 0 first) -or
    (Update-NetworkObservation $visit @($a) 4500 first -Changed) -or
    (Update-NetworkObservation $visit @($a) 6000 first) -or
    (Update-NetworkObservation $visit @($a) 9500 manual) -or $visit.Phase -ne 'policy_changed' -or
    (Update-NetworkObservation $visit @($a,$b) 10000 manual) -or
    (Update-NetworkObservation $visit @($a) 11000 manual) -or
    (Update-NetworkObservation $visit @($a) 17000 manual)) { throw 'Manual override was not preserved.' }
if ((Update-NetworkObservation $visit @() 18000 manual) -or
    (Update-NetworkObservation $visit @($a) 19000 manual) -or
    !(Update-NetworkObservation $visit @($a) 24000 manual)) { throw 'A real reconnect did not reset the visit.' }

& {
    function Invoke-NetworkOperation($Mode,$Id,$Auto,$Token,$Arrival) {
        if ($Arrival -ne 'manual') { throw 'Missing activation guard.' }
        $failure = [InvalidOperationException]::new('Trial pending')
        $failure.Data['GoodbyeDPICode'] = 'trial_pending'
        throw $failure
    }
    Invoke-NetworkVisit $visit
    if ($visit.Phase -ne 'trial_pending' -or !$visit.Handled -or
        (Update-NetworkObservation $visit @($a) 36000 restored)) { throw 'Automatic switch was queued after a trial.' }
}

$temp = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString('N')))
try {
    & {
        . "$PSScriptRoot\..\packaging\management\Recovery.ps1"
        $root = $temp.FullName
        $binding = [pscustomobject]@{
            Schema = 1; NetworkId = 'a' * 32; PolicyId = 'b' * 32; Digest = 'c' * 64
            Automatic = $false; Phase = 'committed'
            Alias = '2026-01-02T03:04:05Z'; PolicyLabel = '2026-01-02T03:04:05.120+09:00'
        }
        $journal = Join-Path $root "network-$($binding.NetworkId).json"
        Write-ChangeJournal $binding 'committed'
        $saved = Get-NetworkBindings
        foreach ($key in 'Alias','PolicyLabel') {
            if ($saved.$key -isnot [string] -or $saved.$key -cne $binding.$key) {
                throw "Network binding did not preserve $key verbatim."
            }
        }
        $bindingPath = $journal
        $journal = Join-Path $root 'service-change.json'
        $policies = $history = $root
        function Assert-ProtectedRoot($Path) {
            if ($Path -cne $temp.FullName) { throw 'Expected the isolated binding fixture.' }
        }
        function Get-ConnectedNetworks { [pscustomobject]@{ Id = $binding.NetworkId } }
        function Get-ManagedService { @{ State = 'Running' } }
        function Get-Deployment { @{ Format = 3; PolicyId = $binding.PolicyId } }
        function Get-TemporaryPolicy {}
        $mixedId = 'Aa' * 16
        $check = Invoke-NetworkOperation CheckNetwork $mixedId $false ''
        if ($check.Result -cne 'current') { throw 'Mixed-case network ID did not match the active binding.' }
        $removed = Invoke-NetworkOperation UnbindNetwork $mixedId $false ''
        if ($removed.Result -cne 'unbound' -or $removed.NetworkId -cne $binding.NetworkId -or
            (Test-Path -LiteralPath $bindingPath)) { throw 'Mixed-case network ID did not remove the binding.' }
    }
    & {
        $policies = $temp.FullName
        $source = (New-Item -ItemType Directory -Path (Join-Path $policies 'v2')).FullName
        $original = Join-Path $source 'policy.ini'
        foreach ($header in "version = 2`r`r", "`rversion`r = `r2`r ") {
            $body = "`npreset = default`r`nunmatched = pass`r`n"
            [IO.File]::WriteAllText($original, $header + $body, [Text.UTF8Encoding]::new($true))
            $id = New-PolicyRevision $null '' $source 3
            $copy = Join-Path (Get-PolicyDirectory $id) 'policy.ini'
            if ([IO.File]::ReadAllText($copy) -cne ("version = 3`r`nactivation = next-evaluation" + $body) -or
                [IO.File]::ReadAllText($original) -cne ($header + $body)) {
                throw 'Migration did not handle carriage returns accepted by the v2 parser.'
            }
        }
        foreach ($padding in "`r`n", "# note`n") {
            $text = "version = 2`npreset = default`nunmatched = pass`n" + $padding * 4093
            [IO.File]::WriteAllText($original, $text, [Text.UTF8Encoding]::new($true))
            $digest = (Get-FileHash $original).Hash
            $id = New-PolicyRevision $null '' $source 3
            $copy = Join-Path (Get-PolicyDirectory $id) 'policy.ini'
            $expected = "version = 3`r`nactivation = next-evaluation`npreset = default`nunmatched = pass`n" + $padding * 4092
            if ((Get-FileHash $original).Hash -ne $digest -or [IO.File]::ReadAllText($copy) -cne $expected -or
                [IO.File]::ReadAllBytes($copy)[0] -ne 0xef) { throw 'Incorrect migration at the policy line limit.' }
            if ($Package) {
                $view = & (Join-Path $Package 'goodbyedpi-control.exe') --preview-policy-json $copy | ConvertFrom-Json
                if ($LASTEXITCODE -ne 0 -or $view.schema_version -ne 3 -or $view.unmatched -cne 'pass') {
                    throw 'Migrated policy did not pass native preview.'
                }
            }
        }
    }
    if ($Package) {
        & {
            . "$PSScriptRoot\..\packaging\management\Deployment.ps1"
            $policies = $temp.FullName
            $manifestName = 'package-manifest.json'
            $sealName = 'package-integrity.psd1'
            $packageFiles = @('goodbyedpi-control.exe')
            function Get-Paths($Id) {
                @{ Id = $Id; Directory = $Package; Engine = Join-Path $Package 'goodbyedpi-control.exe' }
            }
            $active = @{ Format = 3; Generation = '0000000000000001'; BuildId = 'a' * 32; PolicyId = 'b' * 32 }
            $candidate = 'c' * 32
            $service = @{ State = 'Running'; ProcessId = 123 }
            $build = Get-Paths $active.BuildId
            foreach ($id in $active.PolicyId,$candidate) {
                $directory = Get-PolicyDirectory $id
                [void][IO.Directory]::CreateDirectory($directory)
                'example.test' | Set-Content (Join-Path $directory 'hosts.txt') -Encoding ASCII
                @('version = 3','activation = next-evaluation','preset = default','unmatched = pass') |
                    Set-Content (Join-Path $directory 'policy.ini') -Encoding ASCII
            }
            $ini = Join-Path (Get-PolicyDirectory $active.PolicyId) 'policy.ini'
            (Get-Content $ini) -replace 'unmatched = pass','unmatched = inherit' | Set-Content $ini -Encoding ASCII
            $review = Get-PolicyReview $service $active $build $candidate -IncludeChanges
            if (!$review.PolicyChangesAvailable -or 'Unmatched traffic' -notin $review.PolicyChanges.Name -or
                $review.SettingsFileChanges.Count -ne 1 -or $review.SettingsFileChanges[0] -cne 'policy.ini') {
                throw 'Valid policy differences were lost.'
            }
            'invalid' | Set-Content $ini -Encoding ASCII
            $review = Get-PolicyReview $service $active $build $candidate -IncludeChanges
            if ($review.PolicyChangesAvailable -or $review.LiveActivation -or !$review.RestartRequired -or
                $review.PolicyChanges -isnot [array] -or $review.PolicyChanges.Count -or
                $review.SettingsFileChanges -isnot [array] -or $review.SettingsFileChanges.Count) {
                throw 'Unavailable policy comparison reported changes.'
            }
        }
    }
    $doc = Join-Path $temp.FullName 'recipe.json'
    '{"SchemaVersion":1,"Defaults":{"preset":"keep-http3","unmatched":"pass"},"Lists":{"lab":["example.test"],"extra":["extra.test"]},"Rules":{"web":{"Protocol":"http","Mode":"pass","Include":["lab","extra"]}},"Policies":{"home":{"Rules":["web"]},"work":{"Rules":["web"],"preset":"default"}}}' |
        Set-Content -LiteralPath $doc -Encoding ASCII
    $recipe = Read-SettingsDocument $doc
    Write-RecipeFiles $recipe home $temp.FullName
    $ini = Join-Path $temp.FullName 'policy.ini'
    $content = Get-Content -LiteralPath $ini -Raw
    if ($content -notmatch 'preset = keep-http3' -or $content -notmatch 'include = list-extra.txt') { throw 'Missing recipe defaults or lists.' }
    if ($Package) {
        foreach ($leaf in 'build one\', 'build two/') {
            $target = [IO.Path]::Combine($temp.FullName, $leaf)
            $result = Build-RecipePolicy $doc work $target $Package
            if ($result.Result -cne 'built' -or !(Test-Path -LiteralPath (Join-Path $target 'policy.ini')) -or
                (Get-Content -LiteralPath (Join-Path $result.Directory 'rule-01-include.txt')).Count -ne 2) {
                throw "Failed to build a recipe with a trailing separator: $leaf"
            }
        }
        $outputDir = Join-Path $temp.FullName 'built'
        $null = Build-RecipePolicy $doc work $outputDir $Package
        if ((Get-Content "$outputDir\policy.ini" -Raw) -notmatch 'preset = default' -or
            (Get-Content "$outputDir\rule-01-include.txt").Count -ne 2) { throw 'Recipe did not resolve both lists or preset override.' }
    }
    $entry = @{ Name = 'policy.ini'; SHA256 = (Get-FileHash $ini).Hash.ToLowerInvariant()
                Content = [Convert]::ToBase64String([IO.File]::ReadAllBytes($ini)) }
    $large = New-Item -ItemType Directory -Path (Join-Path $temp.FullName 'large')
    $recipe.Policies.home.Rules = @(foreach ($i in 1..256) {
        $recipe.Rules | Add-Member -NotePropertyName "web$i" -NotePropertyValue $recipe.Rules.web
        "web$i"
    })
    Write-RecipeFiles $recipe home $large.FullName
    if (!(Select-String -LiteralPath "$large\policy.ini" -SimpleMatch 'priority = 256')) { throw 'Missing final rule.' }
    $recipe.Policies.home.Rules += 'web257'
    try { Write-RecipeFiles $recipe home $large.FullName; throw 'Accepted 257 rules.' }
    catch { if ($_.Exception.Message -notlike '*at most 256*') { throw } }
    $entries = @($entry) + @(foreach ($i in 1..256) {
        foreach ($kind in 'include','exclude') {
            $item = $entry.Clone()
            $item.Name = 'rule-{0:D2}-{1}.txt' -f $i,$kind
            $item
        }
    })
    $full = New-Item -ItemType Directory -Path (Join-Path $temp.FullName 'full')
    @{ SchemaVersion=1; PolicyVersion=3; Files=$entries } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $doc -Encoding UTF8
    Expand-PolicyBundle $doc $full.FullName
    if (@(Get-ChildItem $full.FullName).Count -ne 513) { throw 'Incomplete policy bundle.' }
    $bundle = @{ SchemaVersion = 1; PolicyVersion = 3; Files = @($entry) }
    $backup = @{ SchemaVersion = 1; Type = 'PolicySet'; Policies = @(
        @{ SchemaVersion=1; PolicyVersion=3; Generation='10'; Files=@($entry) },
        @{ SchemaVersion=1; PolicyVersion=3; Generation='20'; Files=@($entry) }
    ) }
    $backup | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath $doc -Encoding UTF8
    $partial = New-Item -ItemType Directory -Path (Join-Path $temp.FullName 'partial')
    foreach ($number in '','12') {
        try { Expand-PolicyBundle $doc $partial.FullName $number; throw 'Missing generation accepted.' }
        catch { if ($_.Exception.Message -notmatch 'Select one backup') { throw } }
    }
    Expand-PolicyBundle $doc $partial.FullName '20'
    if ((Get-FileHash "$partial\policy.ini").Hash -ine $entry.SHA256) { throw 'Wrong restored content.' }
    $backup.Policies[0].Generation = '20'
    $backup | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath $doc -Encoding UTF8
    try { Expand-PolicyBundle $doc $partial.FullName '20'; throw 'Accepted duplicate generations.' }
    catch { if ($_.Exception.Message -notmatch 'duplicate backup') { throw } }
    foreach ($case in 'valid','duplicate','path','checksum','overflow') {
        $stage = New-Item -ItemType Directory -Path (Join-Path $temp.FullName $case)
        $bundle.Files = @($entry.Clone())
        switch ($case) {
            overflow { $bundle.Files[0].Name = 'rule-257-include.txt' }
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
