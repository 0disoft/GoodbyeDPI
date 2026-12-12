function Write-DeploymentHistory($Deployment, $Previous) {
    $null = Convert-Activation $Deployment
    $journal = Join-Path $history ($Deployment.Generation + '.json')
    $record = [pscustomobject]@{ Schema = 2; Previous = $Previous; Candidate = $Deployment; Phase = 'committed' }
    Write-ChangeJournal $record 'committed'
}

function Get-RollbackTarget($Active) {
    $path = Join-Path $history ($Active.Generation + '.json')
    if (!(Test-Path -LiteralPath $path)) {
        Throw-ManagementError 'no_rollback' 'There is no previous deployment to restore.'
    }
    Assert-RegularFile (Get-Item -LiteralPath $path -Force)
    $entry = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($entry.Schema -ne 2 -or !(Convert-Activation $entry.Candidate) -or
        (Convert-Activation $entry.Candidate) -cne (Convert-Activation $Active) -or !$entry.Previous) {
        Throw-ManagementError 'no_rollback' 'There is no valid previous deployment to restore.'
    }
    Assert-Deployment $entry.Previous
    $entry.Previous
}

function Get-RollbackReview($Service, $Active, $Candidate) {
    $build = Get-Paths $Candidate.BuildId
    $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($build.Engine)
    $target = [pscustomobject]@{
        Build = $Candidate.BuildId; Version = $version.ProductVersion
        Policy = $Candidate.PolicyId; Profile = $Candidate.Profile
    }
    if ($Candidate.Format -in 2,3) {
        $review = Get-PolicyReview $Service $Active $build $Candidate.PolicyId -IncludeChanges
        $fingerprint = $review.ReviewToken
    } else {
        $fingerprint = Get-ReviewDigest (Get-ReviewHashes $build)
        $review = [pscustomobject]@{
            SchemaVersion = 2; ReviewToken = $null; ActiveGeneration = [Convert]::ToUInt64($Active.Generation, 16).ToString()
            CurrentBuild = $Active.BuildId; ServiceState = $Service.State
            RestartRequired = $Service.State -ceq 'Running'; LiveActivation = $false
        }
    }
    $kind = if ($Action -in 'PreviewRestore','Restore') { 'Restore' } else { 'Rollback' }
    $review | Add-Member -NotePropertyMembers @{ Action = $kind; Target = $target }
    $review.ReviewToken = Get-ReviewDigest ([ordered]@{
        Schema = 2; Action = $kind; Active = $Active; Target = $Candidate
        State = $Service.State; ProcessId = $Service.ProcessId; Fingerprint = $fingerprint
    })
    $review
}

function Read-HistoryRecord([string] $Key) {
    if ($Key -cnotmatch '^[a-f0-9]{16}$') { throw 'Invalid history key.' }
    $path = Join-Path $history ($Key + '.json')
    if (!(Test-Path -LiteralPath $path)) { Throw-ManagementError 'unknown_generation' 'History snapshot not found.' }
    Assert-RegularFile (Get-Item -LiteralPath $path -Force)
    $entry = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($entry.Schema -ne 2 -or $entry.Phase -cne 'committed' -or
        !(Convert-Activation $entry.Candidate) -or $entry.Candidate.Generation -cne $Key) {
        throw "Invalid history record $Key."
    }
    $null = Convert-Activation $entry.Previous
    $entry
}

function Get-HistoryRecords($Active) {
    $found = $false
    foreach ($file in Get-ChildItem -LiteralPath $history -Force -Filter '*.json' | Sort-Object Name -Descending) {
        $entry = Read-HistoryRecord $file.BaseName
        if ($file.BaseName -ceq $Active.Generation) {
            if ((Convert-Activation $entry.Candidate) -cne (Convert-Activation $Active)) {
                throw 'Active deployment and history disagree.'
            }
            $found = $true
        }
        $entry
    }
    if (!$found) { throw 'Active deployment history is missing.' }
}

function Get-HistorySummary($Active) {
    $rows = foreach ($record in Get-HistoryRecords $Active) {
        $item = $record.Candidate
        # Trials reserve a future generation for service-side restoration.
        if ($item.Generation -cgt $Active.Generation) { continue }
        [pscustomobject]@{
            Generation = [Convert]::ToUInt64($item.Generation,16).ToString()
            Active = $item.Generation -ceq $Active.Generation
            Format = $item.Format; BuildId = $item.BuildId; PolicyId = $item.PolicyId
            PreviousGeneration = if ($record.Previous.Generation) { [Convert]::ToUInt64($record.Previous.Generation,16).ToString() }
        }
    }
    [pscustomobject]@{ SchemaVersion = 1; Snapshots = @($rows) }
}

function Get-RestoreTarget($Active, [uint64] $Number) {
    $key = $Number.ToString('x16')
    if ($key -cge $Active.Generation) {
        Throw-ManagementError 'unknown_generation' 'Select an older deployment snapshot.'
    }
    $candidate = (Read-HistoryRecord $key).Candidate
    Assert-Deployment $candidate
    $candidate
}

function Get-DriverBuilds {
    # WinDivert can remain registered against a previous revision after a service switch.
    foreach ($key in Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services' -Name) {
        if ($key -notlike 'WinDivert*') { continue }
        $serviceKey = Get-Item -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$key"
        try {
            $path = [string]$serviceKey.GetValue('ImagePath')
            if ($path -match '\\revisions\\([a-f0-9]{32})\\WinDivert(32|64)\.sys"?$') {
                $Matches[1].ToLowerInvariant()
            }
        } finally { $serviceKey.Dispose() }
    }
}

function Get-PrunePlan($Active) {
    $records = @(Get-HistoryRecords $Active)
    $keep = @{}
    foreach ($number in $KeepGeneration) {
        $key = ([uint64]$number).ToString('x16')
        if ($key -notin $records.Candidate.Generation) { Throw-ManagementError 'unknown_generation' 'Pinned snapshot not found.' }
        $keep[$key] = $true
    }
    $protectedBuilds = @{}
    $driverBuilds = @(Get-DriverBuilds | Sort-Object -Unique)
    foreach ($id in $driverBuilds) {
        $protectedBuilds[$id] = $true
        # Keep one history reference so the build can be reclaimed after the driver moves.
        $anchor = $records | Where-Object { $_.Candidate.BuildId -eq $id } | Select-Object -First 1
        if ($anchor) { $keep[$anchor.Candidate.Generation] = $true }
    }
    $protectedPolicies = @{}
    foreach ($binding in Get-NetworkBindings) {
        $protectedPolicies[$binding.PolicyId] = $true
        $anchor = $records | Where-Object { $_.Candidate.PolicyId -eq $binding.PolicyId } | Select-Object -First 1
        if ($anchor) { $keep[$anchor.Candidate.Generation] = $true }
    }
    $oldBuilds = @{}
    $oldPolicies = @{}
    $remove = @()
    $rollbackKey = ($records | Where-Object { $_.Candidate.Generation -ceq $Active.Generation }).Previous.Generation
    $recent = 0
    foreach ($record in $records) {
        $key = $record.Candidate.Generation
        if ($key -cle $Active.Generation) { ++$recent }
        $retain = $key -cge $Active.Generation -or $recent -le $KeepLast -or $keep[$key] -or
            $key -ceq $rollbackKey
        if (!$retain) { $remove += [Convert]::ToUInt64($key,16).ToString() }
        foreach ($item in $record.Candidate,$record.Previous) {
            if (!$item) { continue }
            if ($retain -or $item.Format -eq 1) {
                $protectedBuilds[$item.BuildId] = $true
                if ($item.PolicyId) { $protectedPolicies[$item.PolicyId] = $true }
            } else {
                $oldBuilds[$item.BuildId] = $true
                $oldPolicies[$item.PolicyId] = $true
            }
        }
    }
    $plan = [ordered]@{
        SchemaVersion = 1; Action = 'Prune'; ActiveGeneration = [Convert]::ToUInt64($Active.Generation,16).ToString()
        Generations = $remove; DriverBuilds = $driverBuilds
        Builds = @($oldBuilds.Keys | Where-Object { !$protectedBuilds[$_] } | Sort-Object)
        Policies = @($oldPolicies.Keys | Where-Object { !$protectedPolicies[$_] } | Sort-Object)
    }
    $plan.ReviewToken = Get-ReviewDigest ([ordered]@{ Plan = $plan; Records = $records })
    [pscustomobject]$plan
}

function Invoke-HistoryPrune($Plan) {
    if ($ExpectedReview -cne $Plan.ReviewToken) {
        Throw-ManagementError 'stale_review' 'Review the current cleanup plan before removing snapshots.'
    }
    # Only flat, known managed payloads may be removed. Leave unrelated directories alone.
    foreach ($id in $Plan.Builds) {
        $path = (Get-Paths $id).Directory
        if (!(Test-Path -LiteralPath $path)) { continue }
        Assert-Directory $path
        foreach ($file in Get-ChildItem -LiteralPath $path -Force) {
            Assert-RegularFile $file
            if ($file.Name -notin ($packageFiles + @('WinDivert32.sys',$manifestName,$sealName))) {
                throw "Unexpected revision file: $($file.Name)"
            }
        }
    }
    foreach ($id in $Plan.Policies) {
        $path = Get-PolicyDirectory $id
        if (Test-Path -LiteralPath $path) { $null = Assert-PolicyDirectory $path }
    }
    foreach ($id in $Plan.Builds) {
        $paths = Get-Paths $id
        if (Test-Path -LiteralPath $paths.Directory) { Remove-UnactivatedRevision $paths }
    }
    foreach ($id in $Plan.Policies) {
        if (Test-Path -LiteralPath (Get-PolicyDirectory $id)) { Remove-PolicyStage $id }
    }
    foreach ($number in $Plan.Generations) {
        $key = ([uint64]$number).ToString('x16')
        [IO.File]::Delete((Join-Path $history ($key + '.json')))
    }
    $Plan
}
