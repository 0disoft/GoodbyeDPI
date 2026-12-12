function Write-ChangeJournal($Change, [string] $Phase) {
    $Change.Phase = $Phase
    $temporary = "$journal.$([Guid]::NewGuid().ToString('N')).tmp"
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes(($Change | ConvertTo-Json -Compress))
        $file = [IO.File]::Open($temporary, 'CreateNew', 'Write', 'None')
        try {
            $file.Write($bytes, 0, $bytes.Length)
            $file.Flush($true)
        } finally {
            $file.Dispose()
        }
        if (Test-Path -LiteralPath $journal) {
            Assert-RegularFile (Get-Item -LiteralPath $journal -Force)
            [IO.File]::Replace($temporary, $journal, [System.Management.Automation.Language.NullString]::Value)
        } else {
            [IO.File]::Move($temporary, $journal)
        }
    } finally {
        if (Test-Path -LiteralPath $temporary) { [IO.File]::Delete($temporary) }
    }
}

function Get-ChangeImages($Change) {
    if ($Change.Schema -ne 1 -or $Change.Phase -cnotin 'prepared','stopped','configured','started','committed' -or
        $Change.WasRunning -isnot [bool] -or $Change.CandidateRevision -cnotmatch '^[a-f0-9]{32}$' -or
        $Change.CandidateProfile -cnotmatch '^[a-zA-Z0-9_-]{1,63}$' -or
        ($null -eq $Change.PreviousRevision -and ($null -ne $Change.PreviousProfile -or !$Change.WasRunning)) -or
        ($null -ne $Change.PreviousRevision -and ($Change.PreviousRevision -cnotmatch '^[a-f0-9]{32}$' -or
         $Change.PreviousProfile -cnotmatch '^[a-zA-Z0-9_-]{1,63}$' -or
         $Change.PreviousRevision -ceq $Change.CandidateRevision))) {
        throw 'The service change journal is invalid. Inspect it before changing the service.'
    }
    $oldImage = $null
    if ($Change.PreviousRevision) {
        $oldImage = Get-ImagePath (Get-Paths $Change.PreviousRevision) $Change.PreviousProfile
    }
    return @{
        Previous = $oldImage
        Candidate = Get-ImagePath (Get-Paths $Change.CandidateRevision) $Change.CandidateProfile
    }
}

function Resolve-ServiceChange {
    if (!(Test-Path -LiteralPath $journal)) { return 'none' }
    Assert-RegularFile (Get-Item -LiteralPath $journal -Force)
    $change = Get-Content -LiteralPath $journal -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($change.Schema -eq 2) { return Resolve-DeploymentChange $change }
    $images = Get-ChangeImages $change
    $current = Get-ManagedService
    if ($change.Phase -ceq 'committed') {
        if (!$current -or $current.PathName -ne $images.Candidate) {
            throw 'The committed service image path changed outside this operation. Inspect the service change journal.'
        }
        [IO.File]::Delete($journal)
        return 'committed'
    }
    if (($current -and $current.PathName -ne $images.Candidate -and $current.PathName -ne $images.Previous) -or
        (!$current -and $images.Previous)) {
        throw 'The service image path changed outside this operation. Inspect the service change journal.'
    }
    if ($images.Previous) {
        $previous = Get-Paths $change.PreviousRevision
        Assert-Directory $previous.Directory
        Assert-Directory $previous.Settings
        Assert-RegularFile (Get-Item -LiteralPath $previous.Engine)
        Assert-RegularFile (Get-Item -LiteralPath $previous.Config)
        if ($current.PathName -ne $images.Previous) {
            Stop-ManagedService
            Set-ImagePath $images.Previous
            Clear-Diagnostics
        }
        if ($change.WasRunning) { Start-ManagedService }
        else { Stop-ManagedService }
    } elseif ($current) {
        Stop-ManagedService
        Remove-ManagedService
    }
    [IO.File]::Delete($journal)
    return 'restored'
}

function Throw-ManagementError([string] $Code, [string] $Message) {
    $failure = [InvalidOperationException]::new($Message)
    $failure.Data['GoodbyeDPICode'] = $Code
    throw $failure
}

function Restore-FailedChange($Failure) {
    try {
        $recovery = Resolve-ServiceChange
        if ($operation) { $operation.Recovery = $recovery }
    } catch {
        if ($operation) { $operation.Recovery = 'failed' }
        $code = $Failure.Exception.Data['GoodbyeDPICode']
        if (!$code) { $code = 'operation_failed' }
        Throw-ManagementError $code "Activation failed: $Failure Recovery also failed: $_"
    }
    throw $Failure
}

function Restore-LiveDeployment($Change, $Service, [string] $Value) {
    if (!$Service -or $Change.Previous.Format -notin 2,3 -or $Change.Candidate.Format -notin 2,3 -or
        $Change.Previous.BuildId -cne $Change.Candidate.BuildId -or !$Change.WasRunning) {
        throw 'The live policy journal does not match the service.'
    }
    if ($Value -ceq (Convert-Activation $Change.Previous) -and !$Change.Restore) {
        Start-ManagedService
        Wait-DeploymentReady $Change.Previous
        return
    }
    if (!$Change.Restore) {
        $Change.Restore = [pscustomobject]@{
            Format = $Change.Previous.Format; BuildId = $Change.Previous.BuildId; PolicyId = $Change.Previous.PolicyId
            Generation = (New-PolicyGeneration)
        }
        Write-ChangeJournal $Change $Change.Phase
    }
    $restored = Convert-Activation $Change.Restore
    if (!$restored -or $Change.Restore.BuildId -cne $Change.Previous.BuildId -or
        $Change.Restore.PolicyId -cne $Change.Previous.PolicyId -or $Change.Restore.Generation -cle $Change.Candidate.Generation) {
        throw 'Invalid compensating policy activation.'
    }
    if ($Value -cne $restored) { Set-ActivationValue "ActiveDeploymentV$($Change.Restore.Format)" $restored }
    Start-ManagedService
    Wait-DeploymentReady $Change.Restore
    Copy-DeploymentHistory $Change.Previous $Change.Restore
}

function Copy-DeploymentHistory($Original, $Restored) {
    $oldHistory = Join-Path $history ($Original.Generation + '.json')
    $previous = $null
    if (Test-Path -LiteralPath $oldHistory) {
        Assert-RegularFile (Get-Item -LiteralPath $oldHistory -Force)
        $entry = Get-Content -LiteralPath $oldHistory -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($entry.Schema -ne 2 -or (Convert-Activation $entry.Candidate) -cne (Convert-Activation $Original)) {
            throw 'The previous policy history does not match the live journal.'
        }
        $previous = $entry.Previous
    }
    Write-DeploymentHistory $Restored $previous
}

function Resolve-DeploymentChange($Change) {
    if ($Change.Phase -cnotin 'prepared','stopped','configured','started','committed' -or
        $Change.WasRunning -isnot [bool] -or !$Change.Candidate -or
        (!$Change.Previous -and !$Change.WasRunning)) { throw 'Invalid deployment journal.' }
    $previousImage = Get-DeploymentImage $Change.Previous
    $candidateImage = Get-DeploymentImage $Change.Candidate
    $previousValue = Convert-Activation $Change.Previous
    $candidateValue = Convert-Activation $Change.Candidate
    if ($operation -and $Action -eq 'Recover' -and $candidateValue) {
        $operation.RequestedGeneration = [Convert]::ToUInt64($Change.Candidate.Generation, 16).ToString()
    }
    $current = Get-ManagedService
    $v2 = Get-ActivationValue 'ActiveDeploymentV2'
    $v3 = Get-ActivationValue 'ActiveDeploymentV3'
    $value = if ($v3) { $v3 } else { $v2 }
    if ($v2 -and $v3) {
        if ($Change.Hot -or $Change.Phase -ceq 'committed' -or
            $v2 -cnotin $previousValue,$candidateValue -or $v3 -cnotin $previousValue,$candidateValue) {
            throw 'Conflicting managed activation records.'
        }
        $value = $candidateValue
    }
    if ($current -and $current.PathName -cne $previousImage -and $current.PathName -cne $candidateImage) {
        throw 'The service image changed outside this operation. Inspect the deployment journal.'
    }
    $restoreValue = if ($Change.Hot -and $Change.Restore) { Convert-Activation $Change.Restore }
    if ($value -cne $previousValue -and $value -cne $candidateValue -and (!$restoreValue -or $value -cne $restoreValue)) {
        throw 'The activation changed outside this operation. Inspect the deployment journal.'
    }
    if ($Change.Phase -ceq 'committed') {
        if ($Change.ExpiresUtc -and $restoreValue -and $value -ceq $restoreValue -and
            $current -and $current.PathName -ceq $previousImage) {
            [IO.File]::Delete($journal)
            return 'restored'
        }
        if (!$current -or $current.PathName -cne $candidateImage -or $value -cne $candidateValue) {
            throw 'The committed deployment does not match the service. Inspect the deployment journal.'
        }
        [IO.File]::Delete($journal)
        return 'committed'
    }
    if ($Change.Hot) {
        Restore-LiveDeployment $Change $current $value
    } elseif ($previousImage) {
        if (!$current) { throw 'The managed service was removed outside this operation.' }
        if ($current.PathName -cne $previousImage -or $value -cne $previousValue) {
            Stop-ManagedService
            Set-DeploymentRecord $previousValue
            if ($current.PathName -cne $previousImage) { Set-ImagePath $previousImage }
            Clear-Diagnostics
        }
        if ($Change.WasRunning) {
            Start-ManagedService
            Wait-DeploymentReady $Change.Previous
        } else { Stop-ManagedService }
    } else {
        if ($current) { Stop-ManagedService; Remove-ManagedService }
        Set-DeploymentRecord $null
    }
    [IO.File]::Delete($journal)
    'restored'
}
