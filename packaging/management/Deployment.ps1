function Get-ActivationValue([string] $Name = 'ActiveDeploymentV2') {
    $key = $registry.OpenSubKey('SOFTWARE\0disoft\GoodbyeDPI\Deployment')
    if ($key) {
        try { $key.GetValue($Name) } finally { $key.Dispose() }
    }
}

function Set-ActivationValue([string] $Name, [string] $Value) {
    $leaf = 'SOFTWARE\0disoft\GoodbyeDPI\Deployment'
    $registry.CreateSubKey($leaf).Dispose()
    $key = $registry.OpenSubKey($leaf, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
        [Security.AccessControl.RegistryRights]::FullControl)
    try {
        $acl = New-Object Security.AccessControl.RegistrySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        foreach ($grant in @(@('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'),
                             @('S-1-5-32-545', 'ReadKey'))) {
            $id = [Security.Principal.SecurityIdentifier]::new($grant[0])
            $acl.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new($id, $grant[1], 'Allow'))
        }
        $key.SetAccessControl($acl)
        if ($Value) { $key.SetValue($Name, $Value, [Microsoft.Win32.RegistryValueKind]::String) }
        else { $key.DeleteValue($Name, $false) }
        $key.Flush()
    } finally { $key.Dispose() }
}

function Get-PolicyFormat($Build) {
    if ([Diagnostics.FileVersionInfo]::GetVersionInfo($Build.Engine).FileMajorPart -ge 2) { return 3 }
    return 2
}

function Set-DeploymentRecord([string] $Value) {
    # During a cross-version switch the journal covers both writes.
    if ($Value -clike '3|*') {
        Set-ActivationValue 'ActiveDeploymentV3' $Value
        Set-ActivationValue 'ActiveDeploymentV2' $null
    } else {
        Set-ActivationValue 'ActiveDeploymentV2' $Value
        Set-ActivationValue 'ActiveDeploymentV3' $null
    }
}

function Convert-Activation($Deployment) {
    if ($null -eq $Deployment) { return }
    if ($Deployment.BuildId -cnotmatch '^[0-9a-f]{32}$') { throw 'Invalid deployment build ID.' }
    if ($Deployment.Format -eq 1 -and $Deployment.Profile -cmatch '^[a-zA-Z0-9_-]{1,63}$') { return }
    if ($Deployment.Format -notin 2,3 -or $Deployment.PolicyId -cnotmatch '^[0-9a-f]{32}$' -or
        $Deployment.Generation -cnotmatch '^[0-9a-f]{16}$' -or $Deployment.Generation -ceq '0000000000000000') {
        throw 'Invalid deployment policy ID or generation.'
    }
    "$($Deployment.Format)|$($Deployment.Generation)|$($Deployment.BuildId)|$($Deployment.PolicyId)"
}

function Get-DeploymentImage($Deployment) {
    if ($null -eq $Deployment) { return }
    $activation = Convert-Activation $Deployment
    $paths = Get-Paths $Deployment.BuildId
    if ($activation) { '"{0}" --managed-service-v{1}' -f $paths.Engine,$Deployment.Format }
    else { Get-ImagePath $paths $Deployment.Profile }
}

function Get-Deployment($Service) {
    if (!$Service) { return }
    if ($Service.PathName -cnotlike '* --managed-service-v[23]') {
        $old = Get-ActiveRevision $Service
        return [pscustomobject]@{ Format = 1; BuildId = $old.Id; Profile = $old.Name }
    }
    $format = [int]$Service.PathName.Substring($Service.PathName.Length - 1)
    $value = Get-ActivationValue "ActiveDeploymentV$format"
    if ($value -cnotmatch '^[23]\|([a-f0-9]{16})\|([a-f0-9]{32})\|([a-f0-9]{32})$') {
        throw 'The service is missing a valid managed activation.'
    }
    $active = [pscustomobject]@{ Format = $format; Generation = $Matches[1]; BuildId = $Matches[2]; PolicyId = $Matches[3] }
    if ($value -cne (Convert-Activation $active) -or $Service.PathName -cne (Get-DeploymentImage $active)) { throw 'The managed service and activation disagree.' }
    $active
}

function New-PolicyGeneration {
    $previous = Get-ActivationValue 'LastGenerationV2'
    if ($previous -and $previous -cnotmatch '^[a-f0-9]{16}$') { throw 'The policy generation counter is invalid.' }
    $number = if ($previous) { [Convert]::ToUInt64($previous, 16) } else { [uint64]0 }
    if ($number -eq [uint64]::MaxValue) { throw 'The policy generation counter is exhausted.' }
    $next = ([uint64]($number + 1)).ToString('x16')
    Set-ActivationValue 'LastGenerationV2' $next
    $next
}

function Assert-Deployment($Deployment) {
    if ($null -eq $Deployment) { return }
    $null = Convert-Activation $Deployment
    $paths = Get-Paths $Deployment.BuildId
    Assert-Directory $paths.Directory
    Test-ReleasePayload $paths -RequireManifest:($Deployment.Format -in 2,3)
    if ($Deployment.Format -in 2,3) { Read-PolicyPreview $paths $Deployment.PolicyId | Out-Null }
    else { Test-Profile $paths $Deployment.Profile }
}

function Get-DeploymentStatus($Deployment, [int] $TimeoutMs = 10000) {
    $paths = Get-Paths $Deployment.BuildId
    $control = $paths.Clone()
    $control.Engine = Join-Path $paths.Directory 'goodbyedpi-control.exe'
    Assert-Directory $control.Directory
    Assert-RegularFile (Get-Item -LiteralPath $control.Engine -Force)
    Invoke-ProfileCommand $control '--status --json' 'policy readiness check' $TimeoutMs | ConvertFrom-Json
}

function Wait-DeploymentReady($Deployment, [uint32] $SameProcess = 0, [switch] $RequireConvergence) {
    if ($Deployment.Format -notin 2,3) { return }
    $expected = [Convert]::ToUInt64($Deployment.Generation, 16).ToString()
    $timeoutMs = 10000
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (($remaining = $timeoutMs - $timer.ElapsedMilliseconds) -gt 0) {
        try { $status = Get-DeploymentStatus $Deployment $remaining }
        catch [TimeoutException] { Throw-ManagementError 'activation_timeout' $_.Exception.Message }
        if ($timer.ElapsedMilliseconds -ge $timeoutMs) { break }
        if ($SameProcess -and $status.service_pid -ne $SameProcess) {
            Throw-ManagementError 'service_changed' 'The service process changed during live policy activation.'
        }
        if ($status.engine.process_identity_verified -and $status.configured_deployment.policy_id -ceq $Deployment.PolicyId -and
            $status.policy_activation.generation -ceq $expected) {
            $result = $status.policy_activation.result
            $message = switch -CaseSensitive ($result) {
                'policy_load_failed' { 'Live policy activation failed (policy_load_failed). Check the staged policy and domain lists, then review the change again.' }
                'restart_required' { 'Live policy activation requires a restart (restart_required). Review and apply the change with -Restart.' }
                'policy_slots_full' { 'All policy slots are in use (policy_slots_full). Wait for old connections to close or review and apply the change with -Restart.' }
                'out_of_memory' { 'The service could not allocate the staged policy (out_of_memory). Free memory and retry after reviewing the change.' }
            }
            if ($message) { Throw-ManagementError $result $message }
        }
        if ($status.schema_version -eq $Deployment.Format -and $status.service_state -ceq 'running' -and
            $status.engine.phase -ceq 'ready' -and $status.engine.process_identity_verified -and
            $status.engine.policy_generation -ceq $expected -and $status.configured_deployment.policy_id -ceq $Deployment.PolicyId -and
            $status.configured_deployment.build_id -ceq $Deployment.BuildId -and
            $status.configured_deployment.generation -ceq $expected -and
            (!$RequireConvergence -or ($status.policy.converged -eq $true -and $status.policy.active_generation -ceq $expected))) {
            return
        }
        $remaining = $timeoutMs - $timer.ElapsedMilliseconds
        if ($remaining -gt 0) { Start-Sleep -Milliseconds ([Math]::Min(100, [int]$remaining)) }
    }
    Throw-ManagementError 'activation_timeout' 'The service did not acknowledge the expected policy generation.'
}

function Set-TemporaryPolicy([string] $Activation, [DateTime] $Deadline, [string] $Restore) {
    $record = '{0}|{1:x16}|{2}' -f $Activation,$Deadline.ToFileTimeUtc(),$Restore
    Set-ActivationValue 'TemporaryPolicyV3' $record
}

function Get-TemporaryPolicy($Active) {
    if ($Active.Format -ne 3) { return }
    $record = Get-ActivationValue 'TemporaryPolicyV3'
    $prefix = (Convert-Activation $Active) + '|'
    if (!$record -or !$record.StartsWith($prefix, [StringComparison]::Ordinal)) { return }
    $suffix = $record.Substring($prefix.Length)
    if ($suffix -cnotmatch '^([a-f0-9]{16})\|(3\|([a-f0-9]{16})\|([a-f0-9]{32})\|[a-f0-9]{32})$' -or
        $Matches[3] -cle $Active.Generation -or $Matches[4] -cne $Active.BuildId) {
        throw 'Invalid temporary policy record.'
    }
    [pscustomobject]@{ Deadline = [DateTime]::FromFileTimeUtc([Convert]::ToInt64($Matches[1],16)); Restore = $Matches[2] }
}

function Switch-Deployment($Service, $Candidate, [switch] $Live) {
    $value = Convert-Activation $Candidate
    if ($operation) {
        if ($value) { $operation.RequestedGeneration = [Convert]::ToUInt64($Candidate.Generation, 16).ToString() }
        $operation.LiveActivation = [bool]$Live
    }
    $current = Get-ManagedService
    if ([bool]$Service -ne [bool]$current -or
        ($Service -and ($Service.PathName -cne $current.PathName -or $Service.State -cne $current.State -or
                       $Service.ProcessId -ne $current.ProcessId))) {
        Throw-ManagementError 'service_changed' 'The service changed during validation. Review the change again.'
    }
    if ($Service -and $Service.State -cnotin 'Running','Stopped') { throw 'Wait for the service transition to finish.' }
    $previous = Get-Deployment $current
    $image = Get-DeploymentImage $Candidate
    $running = !$Service -or $Service.State -ceq 'Running'
    if ($Live -and (!$current -or !$current.ProcessId -or $current.State -cne 'Running' -or
                    $previous.Format -notin 2,3 -or $Candidate.Format -notin 2,3 -or $current.PathName -cne $image)) {
        Throw-ManagementError 'service_changed' 'The service is no longer eligible for live policy activation. Review the change again.'
    }
    $change = [pscustomobject]@{
        Schema = 2; Previous = $previous; Candidate = $Candidate; WasRunning = $running
        Hot = [bool]$Live; Restore = $null; Phase = 'prepared'
    }
    if ($TemporarySeconds) {
        $change.Restore = [pscustomobject]@{
            Format = 3; BuildId = $previous.BuildId; PolicyId = $previous.PolicyId
            Generation = New-PolicyGeneration
        }
        Copy-DeploymentHistory $previous $change.Restore
        $deadline = [DateTime]::UtcNow.AddSeconds($TemporarySeconds)
        $change | Add-Member -NotePropertyName ExpiresUtc -NotePropertyValue $deadline.ToString('o')
        Set-TemporaryPolicy $value $deadline (Convert-Activation $change.Restore)
    }
    Write-ChangeJournal $change 'prepared'
    try {
        if ($Live) {
            Set-ActivationValue "ActiveDeploymentV$($Candidate.Format)" $value
            Write-ChangeJournal $change 'configured'
            Wait-DeploymentReady $Candidate $current.ProcessId -RequireConvergence:($WaitForConvergence -or $TemporarySeconds)
            if ($TemporarySeconds -and [DateTime]::UtcNow -ge $deadline) {
                Throw-ManagementError 'trial_expired' 'The temporary policy expired before activation finished.'
            }
        } else {
            if ($current) { Stop-ManagedService }
            Write-ChangeJournal $change 'stopped'
            Clear-Diagnostics
            Set-DeploymentRecord $value
            if (!$current) { New-Service -Name $serviceName -BinaryPathName $image -StartupType Manual | Out-Null }
            elseif ($current.PathName -cne $image) { Set-ImagePath $image }
            Write-ChangeJournal $change 'configured'
            if ($running) {
                Start-ManagedService
                Wait-DeploymentReady $Candidate -RequireConvergence:$WaitForConvergence
            }
        }
        Write-ChangeJournal $change 'started'
        if ($Candidate.Format -in 2,3) {
            Write-DeploymentHistory $Candidate $previous
        }
        Write-ChangeJournal $change 'committed'
    } catch {
        Restore-FailedChange $_
    }
    [IO.File]::Delete($journal)
    if ($operation) {
        $operation.Result = if ($running) { 'applied' } else { 'configured' }
    } elseif ($value) {
        $application = if ($Live) { ' (live)' } else { '' }
        Write-Output "Active policy: $($Candidate.PolicyId)  Generation: $($Candidate.Generation)$application"
    }
    else { Write-Output "Restored legacy build: $($Candidate.BuildId)  Profile: $($Candidate.Profile)" }
}
