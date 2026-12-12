function Invoke-DeploymentAction($Service, [string] $Mode = $Action) {
    $active = Get-Deployment $Service
    if ($Mode -eq 'Install' -and $Service) { throw 'GoodbyeDPI already has a service. Use Update.' }
    if ($Mode -ne 'Install' -and !$Service) { throw 'The managed GoodbyeDPI service is not installed.' }
    if ($ExpectedRevision -and ($active.Format -ne 1 -or $ExpectedRevision -cne $active.BuildId)) {
        Throw-ManagementError 'stale_revision' 'The legacy revision changed. Review the change again.'
    }
    if ($ExpectedGeneration -and ($active.Format -notin 2,3 -or $ExpectedGeneration -cne [Convert]::ToUInt64($active.Generation, 16).ToString())) {
        Throw-ManagementError 'stale_generation' 'The policy generation changed. Review the change again.'
    }
    if ($Mode -in 'PreviewPolicy','ActivatePolicy','PreviewRollback','Rollback','PreviewRestore','Restore','PreviewPrune','Prune' -and
        $Service.State -cnotin 'Running','Stopped') {
        Throw-ManagementError 'service_changed' 'Wait for the service transition to finish, then review the change again.'
    }
    if ($Mode -in 'History','PreviewPrune','Prune','PreviewRestore','Restore' -and $active.Format -notin 2,3) {
        throw 'History requires a managed policy service.'
    }
    if ($Mode -eq 'History') { Get-HistorySummary $active; return }
    $trial = Get-TemporaryPolicy $active
    if ($trial -and $Mode -notin 'ConfirmPolicy','ExtendPolicy','PreviewRollback','Rollback','Uninstall') {
        Throw-ManagementError 'trial_pending' 'Confirm or roll back the temporary policy before replacing it.'
    }
    if ($WaitForConvergence -or $TemporarySeconds) {
        if ($active.Format -ne 3 -or $Service.State -cne 'Running' -or
            [version][Diagnostics.FileVersionInfo]::GetVersionInfo((Get-Paths $active.BuildId).Engine).ProductVersion -lt [version]'2.1') {
            Throw-ManagementError 'unsupported_activation' 'This option requires a running managed v2.1 or newer service.'
        }
    }
    switch ($Mode) {
        { $_ -in 'ConfirmPolicy','ExtendPolicy' } {
            if (!$trial -or [DateTime]::UtcNow -ge $trial.Deadline) {
                Throw-ManagementError 'no_trial' 'This generation has no unexpired temporary policy.'
            }
            if ($Mode -eq 'ExtendPolicy') {
                $expiry = [DateTimeOffset]::new($trial.Deadline).ToUnixTimeMilliseconds()
                if ($ExpectedExpiryMs -cne $expiry.ToString()) {
                    Throw-ManagementError 'stale_expiry' 'The trial deadline changed. Refresh the service status.'
                }
                $deadline = $trial.Deadline.AddSeconds($TemporarySeconds)
                if ($deadline -gt [DateTime]::UtcNow.AddDays(1)) {
                    Throw-ManagementError 'trial_limit' 'A trial cannot have more than 24 hours remaining.'
                }
                $record = '{0}|{1:x16}|{2}' -f (Convert-Activation $active),$deadline.ToFileTimeUtc(),$trial.Restore
                Set-ActivationValue 'TemporaryPolicyV3' $record
                if ($operation) {
                    $operation.RequestedGeneration = $ExpectedGeneration
                    $operation.Result = 'extended'
                } else { Write-Output "Temporary policy extended until $($deadline.ToString('u'))." }
                return
            }
            Set-ActivationValue 'TemporaryPolicyV3' $null
            if ($operation) {
                $operation.RequestedGeneration = $ExpectedGeneration
                $operation.Result = 'confirmed'
            } else { Write-Output 'Temporary policy confirmed.' }
            return
        }
        'Uninstall' {
            # Undoing an initial deployment has the same recovery steps as uninstalling it.
            $change = [pscustomobject]@{
                Schema = 2; Previous = $null; Candidate = $active; WasRunning = $true
                Hot = $false; Restore = $null; Phase = 'prepared'
            }
            Write-ChangeJournal $change 'prepared'
            Resolve-DeploymentChange $change | Out-Null
            if ($trial) { Set-ActivationValue 'TemporaryPolicyV3' $null }
            return
        }
        { $_ -in 'PreviewPrune','Prune' } {
            if ($Service.State -eq 'Running') { Wait-DeploymentReady $active $Service.ProcessId }
            $plan = Get-PrunePlan $active
            if ($Mode -eq 'PreviewPrune') { $plan; return }
            Invoke-HistoryPrune $plan
            return
        }
        { $_ -in 'PreviewRollback','Rollback','PreviewRestore','Restore' } {
            if ($active.Format -notin 2,3) { throw 'Rollback review requires a managed policy deployment.' }
            $candidate = if ($Mode -in 'PreviewRestore','Restore') { Get-RestoreTarget $active $Generation }
                         else { Get-RollbackTarget $active }
            if ($WaitForConvergence -and ($candidate.Format -ne 3 -or $candidate.BuildId -cne $active.BuildId)) {
                Throw-ManagementError 'unsupported_activation' 'Convergence requires a policy rollback on the current build.'
            }
            $review = Get-RollbackReview $Service $active $candidate
            if ($Mode -in 'PreviewRestore','Restore') {
                $review | Add-Member -NotePropertyName SourceGeneration -NotePropertyValue $Generation
            }
            if ($Mode -in 'PreviewRollback','PreviewRestore') { $review; return }
            if ($ExpectedReview -and $ExpectedReview -cne $review.ReviewToken) {
                Throw-ManagementError 'stale_review' 'The reviewed rollback no longer matches. Review the change again.'
            }
            if ($candidate.Format -in 2,3) { $candidate.Generation = New-PolicyGeneration }
            Switch-Deployment $Service $candidate -Live:$review.LiveActivation
            return
        }
        { $_ -in 'Install','PreviewUpdate','Update','PreviewPolicy','ActivatePolicy' } {
            $policyOnly = $Mode -in 'PreviewPolicy','ActivatePolicy'
            if ($policyOnly -and ($active.Format -notin 2,3 -or !$SettingsDirectory -or $Profile)) {
                throw 'Policy changes require a managed policy deployment and -SettingsDirectory.'
            }
            if ($Mode -ne 'Install' -and !$SettingsDirectory -and $active.Format -in 2,3 -and $Profile) {
                throw 'Use a policy file to change the managed configuration.'
            }
            $build = $null
            $newPolicy = $null
            $usesStage = $false
            $stageFailure = $null
            try {
                if ($policyOnly) { $build = Get-Paths $active.BuildId; Test-ReleasePayload $build -RequireManifest }
                else {
                    $publisher = if ($active) { Get-ReleasePublisher (Get-Paths $active.BuildId) }
                    $build = New-BuildRevision $PackageDirectory $publisher
                }
                $format = Get-PolicyFormat $build
                if ($active.Format -eq 3 -and $format -eq 2) {
                    throw 'Use Rollback to restore the previous v2 policy and its matching build.'
                }
                if ($active.Format -eq $format -and !$SettingsDirectory) { $policyId = $active.PolicyId }
                else {
                    $source = $SettingsDirectory
                    if (!$source -and $active.Format -eq 2 -and $format -eq 3) {
                        $source = Get-PolicyDirectory $active.PolicyId
                    }
                    $newPolicy = New-PolicyRevision $active $Profile $source $format
                    $policyId = $newPolicy
                }
                $review = Get-PolicyReview $Service $active $build $policyId -IncludeChanges:$policyOnly
                if ($TemporarySeconds -and !$review.LiveActivation) {
                    Throw-ManagementError 'restart_required' 'Temporary changes require compatible live policies.'
                }
                if ($Mode -in 'PreviewUpdate','PreviewPolicy') { $review; return }
                if ($ExpectedReview -and $ExpectedReview -cne $review.ReviewToken) {
                    Throw-ManagementError 'stale_review' 'The reviewed change no longer matches the service or candidate files. Review the change again.'
                }
                $candidate = [pscustomobject]@{ Format = $format; BuildId = $build.Id; PolicyId = $policyId; Generation = (New-PolicyGeneration) }
                $usesStage = $true
                Switch-Deployment $Service $candidate -Live:$review.LiveActivation
                return
            } catch {
                $stageFailure = $_
                throw
            } finally {
                if (!$usesStage) {
                    $stagedBuild = if (!$policyOnly) { $build }
                    Remove-StagedFiles $stagedBuild $newPolicy $stageFailure
                }
            }
        }
        default { throw 'Use PreviewPolicy or ActivatePolicy for a managed policy deployment.' }
    }
}
