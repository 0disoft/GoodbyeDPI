function Write-ManagementResult($Result) {
    if ($Json) { ConvertTo-Json -InputObject $Result -Depth 12 }
    else { $Result }
}

function Format-PolicyChange($Change) {
    $before = if ($null -eq $Change.Current) { '(none)' } else { $Change.Current }
    $after = if ($null -eq $Change.Candidate) { '(none)' } else { $Change.Candidate }
    if ($Change.Current -is [pscustomobject]) { $before = "$($before.protocol) / $($before.mode) (priority $($before.priority), $($before.include_count) included, $($before.exclude_count) excluded)" }
    if ($Change.Candidate -is [pscustomobject]) { $after = "$($after.protocol) / $($after.mode) (priority $($after.priority), $($after.include_count) included, $($after.exclude_count) excluded)" }
    if ($Change.Current.id -and $Change.Candidate.id -and $Change.Current.id -cne $Change.Candidate.id) {
        $rename = "Rule $($Change.Current.id) -> $($Change.Candidate.id)"
        if ($before -ceq $after) { return $rename }
        return "${rename}: $before -> $after"
    }
    "$($Change.Name): $before -> $after"
}

function Confirm-PolicyChange($Review) {
    Add-Type -AssemblyName System.Windows.Forms
    $effect = if ($Review.LiveActivation) { 'Apply without restarting the service.' }
              elseif ($Review.RestartRequired) { 'The service will restart to apply this change.' }
              else { 'The service will remain stopped.' }
    $lines = @("Current generation: $($Review.ActiveGeneration)", "Current build: $($Review.CurrentBuild)", $effect)
    if ($Review.BackupGeneration) { $lines += "Selected backup generation: $($Review.BackupGeneration)" }
    if ($Review.TemporarySeconds) {
        $lines += "Revert automatically after $($Review.TemporarySeconds) seconds unless you choose Keep temporary policy."
    }
    $title = 'Review GoodbyeDPI policy'
    if ($Review.Target) {
        $title = if ($Review.SourceGeneration) { "Restore GoodbyeDPI generation $($Review.SourceGeneration)" }
                 else { 'Review GoodbyeDPI rollback' }
        $lines += @('', "Target build: $($Review.Target.Build)", "Version: $($Review.Target.Version)")
        if ($Review.Target.Policy) { $lines += "Target policy: $($Review.Target.Policy)" }
        else { $lines += "Target profile: $($Review.Target.Profile)" }
    }
    if ($Review.PolicyChangesAvailable) {
        $lines += @('', "Policy changes: $($Review.PolicyChanges.Count)")
        foreach ($change in $Review.PolicyChanges | Select-Object -First 8) {
            $lines += Format-PolicyChange $change
        }
        if ($Review.PolicyChanges.Count -gt 8) { $lines += 'See the preview command for the remaining changes.' }
    } else {
        $lines += @('', 'Effective policy comparison is unavailable.')
    }
    if ($Review.SettingsFileChanges.Count) {
        $files = $Review.SettingsFileChanges | Select-Object -First 5
        $lines += @('', "Changed settings files ($($Review.SettingsFileChanges.Count)): $($files -join ', ')")
    }
    [Windows.Forms.MessageBox]::Show(($lines -join [Environment]::NewLine), $title,
        'OKCancel', 'Question', 'Button2') -eq 'OK'
}

function Show-PolicyResult($Receipt, [string] $Message) {
    Add-Type -AssemblyName System.Windows.Forms
    $lines = @("Result: $($Receipt.Result) ($($Receipt.Code))")
    if ($Message) { $lines += $Message }
    foreach ($field in 'RequestedGeneration','ConfiguredGeneration','AppliedGeneration') {
        $value = if ($Receipt.$field) { $Receipt.$field } else { 'Unavailable' }
        $lines += "$($field -creplace 'Generation$', ' generation'): $value"
    }
    if ($Receipt.ExpiresAtUnixMs) {
        $expires = [DateTimeOffset]::FromUnixTimeMilliseconds($Receipt.ExpiresAtUnixMs).LocalDateTime
        $lines += "Trial expires: $($expires.ToString('G'))"
    }
    if ($Receipt.Recovery -ne 'none') { $lines += "Recovery: $($Receipt.Recovery)" }
    $icon = if ($Receipt.Result -eq 'failed') { 'Error' } else { 'Information' }
    [Windows.Forms.MessageBox]::Show(($lines -join [Environment]::NewLine), 'GoodbyeDPI policy result',
        'OK', $icon) | Out-Null
}

function Write-OperationResult([string] $Result, [string] $Code, [string] $Message) {
    $configured = $null
    $applied = $null
    $converged = $false
    $expires = $null
    if ($lock) {
        try {
            $service = Get-ManagedService
            $deployment = Get-Deployment $service
            if ($deployment.Format -in 2,3) {
                $configured = [Convert]::ToUInt64($deployment.Generation, 16).ToString()
                if ($service.State -ceq 'Running') {
                    $status = Get-DeploymentStatus $deployment
                    if ($status.schema_version -eq $Deployment.Format -and $status.service_state -ceq 'running' -and
                        $status.service_pid -eq $service.ProcessId -and $status.engine.phase -ceq 'ready' -and
                        $status.engine.process_identity_verified -and
                        $status.configured_deployment.generation -ceq $configured -and
                        $status.configured_deployment.build_id -ceq $deployment.BuildId -and
                        $status.configured_deployment.policy_id -ceq $deployment.PolicyId) {
                        $applied = $status.engine.policy_generation
                        $converged = $status.policy.converged -eq $true -and $applied -ceq $configured
                        $expires = $status.policy.expires_at_unix_ms
                    }
                }
            }
        } catch {
            # An unavailable status query must not replace the operation's outcome.
        }
    }
    $receipt = [pscustomobject]@{
        SchemaVersion = 1; Action = $Action; Result = $Result; Code = $Code
        RequestedGeneration = $operation.RequestedGeneration
        ConfiguredGeneration = $configured; AppliedGeneration = $applied
        LiveActivation = $operation.LiveActivation; Recovery = $operation.Recovery
        Converged = $converged; ExpiresAtUnixMs = $expires
    }
    if ($policyDialog) { Show-PolicyResult $receipt $Message }
    else { Write-ManagementResult $receipt }
}

function Show-Comparison($Comparison) {
    $number = $Comparison.AppliedGeneration
    $expires = [DateTimeOffset]::FromUnixTimeMilliseconds($Comparison.ExpiresAtUnixMs).LocalDateTime
    Write-Output "Generation $($Comparison.BaselineGeneration) -> $number. Trial expires at $expires."
    foreach ($row in $Comparison.Results) {
        if ($Comparison.Samples -gt 1) {
            Write-Output ("#{0}  expected responses {1}/{2} -> {3}/{2}  ({4})" -f $row.Index,
                $row.Baseline.Matched,$Comparison.Samples,$row.Trial.Matched,$row.Change)
            Write-Output ("    Median / p95 (ms): {0} / {1} -> {2} / {3}" -f $row.Baseline.MedianMs,
                $row.Baseline.P95Ms,$row.Trial.MedianMs,$row.Trial.P95Ms)
            continue
        }
        Write-Output ("#{0}  {1} {2} -> {3} {4}  ({5})" -f $row.Index,$row.Baseline.outcome,
            $row.Baseline.http_status,$row.Trial.outcome,$row.Trial.http_status,$row.Change)
        Write-Output "    $($row.Trial.explanation)"
    }
    Write-Output "Keep: -Action ConfirmPolicy -ExpectedGeneration $number"
    Write-Output "Extend: -Action ExtendPolicy -ExpectedGeneration $number -ExpectedExpiryMs $($Comparison.ExpiresAtUnixMs) -TemporarySeconds 300"
    Write-Output "Revert: -Action Rollback -ExpectedGeneration $number"
}

function Select-HistorySnapshot($HistoryView) {
    Add-Type -AssemblyName System.Windows.Forms
    $form = New-Object Windows.Forms.Form
    try {
        $form.Text = 'GoodbyeDPI deployment history'
        $form.StartPosition = 'CenterScreen'
        $form.ClientSize = [Drawing.Size]::new(650,330)
        $form.FormBorderStyle = 'FixedDialog'
        $form.MaximizeBox = $false
        $list = New-Object Windows.Forms.ListView
        $list.SetBounds(12,12,626,262)
        $list.View = 'Details'
        $list.FullRowSelect = $true
        $list.MultiSelect = $false
        foreach ($name in 'Generation','State','Build','Policy') {
            [void]$list.Columns.Add($name,$(if ($name -in 'Build','Policy') { 210 } else { 86 }))
        }
        foreach ($row in $HistoryView.Snapshots) {
            $item = $list.Items.Add([string]$row.Generation)
            [void]$item.SubItems.Add($(if ($row.Active) { 'Active' } else { 'Saved' }))
            [void]$item.SubItems.Add([string]$row.BuildId)
            [void]$item.SubItems.Add([string]$row.PolicyId)
            if (!$row.Active) { $item.Tag = [string]$row.Generation }
        }
        $review = New-Object Windows.Forms.Button
        $review.Text = 'Review restore...'
        $review.SetBounds(394,287,130,30)
        $review.Enabled = $false
        $review.DialogResult = 'OK'
        $list.add_SelectedIndexChanged({
            $review.Enabled = $list.SelectedItems.Count -eq 1 -and [bool]$list.SelectedItems[0].Tag
        })
        $cancel = New-Object Windows.Forms.Button
        $cancel.Text = 'Close'
        $cancel.SetBounds(534,287,104,30)
        $cancel.DialogResult = 'Cancel'
        $form.CancelButton = $cancel
        $form.Controls.AddRange(@($list,$review,$cancel))
        if ($form.ShowDialog() -eq 'OK') { $list.SelectedItems[0].Tag }
    } finally { $form.Dispose() }
}

function Write-ManagementEnvelope($Name, $State, $Data, [Management.Automation.ErrorRecord] $Failure) {
    $code = 'ok'
    $stage = 'complete'
    $next = $null
    $message = $null
    $result = if ($Data.Result) { $Data.Result } else { 'completed' }
    if ($Name -eq 'Diagnose') { $next = $Data.NextAction }
    if ($Failure) {
        $result = 'failed'
        $stage = $State.Stage
        $message = $Failure.Exception.Message
        $code = $Failure.Exception.Data['GoodbyeDPICode']
        if (!$code) {
            $code = if ($Failure.Exception -is [TimeoutException]) { 'timeout' }
                elseif ($Failure.Exception -is [UnauthorizedAccessException]) { 'access_denied' }
                elseif (($Failure.Exception.HResult -band 65535) -in 32,33) { 'busy' }
                else { 'operation_failed' }
        }
        if ($code -in 'stale_review','stale_generation','stale_revision','stale_expiry') {
            $stage = 'validation'
            $review = @{ Repair = 'PreviewRepair'; ApplyNetwork = 'CheckNetwork'; ImportBundle = 'PreviewImport'
                Update = 'PreviewUpdate'; SwitchProfile = 'PreviewProfile'; Rollback = 'PreviewRollback'
                ActivatePolicy = 'PreviewPolicy'; ComparePolicy = 'PreviewPolicy'; Restore = 'PreviewRestore'
                Prune = 'PreviewPrune' }
            $next = if ($review[$Name]) { $review[$Name] } else { 'Diagnose' }
        } elseif ($code -in 'recovery_pending','recovery_failed' -or $Data.Recovery -eq 'failed') {
            $next = 'Recover'
        } elseif ($code -ne 'invalid_options') { $next = 'Diagnose' }
    }
    [ordered]@{
        schema_version = 2; action = $Name; result = $result; code = $code; stage = $stage
        retryable = $code -in 'busy','stale_review','stale_generation','stale_revision','stale_expiry','service_changed'
        next_action = $next; message = $message; data = $Data
    } | ConvertTo-Json -Depth 16
}
