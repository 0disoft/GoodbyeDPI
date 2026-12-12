#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string] $CurrentPackage,
    [switch] $AllowUnsignedCandidate,
    [Collections.Generic.List[string]] $CompletedChecks = [Collections.Generic.List[string]]::new()
)

$ErrorActionPreference = 'Stop'
$manager = Join-Path $CurrentPackage 'manage.ps1'
$control = Join-Path $CurrentPackage 'goodbyedpi-control.exe'
$version = [version](Get-Item -LiteralPath $control).VersionInfo.ProductVersion
$structured = $version -ge [version]'1.4'
$reviewedRollback = $version -ge [version]'1.5'
$fixture = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ('gdpi-live-reload-' + [Guid]::NewGuid().ToString('N')))
$before = New-Item -ItemType Directory -Path (Join-Path $fixture.FullName 'before')
$after = New-Item -ItemType Directory -Path (Join-Path $fixture.FullName 'after')
$cold = New-Item -ItemType Directory -Path (Join-Path $fixture.FullName 'cold')
$reject = New-Item -ItemType Directory -Path (Join-Path $fixture.FullName 'rejected')
foreach ($entry in @(@($before,'keep-http3','http-host-case'),@($after,'keep-http3','pass'),@($cold,'default','pass'))) {
    @('version = 3','activation = next-evaluation', "preset = $($entry[1])", 'unmatched = pass', '[policy fixture]', 'priority = 1',
      'protocol = http', "mode = $($entry[2])", 'include = hosts.txt') |
        Set-Content -LiteralPath (Join-Path $entry[0].FullName 'policy.ini') -Encoding ASCII
    'example.test' | Set-Content -LiteralPath (Join-Path $entry[0].FullName 'hosts.txt') -Encoding ASCII
}
Copy-Item -LiteralPath (Join-Path $after.FullName 'policy.ini'),(Join-Path $after.FullName 'hosts.txt') -Destination $reject.FullName

function Read-Service {
    Get-CimInstance -ClassName Win32_Service -Filter "Name = 'GoodbyeDPI'"
}

function Start-Control([string] $Arguments) {
    $info = [Diagnostics.ProcessStartInfo]::new($control, $Arguments)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    [Diagnostics.Process]::Start($info)
}

function Read-Status {
    $process = Start-Control '--status --json'
    try {
        $text = $process.StandardOutput.ReadToEndAsync()
        if (!$process.WaitForExit(10000)) { $process.Kill(); throw 'Status timed out.' }
        if ($process.ExitCode) { throw "Status failed: $($process.ExitCode)." }
        $text.GetAwaiter().GetResult() | ConvertFrom-Json
    } finally { $process.Dispose() }
}

function Invoke-JsonManager([string] $Script, [string] $Arguments, [int] $ExpectedExit = 0, [switch] $Dialog, [switch] $V2) {
    $outputMode = if ($Dialog) { '-ReviewInDialog' } elseif ($V2) { '-JsonV2' } else { '-Json' }
    $command = '-NoProfile -ExecutionPolicy RemoteSigned -File "{0}" {1} {2}' -f $Script,$Arguments,$outputMode
    $info = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'powershell.exe'), $command)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $info.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($info)
    try {
        $text = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(90000)) { $process.Kill(); throw 'Management command timed out.' }
        $errorText = $errors.GetAwaiter().GetResult()
        if ($process.ExitCode -ne $ExpectedExit) { throw "Unexpected manager exit ($($process.ExitCode)): $errorText" }
        [pscustomobject]@{ Result = ($text.GetAwaiter().GetResult() | ConvertFrom-Json); Stderr = $errorText }
    } finally { $process.Dispose() }
}

function Test-Comparison([int] $Repeat = 1) {
    $initial = Read-Status
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $server = [PowerShell]::Create()
    try {
        $listener.Start()
        $url = 'http://' + $listener.LocalEndpoint.ToString()
        $null = $server.AddScript({
            param($Listener, $Rounds)
            $ErrorActionPreference = 'Stop'
            foreach ($index in 0..(4 * $Rounds - 1)) {
                $accept = $Listener.AcceptTcpClientAsync()
                if (!$accept.Wait(45000)) { throw 'Timed out waiting for comparison request.' }
                $client = $accept.Result
                try {
                    $client.ReceiveTimeout = 5000
                    $stream = $client.GetStream()
                    $reader = [IO.StreamReader]::new($stream)
                    $line = $reader.ReadLine()
                    if ($line -notmatch '^GET /private-(a|b) HTTP/1\.1$') { throw 'Unexpected target.' }
                    $code = if ($Matches[1] -eq 'a') { if ($index -lt (2 * $Rounds)) { 503 } else { 204 } }
                            else { if ($index -lt (2 * $Rounds)) { 403 } else { 503 } }
                    while ($reader.ReadLine()) {}
                    $bytes = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 $code Test" + [Environment]::NewLine +
                        'Content-Length: 0' + [Environment]::NewLine + 'Connection: close' + [Environment]::NewLine + [Environment]::NewLine)
                    $stream.Write($bytes,0,$bytes.Length)
                } finally { $client.Dispose() }
            }
        }).AddArgument($listener).AddArgument($Repeat)
        $pending = $server.BeginInvoke()
        $settings = $after.FullName
        $preview = & $manager PreviewPolicy -SettingsDirectory $settings -TemporarySeconds 90 -Json | ConvertFrom-Json
        $options = @{}
        if ($Repeat -gt 1) { $options.Samples = $Repeat }
        $raw = & $manager ComparePolicy @options -SettingsDirectory $settings -TemporarySeconds 90 -Targets "$url/private-a","$url/private-b" -ExpectedStatus 204,403 -ExpectedReview $preview.ReviewToken -ExpectedGeneration $preview.ActiveGeneration -Json
        $null = $server.EndInvoke($pending)
        if ($server.HadErrors) { throw ($server.Streams.Error | Out-String) }
        if (($raw -join '') -match 'private-|127\.0\.0\.1|run_id|profile|pid') { throw 'Comparison exposed private fields.' }
        $comparison = $raw | ConvertFrom-Json
        $trial = Read-Status
        Assert-SameProcess $initial $trial
        if (!$comparison.Comparable -or $comparison.Results.Count -ne 2 -or
            ($Repeat -eq 1 -and ($comparison.SchemaVersion -ne 1 -or $comparison.Results[0].Change -cne 'now_expected' -or
                                  $comparison.Results[1].Change -cne 'lost_expected')) -or
            $comparison.BaselineGeneration -cne $initial.engine.policy_generation -or
            $comparison.AppliedGeneration -ceq $comparison.BaselineGeneration -or !$comparison.ExpiresAtUnixMs -or
            $comparison.AppliedGeneration -cne $trial.engine.policy_generation -or
            $comparison.ExpiresAtUnixMs -ne $trial.policy.expires_at_unix_ms) { throw 'Incorrect policy comparison.' }
        if ($Repeat -gt 1) {
            if ($comparison.SchemaVersion -ne 2 -or $comparison.Samples -ne $Repeat -or
                $comparison.Results[0].Change -ne 'improved' -or $comparison.Results[1].Change -ne 'worsened' -or
                $comparison.Results[0].Trial.Matched -ne $Repeat -or $comparison.Results[1].Baseline.Matched -ne $Repeat) {
                throw 'Repeated comparison failed.'
            }
            $saved = Join-Path $fixture.FullName 'compare.json'
            $report = Join-Path $fixture.FullName 'support.json'
            $raw | Set-Content -LiteralPath $saved -Encoding UTF8
            $export = & $manager SupportReport -ReportPath $report -ComparisonPath $saved -IncludeRuntime -Json | ConvertFrom-Json
            $text = Get-Content -LiteralPath $report -Raw
            $support = $text | ConvertFrom-Json
            if ($export.Result -ne 'exported' -or $support.runtime.active_generation -ne $comparison.AppliedGeneration -or
                $support.connection.results[0].Trial.Count -ne $Repeat -or
                $text -match 'private-|127\.0\.0\.1|run_id|profile|pid|policy_id|build_id|\\Users\\') {
                throw 'Incorrect support report or private fields.'
            }
            Write-Output 'Repeated trial and redacted runtime support export passed.'
        }
        $null = & $manager Rollback -ExpectedGeneration $comparison.AppliedGeneration -WaitForConvergence -Json
        if ((Read-Status).configured_deployment.policy_id -cne $initial.configured_deployment.policy_id) {
            throw 'Comparison trial did not preserve rollback.'
        }
        if ($Repeat -eq 1) { $CompletedChecks.Add('policy_comparison') }
        Write-Output 'Paired multi-target policy comparison, status expectations, redaction and rollback passed.'
    } finally {
        $listener.Stop()
        $server.Dispose()
    }
}

function Test-History {
    $original = Read-Status
    $source = $original.engine.policy_generation
    $first = & $manager ActivatePolicy -SettingsDirectory $before.FullName -Json | ConvertFrom-Json
    $second = & $manager ActivatePolicy -SettingsDirectory $after.FullName -Json | ConvertFrom-Json
    $list = & $manager History -Json | ConvertFrom-Json
    if (!$list.Snapshots[0].Active -or $list.Snapshots[0].Generation -cne $second.AppliedGeneration -or
        $source -notin $list.Snapshots.Generation) { throw 'History did not identify the active or original snapshot.' }
    $preview = & $manager PreviewRestore -Generation $source -Json | ConvertFrom-Json
    if ($preview.Action -cne 'Restore' -or !$preview.LiveActivation -or
        $preview.Target.Policy -cne $original.configured_deployment.policy_id) { throw 'Incorrect restore preview.' }
    $result = & $manager Restore -Generation $source -ExpectedGeneration $preview.ActiveGeneration -ExpectedReview $preview.ReviewToken -Json |
        ConvertFrom-Json
    $current = Read-Status
    Assert-SameProcess $original $current
    if (!$result.Converged -or [uint64]$result.AppliedGeneration -le [uint64]$second.AppliedGeneration -or
        $current.configured_deployment.policy_id -cne $original.configured_deployment.policy_id) {
        throw 'Restore did not publish the selected policy under a new generation.'
    }
    $options = @{ KeepLast = 1; KeepGeneration = @($source); Json = $true }
    $plan = & $manager PreviewPrune @options | ConvertFrom-Json
    if ($first.AppliedGeneration -notin $plan.Generations -or $source -in $plan.Generations -or
        $second.AppliedGeneration -in $plan.Generations -or !$plan.Policies.Count) { throw 'Unexpected prune plan.' }
    $null = & $manager Prune @options -ExpectedReview $plan.ReviewToken -ExpectedGeneration $plan.ActiveGeneration
    $remaining = & $manager History -Json | ConvertFrom-Json
    if ($source -notin $remaining.Snapshots.Generation -or $first.AppliedGeneration -in $remaining.Snapshots.Generation -or
        (& $manager PreviewPrune @options | ConvertFrom-Json).Generations.Count) { throw 'Prune was not idempotent.' }
    $next = & $manager PreviewRollback -Json | ConvertFrom-Json
    if ($next.Target.Policy -cne $list.Snapshots[0].PolicyId) { throw 'Prune broke rollback.' }
    $null = & $manager PreviewRestore -Generation $source -Json
    if ($version -ge [version]'2.5') {
        # Drive the actual picker, substituting only the user confirmation and final result.
        $script = Join-Path $fixture.FullName 'restore-dialog.ps1'
        $text = Get-Content -LiteralPath $manager -Raw
        $tokens = $errors = $null
        $tree = [Management.Automation.Language.Parser]::ParseInput($text,[ref]$tokens,[ref]$errors)
        if ($errors) { throw ($errors | Out-String) }
        foreach ($name in 'Show-PolicyResult','Confirm-PolicyChange') {
            $node = $tree.Find({ param($n)
                $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name
            }, $false)
            $replacement = if ($name -eq 'Show-PolicyResult') { 'function Show-PolicyResult($Receipt,$Message) { $Receipt | ConvertTo-Json }' }
                else { 'function Confirm-PolicyChange($Review) { $Review.Action -eq "Restore" -and $Review.SourceGeneration -eq "' + $source + '" }' }
            $text = $text.Remove($node.Extent.StartOffset,$node.Extent.Text.Length).Insert($node.Extent.StartOffset,$replacement)
        }
        $hook = '$form.add_Shown({
            $unlocked = [IO.File]::Open((Join-Path $root "manage.lock"), "Open", "Read", "None")
            $unlocked.Dispose()
            foreach ($item in $list.Items) {
                if ($item.Tag -eq "SELECTED_GENERATION") {
                    $item.Selected = $true
                    $review.PerformClick()
                    break
                }
            }
            if ($form.DialogResult -ne "OK") { $form.Close() }
        })'
        $anchor = '        if ($form.ShowDialog()'
        if (!$text.Contains($anchor)) { throw 'Missing history form.' }
        [IO.File]::WriteAllText($script,$text.Replace($anchor,$hook.Replace('SELECTED_GENERATION',$source) + [Environment]::NewLine + $anchor))
        $args = "-Action Restore -ExpectedGeneration $($current.engine.policy_generation)"
        $restored = (Invoke-JsonManager $script $args -Dialog).Result
        if (!$restored.Converged -or [uint64]$restored.AppliedGeneration -le [uint64]$current.engine.policy_generation -or
            (Read-Status).configured_deployment.policy_id -cne $original.configured_deployment.policy_id) {
            throw 'The dashboard restore did not apply the reviewed snapshot.'
        }
        Write-Output 'History picker and reviewed restore passed.'
    }
    $CompletedChecks.Add('history_restore_prune')
    Write-Output 'History, selected restore, retained snapshots and reviewed cleanup passed.'
}

function Test-TemporaryPolicy {
    $initial = Read-Status
    if (!$initial.policy.converged -or $initial.policy.state -cne 'converged') { throw 'Missing initial convergence.' }
    $settings = $after.FullName
    $preview = & $manager PreviewPolicy -SettingsDirectory $settings -TemporarySeconds 12 -Json | ConvertFrom-Json
    if ($preview.ActivationState -cne 'prepared' -or $preview.TemporarySeconds -ne 12 -or !$preview.LiveActivation) {
        throw 'Temporary policy preview did not bind the duration.'
    }
    $wrong = Invoke-JsonManager $manager ('-Action ActivatePolicy -TemporarySeconds 60 -SettingsDirectory "{0}" -ExpectedReview {1}' -f
        $settings,$preview.ReviewToken) 1
    if ($wrong.Result.Code -cne 'stale_review') { throw 'Changing the reviewed duration was accepted.' }
    $receipt = & $manager ActivatePolicy -SettingsDirectory $settings -ExpectedReview $preview.ReviewToken -TemporarySeconds 12 -WaitForConvergence -Json |
        ConvertFrom-Json
    $trial = Read-Status
    Assert-SameProcess $initial $trial
    if (!$receipt.Converged -or !$receipt.ExpiresAtUnixMs -or $receipt.AppliedGeneration -cne $trial.policy.active_generation -or
        $trial.policy.expires_at_unix_ms -ne $receipt.ExpiresAtUnixMs -or !$trial.policy.converged -or
        $trial.configured_deployment.policy_id -ceq $initial.configured_deployment.policy_id) {
        throw 'The temporary generation was not acknowledged.'
    }
    if ($version -ge [version]'2.2') {
        if ($version -ge [version]'2.7') {
            try {
                & (Join-Path $fixture.FullName 'network.ps1') BindNetwork -Automatic
                throw 'Binding a temporary policy was accepted.'
            } catch { if ($_.Exception.Data['GoodbyeDPICode'] -ne 'trial_pending') { throw } }
        }
        $generation = $receipt.AppliedGeneration
        $oldExpiry = $receipt.ExpiresAtUnixMs
        $extend = "-Action ExtendPolicy -ExpectedGeneration $generation -ExpectedExpiryMs $oldExpiry"
        $extended = & $manager ExtendPolicy -ExpectedGeneration $generation -ExpectedExpiryMs $oldExpiry -TemporarySeconds 15 -Json |
            ConvertFrom-Json
        if ($extended.Result -cne 'extended' -or !$extended.Converged -or $extended.AppliedGeneration -cne $generation -or
            $extended.ExpiresAtUnixMs -ne $oldExpiry + 15000) { throw 'Extension changed generation or deadline incorrectly.' }
        $duplicate = Invoke-JsonManager $manager "$extend -TemporarySeconds 15" 1
        if ($duplicate.Result.Code -cne 'stale_expiry') { throw 'Duplicate extension was accepted.' }
        $limit = Invoke-JsonManager $manager ("-Action ExtendPolicy -ExpectedGeneration $generation " +
            "-ExpectedExpiryMs $($extended.ExpiresAtUnixMs) -TemporarySeconds 86400") 1
        if ($limit.Result.Code -cne 'trial_limit') { throw 'Extension exceeded the remaining time limit.' }
        while ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() -le $oldExpiry + 500) { Start-Sleep -Milliseconds 200 }
        $stillActive = Read-Status
        Assert-SameProcess $trial $stillActive
        if ($stillActive.policy.active_generation -cne $generation -or
            $stillActive.policy.expires_at_unix_ms -ne $extended.ExpiresAtUnixMs) {
            throw 'The original deadline overrode a successful extension.'
        }
        $CompletedChecks.Add('trial_extension')
        Write-Output 'In-place extension, duplicate rejection and remaining time limit passed.'
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(35)
    do {
        Start-Sleep -Milliseconds 350
        $restored = Read-Status
        if ([DateTime]::UtcNow -gt $deadline) { throw 'The temporary policy did not expire.' }
    } until ($restored.policy.converged -and $restored.configured_deployment.policy_id -ceq $initial.configured_deployment.policy_id)
    Assert-SameProcess $initial $restored
    if ($restored.policy.expires_at_unix_ms -or [uint64]$restored.policy.active_generation -le [uint64]$receipt.AppliedGeneration) {
        throw 'Expiry did not restore the original policy under a newer generation.'
    }
    $stale = Invoke-JsonManager $manager "-Action ConfirmPolicy -ExpectedGeneration $($receipt.AppliedGeneration)" 1
    if ($stale.Result.Code -cne 'stale_generation') { throw 'A stale confirmation succeeded.' }

    $second = & $manager ActivatePolicy -SettingsDirectory $settings -TemporarySeconds 20 -Json | ConvertFrom-Json
    Restart-Service GoodbyeDPI
    $pending = Read-Status
    if ($pending.policy.expires_at_unix_ms -ne $second.ExpiresAtUnixMs) { throw 'Service restart lost the deadline.' }
    $kept = & $manager ConfirmPolicy -ExpectedGeneration $second.AppliedGeneration -Json | ConvertFrom-Json
    if ($kept.Result -cne 'confirmed' -or $kept.ExpiresAtUnixMs) { throw 'Confirmation did not remove the deadline.' }
    $rollback = & $manager Rollback -WaitForConvergence -Json | ConvertFrom-Json
    if (!$rollback.Converged -or $rollback.RequestedGeneration -cne $rollback.AppliedGeneration) {
        throw 'The explicit rollback did not converge.'
    }
    while ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() -le $second.ExpiresAtUnixMs + 500) { Start-Sleep -Milliseconds 200 }
    $final = Read-Status
    if ($final.policy.active_generation -cne $rollback.AppliedGeneration -or
        $final.configured_deployment.policy_id -cne $initial.configured_deployment.policy_id) {
        throw 'A stale deadline replaced a newer generation.'
    }
    $CompletedChecks.Add('temporary_policy')
    Write-Output 'Live expiry, restart, confirmation, stale generation and rollback convergence passed.'
}

function Test-PolicyConfirmation($Before) {
    # Drive the same CLI entry point as the tray, substituting just the two modal dialogs.
    $source = Get-Content -LiteralPath $manager -Raw
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$errors)
    if ($errors) { throw ($errors | Out-String) }
    $show = 'function Show-PolicyResult($Receipt, [string] $Message) { $Receipt | ConvertTo-Json -Depth 12 }'
    $confirm = @'
function Confirm-PolicyChange($Review) {
    $unlocked = [IO.File]::Open((Join-Path $root 'manage.lock'), 'Open', 'Read', 'None')
    $unlocked.Dispose()
    if (Test-Path -LiteralPath (Join-Path $SettingsDirectory 'confirm.txt')) {
        'changed.test' | Set-Content -LiteralPath (Join-Path $SettingsDirectory 'hosts.txt') -Encoding ASCII
        return $true
    }
    return $false
}
'@
    foreach ($name in 'Show-PolicyResult','Confirm-PolicyChange') {
        $definition = $ast.Find({ param($node)
            $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
        }, $false)
        $replacement = if ($name -eq 'Show-PolicyResult') { $show } else { $confirm }
        $source = $source.Remove($definition.Extent.StartOffset,$definition.Extent.Text.Length).Insert($definition.Extent.StartOffset,$replacement)
    }
    $script = Join-Path $fixture.FullName 'manager-dialog-fixture.ps1'
    [IO.File]::WriteAllText($script,$source)
    $arguments = '-Action ActivatePolicy -SettingsDirectory "{0}" -ExpectedGeneration {1}' -f $after.FullName,$Before.engine.policy_generation
    $cancelled = Invoke-JsonManager $script $arguments -Dialog
    if ($cancelled.Result -or (Read-Status).engine.policy_generation -cne $Before.engine.policy_generation) {
        throw 'Dismissing the review mutated the active policy or showed an operation result.'
    }
    $marker = Join-Path $after.FullName 'confirm.txt'
    try {
        [IO.File]::WriteAllText($marker,'confirm')
        $rejected = Invoke-JsonManager $script $arguments -ExpectedExit 2 -Dialog
        if ($rejected.Result.Code -cne 'stale_review' -or
            $rejected.Result.AppliedGeneration -cne $Before.engine.policy_generation) {
            throw 'Editing a same-size domain list during confirmation did not invalidate the review.'
        }
    } finally {
        [IO.File]::Delete($marker)
        'example.test' | Set-Content -LiteralPath (Join-Path $after.FullName 'hosts.txt') -Encoding ASCII
    }
}

function Assert-SameProcess($Previous, $Current) {
    if ($Current.service_state -cne 'running' -or $Previous.service_pid -ne $Current.service_pid -or
        $Previous.engine.run_id -cne $Current.engine.run_id) {
        throw 'The managed service process changed during a live policy change.'
    }
}

function Start-PausedActivation($Review) {
    $script = Join-Path $fixture.FullName 'paused.ps1'
    $source = Get-Content -LiteralPath $manager -Raw
    $point = [regex]'if \(\$Live\) \{\s+Set-ActivationValue "ActiveDeploymentV\$\(\$Candidate\.Format\)" \$value'
    if ($point.Matches($source).Count -ne 1) { throw 'Missing live activation point.' }
    $pause = @'
if ($Live) {
            [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'ready'), '')
            $until = [DateTime]::UtcNow.AddSeconds(30)
            while (![IO.File]::Exists((Join-Path $PSScriptRoot 'resume'))) {
                if ([DateTime]::UtcNow -ge $until) { throw 'Probe handshake timed out.' }
                Start-Sleep -Milliseconds 20
            }
            Set-ActivationValue 'ActiveDeploymentV3' $value
'@
    [IO.File]::WriteAllText($script, $point.Replace($source, { $pause }, 1))
    $arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Action ActivatePolicy -SettingsDirectory "{1}" -ExpectedGeneration {2} -ExpectedReview {3}' -f
        $script,$after.FullName,$Review.ActiveGeneration,$Review.ReviewToken
    Start-Process (Join-Path $PSHOME 'powershell.exe') -ArgumentList $arguments -PassThru -WindowStyle Hidden `
        -RedirectStandardError (Join-Path $fixture.FullName 'activation.err')
}

function Interrupt-LiveChange {
    $fault = Join-Path $fixture.FullName 'interrupted.ps1'
    $source = Get-Content -LiteralPath $manager -Raw
    $line = 'Wait-DeploymentReady $Candidate $current.ProcessId -RequireConvergence:($WaitForConvergence -or $TemporarySeconds)'
    if ([regex]::Matches($source, [regex]::Escape($line)).Count -ne 1) { throw 'Missing live fault point.' }
    [IO.File]::WriteAllText($fault, $source.Replace($line, $line + [Environment]::NewLine + '            Stop-Process -Id $PID -Force'))
    $args = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Action ActivatePolicy -SettingsDirectory "{1}"' -f $fault,$after.FullName
    $worker = Start-Process (Join-Path $PSHOME 'powershell.exe') -ArgumentList $args -PassThru -WindowStyle Hidden
    try {
        if (!$worker.WaitForExit(90000)) { $worker.Kill(); throw 'Interrupted activation timed out.' }
        if ($worker.ExitCode -eq 0) { throw 'The interruption did not terminate the manager.' }
    } finally { $worker.Dispose() }
}

function Assert-ActivationRejected([string] $Kind, [string] $InvalidPolicy) {
    $old = Read-Status
    $fault = Join-Path $fixture.FullName "$Kind.ps1"
    $source = Get-Content -LiteralPath $manager -Raw
    $point = [regex]'if \(\$Live\) \{\s+Set-ActivationValue "ActiveDeploymentV\$\(\$Candidate\.Format\)" \$value'
    if ($point.Matches($source).Count -ne 1) { throw 'Missing activation rejection test point.' }
    $replacement = @'
if ($Live) {
            [IO.File]::Copy((Join-Path $PSScriptRoot 'invalid-policy.ini'),
                (Join-Path (Get-PolicyDirectory $Candidate.PolicyId) 'policy.ini'), $true)
            Set-ActivationValue 'ActiveDeploymentV3' $value
'@
    Set-Content -LiteralPath (Join-Path $fixture.FullName 'invalid-policy.ini') -Value $InvalidPolicy -Encoding Ascii
    [IO.File]::WriteAllText($fault, $point.Replace($source, { $replacement }, 1))
    $message = $null
    $failure = $null
    if ($structured) {
        $response = Invoke-JsonManager $fault ('-Action ActivatePolicy -SettingsDirectory "{0}"' -f $reject.FullName) 1
        $message = $response.Stderr
        $failure = $response.Result
    } else {
        try {
            & $fault ActivatePolicy -SettingsDirectory $reject.FullName
        } catch { $message = $_.Exception.Message }
    }
    if (!$message -or !$message.Contains("($Kind)")) {
        throw "The manager did not report the engine's rejection ($Kind). Result was [$message]."
    }
    $restored = Read-Status
    Assert-SameProcess $old $restored
    if ($restored.configured_deployment.policy_id -cne $old.configured_deployment.policy_id -or
        [uint64]$restored.engine.policy_generation -le [uint64]$old.engine.policy_generation -or
        $restored.policy_activation.result -ceq $Kind) {
        throw 'A rejection did not restore the previous policy or left a stale result.'
    }
    if ($structured -and ($failure.SchemaVersion -ne 1 -or $failure.Action -cne 'ActivatePolicy' -or
        $failure.Result -cne 'failed' -or $failure.Code -cne $Kind -or $failure.Recovery -cne 'restored' -or
        !$failure.LiveActivation -or $failure.RequestedGeneration -isnot [string] -or
        [uint64]$failure.RequestedGeneration -le [uint64]$old.engine.policy_generation -or
        [uint64]$failure.RequestedGeneration -ge [uint64]$restored.engine.policy_generation -or
        $failure.AppliedGeneration -cne $restored.engine.policy_generation -or
        $failure.ConfiguredGeneration -cne $restored.configured_deployment.generation)) {
        throw "The JSON receipt did not distinguish the rejected and restored generations: $($failure | ConvertTo-Json -Compress)"
    }
    Write-Output "The engine reported $Kind and the manager recovered in place."
}

function Test-NetworkPolicy($Initial) {
    $fake = Join-Path $fixture.FullName 'network.ps1'
    $source = Get-Content -LiteralPath $manager -Raw
    $stub = 'function Get-ConnectedNetworks { return [pscustomobject]@{ Id = "a" * 32; Name = "Lab" }'
    $source.Replace('function Get-ConnectedNetworks {', $stub + [Environment]::NewLine) |
        Set-Content -LiteralPath $fake -Encoding UTF8
    $recipe = Join-Path $fixture.FullName 'recipe.json'
    $destination = Join-Path $fixture.FullName 'home'
    '{"SchemaVersion":1,"Defaults":{"preset":"keep-http3","unmatched":"pass"},"Lists":{"sites":["example.test"]},"Rules":{"web":{"Protocol":"http","Mode":"inherit","Include":["sites"]}},"Policies":{"home":{"Rules":["web"]}}}' |
        Set-Content -LiteralPath $recipe -Encoding ASCII
    $built = & $manager BuildPolicy -RecipePath $recipe -Profile home -SettingsDirectory $destination -Json | ConvertFrom-Json
    $check = & $manager PreviewPolicy -SettingsDirectory $destination -Json | ConvertFrom-Json
    if ($built.Result -cne 'built' -or $check.Policy.rules[0].id -cne 'web') { throw 'Recipe CLI validation failed.' }
    $bundle = Join-Path $fixture.FullName 'settings.json'
    $export = & $manager ExportBundle -BundlePath $bundle -Json | ConvertFrom-Json
    if ($export.Files -ne 2) { throw 'Expected only the native policy and its list.' }
    $labels = @{}
    if ($version -ge [version]'2.10') { $labels = @{ NetworkAlias = 'Lab A'; PolicyLabel = 'Primary' } }
    $binding = & $fake BindNetwork -Json @labels | ConvertFrom-Json
    if ($binding.Automatic -or $binding.PolicyId -cne $Initial.configured_deployment.policy_id) { throw 'Unexpected binding.' }
    try {
        if ($version -ge [version]'2.10') {
            $inventory = & $fake Networks -Json | ConvertFrom-Json
            $saved = $inventory.Bindings | Where-Object NetworkId -eq $binding.NetworkId
            if ($saved.Alias -cne 'Lab A' -or $saved.PolicyLabel -cne 'Primary') { throw 'Binding labels missing.' }
            $multi = Join-Path $fixture.FullName 'multiple.ps1'
            $second = $stub.Replace('return [pscustomobject]', '[pscustomobject]@{Id="b"*32;Name="Lab"}; return [pscustomobject]')
            [IO.File]::WriteAllText($multi, (Get-Content $fake -Raw).Replace($stub,$second))
        }
        $null = & $manager ActivatePolicy -SettingsDirectory $after.FullName -Json
        $manual = & $fake CheckNetwork -Json | ConvertFrom-Json
        if ($manual.Automatic -or $manual.Result -cne 'suggested') { throw 'Expected manual proposal.' }
        $receipt = & $fake ApplyNetwork -NetworkId $binding.NetworkId -ExpectedReview $manual.Review.ReviewToken -Json | ConvertFrom-Json
        $restored = Read-Status
        Assert-SameProcess $Initial $restored
        if ($restored.configured_deployment.policy_id -cne $binding.PolicyId -or $receipt.Generation -cne $restored.engine.policy_generation) {
            throw 'Network switch did not restore the bound snapshot.'
        }
        $null = & $fake BindNetwork -Automatic -Json
        $null = & $manager ActivatePolicy -SettingsDirectory $after.FullName -Json
        $auto = & $fake CheckNetwork -Json | ConvertFrom-Json
        if (!$auto.Automatic) { throw 'Missing live automatic proposal.' }
        try {
            & $fake ApplyNetwork -NetworkId $binding.NetworkId -ExpectedReview $manual.Review.ReviewToken
            throw 'Accepted stale network review.'
        } catch { if ($_.Exception.Data['GoodbyeDPICode'] -ne 'stale_review') { throw } }
        if ($version -ge [version]'2.10') {
            $choice = & $multi CheckNetwork -NetworkId $binding.NetworkId -Json | ConvertFrom-Json
            if ($choice.Automatic -or $choice.Result -ne 'suggested') { throw 'Ambiguous network offered automatic switching.' }
            $watch = Join-Path $fixture.FullName 'watch.ps1'
            $visit = '$session = @{Id="a"*32;Arrival=(Get-ActivationValue "ActiveDeploymentV3")}; Invoke-NetworkVisit $session; $session.Phase'
            [IO.File]::WriteAllText($watch, (Get-Content $fake -Raw).Replace('{ Show-NetworkMonitor }',"{ $visit }"))
            if ((& $watch WatchNetwork) -ne 'applied' -or (Read-Status).configured_deployment.policy_id -cne $binding.PolicyId) {
                throw 'Automatic visit did not activate the reviewed binding.'
            }
            $null = & $manager ActivatePolicy -SettingsDirectory $after.FullName -Json
        }
        $CompletedChecks.Add('network_binding')
        if ($version -ge [version]'2.13') {
            $set = Join-Path $fixture.FullName 'backup.json'
            $old = $Initial.engine.policy_generation
            $prior = Read-Status
            $now = $prior.engine.policy_generation
            $saved = & $manager ExportBundle -BackupGeneration $old,$now -BundlePath $set -Json | ConvertFrom-Json
            $raw = Get-Content -LiteralPath $set -Raw
            $doc = $raw | ConvertFrom-Json
            if ($saved.Result -ne 'exported' -or $doc.Policies.Count -ne 2 -or
                $raw -match 'BuildId|PolicyId|NetworkId|Lab A|\.exe|\.sys|\.dll') { throw 'Invalid backup set.' }
            $plan = & $manager PreviewImport -BundlePath $set -Generation $old -Json | ConvertFrom-Json
            if ($plan.BackupGeneration -cne $old -or !$plan.PolicyChangesAvailable -or !$plan.PolicyChanges.Count) {
                throw 'Backup preview missed policy changes.'
            }
            try {
                & $manager ImportBundle -BundlePath $set -Generation $now -ExpectedGeneration $now -ExpectedReview $plan.ReviewToken
                throw 'Accepted a different generation with the same review.'
            } catch { if ($_.Exception.Data['GoodbyeDPICode'] -ne 'stale_review') { throw } }
            if ((Read-Status).engine.policy_generation -cne $now) { throw 'Failed import changed active policy.' }
            # Keep the same source generation and a valid file checksum, but change
            # one domain without changing the count shown by the preview.
            $changedSet = Join-Path $fixture.FullName 'changed-backup.json'
            $selected = $doc.Policies | Where-Object Generation -CEQ $old
            $entry = $selected.Files | Where-Object Name -CEQ 'rule-01-include.txt'
            $bytes = [Text.Encoding]::ASCII.GetBytes("different.test`r`n")
            $entry.Content = [Convert]::ToBase64String($bytes)
            $hash = [Security.Cryptography.SHA256]::Create()
            try { $entry.SHA256 = [BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-','').ToLowerInvariant() }
            finally { $hash.Dispose() }
            $doc | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $changedSet -Encoding UTF8
            $changedPlan = & $manager PreviewImport -BundlePath $changedSet -Generation $old -Json | ConvertFrom-Json
            if (!$changedPlan.ReviewToken -or $changedPlan.ReviewToken -ceq $plan.ReviewToken) {
                throw 'Domain changes must invalidate the selected backup review.'
            }
            try {
                & $manager ImportBundle -BundlePath $changedSet -Generation $old -ExpectedGeneration $now -ExpectedReview $plan.ReviewToken
                throw 'Accepted changed content with the original review.'
            } catch { if ($_.Exception.Data['GoodbyeDPICode'] -ne 'stale_review') { throw } }
            $unchanged = Read-Status
            Assert-SameProcess $prior $unchanged
            if ($unchanged.engine.policy_generation -cne $now -or
                $unchanged.configured_deployment.generation -cne $now -or
                $unchanged.configured_deployment.policy_id -cne $prior.configured_deployment.policy_id) {
                throw 'A rejected backup changed the deployment.'
            }
            $restoration = & $manager ImportBundle -BundlePath $set -Generation $old -ExpectedGeneration $now -ExpectedReview $plan.ReviewToken -Json | ConvertFrom-Json
            if ($restoration.Result -ne 'applied' -or (Read-Status).engine.policy_generation -cne $restoration.AppliedGeneration) {
                throw 'Selected backup did not apply.'
            }
            $applied = Read-Status
            Assert-SameProcess $prior $applied
            if ($applied.configured_deployment.generation -cne $restoration.AppliedGeneration -or
                [uint64]$restoration.AppliedGeneration -le [uint64]$now) { throw 'Restore did not create a new generation.' }
            $roundTrip = Join-Path $fixture.FullName 'restored.json'
            $null = & $manager ExportBundle -BundlePath $roundTrip -Json
            $originalFiles = (Get-Content -LiteralPath $bundle -Raw | ConvertFrom-Json).Files
            $restoredFiles = (Get-Content -LiteralPath $roundTrip -Raw | ConvertFrom-Json).Files
            if ($restoredFiles.Count -ne $originalFiles.Count -or
                (Compare-Object $originalFiles $restoredFiles -Property Name,Content,SHA256 -CaseSensitive)) {
                throw 'Restored policy and domain list differ from the original independent export.'
            }
            $null = & $manager ActivatePolicy -SettingsDirectory $after.FullName -Json
            $CompletedChecks.Add('backup_restore')
            Write-Output 'Selected backup, change review, stale rejection and partial restore passed.'
        }
        $preview = & $manager PreviewImport -BundlePath $bundle -Json | ConvertFrom-Json
        if (!$preview.LiveActivation -or !$preview.ReviewToken) { throw 'Import preview failed.' }
        $result = & $manager ImportBundle -BundlePath $bundle -ExpectedReview $preview.ReviewToken -ExpectedGeneration $preview.ActiveGeneration -Json |
            ConvertFrom-Json
        $imported = Read-Status
        Assert-SameProcess $Initial $imported
        if ($result.Result -ne 'applied' -or $result.AppliedGeneration -cne $imported.engine.policy_generation) { throw 'Import failed.' }
    } finally { $null = & $fake UnbindNetwork -NetworkId $binding.NetworkId }
    $CompletedChecks.Add('settings_transfer')
    Write-Output 'Network binding, reviewed switch and settings bundle round trip passed.'
}

function Assert-Diagnosis([string] $State) {
    $envelope = & $manager Diagnose -JsonV2 | ConvertFrom-Json
    if ($envelope.schema_version -ne 2 -or $envelope.action -ne 'Diagnose' -or $envelope.code -ne 'ok' -or
        $envelope.data.State -ne $State) { throw "Expected $State, got $($envelope.data.State)." }
    if ($State -in 'registration_missing','damaged' -and $envelope.next_action -ne 'PreviewRepair') {
        throw 'Missing repair guidance.'
    }
}

function Test-InstallationRepair($Initial) {
    if ($version -ge [version]'2.9') {
        Assert-Diagnosis 'running'
        $invalid = (Invoke-JsonManager $manager '-Action Repair' 1 -V2).Result
        if ($invalid.code -ne 'invalid_options' -or $invalid.stage -ne 'validation') { throw 'Missing CLI failure envelope.' }
    }
    $installed = Split-Path -Parent ((Read-Service).PathName.Split('"')[1])
    $file = Join-Path $installed 'README.md'
    $expected = (Get-FileHash -LiteralPath $file).Hash
    [IO.File]::AppendAllText($file, 'damage')
    if ($version -ge [version]'2.9') { Assert-Diagnosis 'damaged' }
    $plan = & $manager PreviewRepair -Json | ConvertFrom-Json
    if (!$plan.Files.'README.md' -or $plan.RegisterService) { throw 'Incorrect repair plan.' }
    [IO.File]::Delete($file)
    if ($version -ge [version]'2.9') {
        $failure = (Invoke-JsonManager $manager "-Action Repair -ExpectedReview $($plan.ReviewToken)" 1 -V2).Result
        if ($failure.code -ne 'stale_review' -or !$failure.retryable -or $failure.next_action -ne 'PreviewRepair' -or
            (Test-Path -LiteralPath $file)) { throw 'Stale repair guidance failed.' }
    }
    try {
        & $manager Repair -ExpectedReview $plan.ReviewToken
        throw 'Accepted a stale repair plan.'
    } catch { if ($_.Exception.Data['GoodbyeDPICode'] -ne 'stale_review') { throw } }
    $plan = & $manager PreviewRepair -Json | ConvertFrom-Json
    $result = & $manager Repair -PackageDirectory $CurrentPackage -ExpectedReview $plan.ReviewToken -Json | ConvertFrom-Json
    $now = Read-Status
    Assert-SameProcess $Initial $now
    if ($result.Result -cne 'repaired' -or (Get-FileHash -LiteralPath $file).Hash -cne $expected -or
        $now.engine.policy_generation -cne $Initial.engine.policy_generation) { throw 'Repair changed the policy or missed a file.' }
    Write-Output 'Reviewed installation repair and stale plan rejection passed.'
}

if (Read-Service) { throw 'Use a disposable Windows VM without an installed GoodbyeDPI service.' }
$install = @{}
if ($AllowUnsignedCandidate) { $install.AllowUnsigned = $true }
try {
    if ($structured) {
        $installed = & $manager Install -PackageDirectory $CurrentPackage -SettingsDirectory $before.FullName -Json @install |
            ConvertFrom-Json
    } else {
        & $manager Install -PackageDirectory $CurrentPackage -SettingsDirectory $before.FullName @install
    }
    $baseline = Read-Status
    if ($structured -and ($installed.Action -cne 'Install' -or $installed.Result -cne 'applied' -or
        $installed.Code -cne 'ok' -or $installed.LiveActivation -or
        $installed.RequestedGeneration -cne $baseline.engine.policy_generation -or
        $installed.AppliedGeneration -cne $baseline.engine.policy_generation)) {
        throw 'Install did not return a receipt for the running generation.'
    }
    if ($version -ge [version]'2.8') { Test-InstallationRepair $baseline }
    if ($version -ge [version]'2.7') {
        Test-NetworkPolicy $baseline
        $baseline = Read-Status
    }
    if ($version -ge [version]'2.1') {
        Test-TemporaryPolicy
        $baseline = Read-Status
    }
    if ($version -ge [version]'2.4') {
        Test-Comparison
        if ($version -ge [version]'2.11') { Test-Comparison 3 }
        $baseline = Read-Status
    }
    if ($reviewedRollback) { Test-PolicyConfirmation $baseline }
    $review = & $manager PreviewPolicy -SettingsDirectory $after.FullName -Json | ConvertFrom-Json
    $restart = & $manager PreviewPolicy -SettingsDirectory $after.FullName -Restart -Json | ConvertFrom-Json
    if (!$review.LiveActivation -or $review.RestartRequired -or $review.ReviewToken -ceq $restart.ReviewToken -or
        !$restart.RestartRequired -or $restart.LiveActivation) {
        throw 'The policy preview did not distinguish live and restart activation.'
    }
    if ($reviewedRollback -and (!$review.PolicyChangesAvailable -or
        @($review.PolicyChanges | Where-Object { $_.Name -ceq 'Rule fixture' -and
            $_.Current.mode -ceq 'http-host-case' -and $_.Candidate.mode -ceq 'pass' }).Count -ne 1 -or
        'policy.ini' -cnotin $review.SettingsFileChanges)) {
        throw 'Policy preview did not report the effective rule and file changes.'
    }

    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $probe = $null
    $peer = $null
    $activation = $null
    try {
        $activation = Start-PausedActivation $review
        $deadline = [DateTime]::UtcNow.AddSeconds(90)
        while (!(Test-Path -LiteralPath (Join-Path $fixture.FullName 'ready'))) {
            if ($activation.HasExited) { throw (Get-Content -Raw -LiteralPath (Join-Path $fixture.FullName 'activation.err')) }
            if ([DateTime]::UtcNow -ge $deadline) { throw 'Policy activation did not reach the live switch.' }
            Start-Sleep -Milliseconds 50
        }
        $listener.Start()
        $address = $listener.LocalEndpoint.ToString()
        $waiting = $listener.AcceptTcpClientAsync()
        $probe = Start-Control "--probe http://$address/ --json"
        $text = $probe.StandardOutput.ReadToEndAsync()
        if (!$waiting.Wait(10000)) { throw 'The controlled probe did not connect.' }
        $peer = $waiting.GetAwaiter().GetResult()
        [IO.File]::WriteAllText((Join-Path $fixture.FullName 'resume'), '')
        if (!$activation.WaitForExit(15000) -or $activation.ExitCode) {
            throw ('Live activation failed. ' + (Get-Content -Raw -LiteralPath (Join-Path $fixture.FullName 'activation.err')))
        }
        $bytes = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 204 No Content" + [char]13 + [char]10 + "Connection: close" + [char]13 + [char]10 + [char]13 + [char]10)
        $peer.GetStream().Write($bytes, 0, $bytes.Length)
        if (!$probe.WaitForExit(15000)) { $probe.Kill(); throw 'The controlled probe did not return.' }
        $diagnosis = $text.GetAwaiter().GetResult() | ConvertFrom-Json
        if ($probe.ExitCode -or $diagnosis.http_status -ne 204 -or $diagnosis.schema_version -ne 2 -or $diagnosis.context_stable -or
            $diagnosis.before.applied_generation -cne $baseline.engine.policy_generation -or
            $diagnosis.before.pid -ne $diagnosis.after.pid) { throw 'The probe missed the in-process policy transition.' }
    } finally {
        if ($activation) {
            if (!$activation.HasExited) { $activation.Kill() }
            $activation.Dispose()
        }
        if ($peer) { $peer.Dispose() }
        if ($probe) { $probe.Dispose() }
        $listener.Stop()
    }

    $applied = Read-Status
    Assert-SameProcess $baseline $applied
    if ([uint64]$applied.engine.policy_generation -le [uint64]$baseline.engine.policy_generation -or
        $diagnosis.after.applied_generation -cne $applied.engine.policy_generation) {
        throw 'The live policy generation did not advance.'
    }
    if ($structured) {
        $stale = Invoke-JsonManager $manager ('-Action ActivatePolicy -SettingsDirectory "{0}" -ExpectedGeneration {1}' -f
            $after.FullName,$baseline.engine.policy_generation) 1
        $wrongReview = Invoke-JsonManager $manager ('-Action ActivatePolicy -SettingsDirectory "{0}" -ExpectedReview {1}' -f
            $after.FullName,('0' * 64)) 1
        if ($stale.Result.Code -cne 'stale_generation' -or $wrongReview.Result.Code -cne 'stale_review' -or
            $stale.Result.RequestedGeneration -or $wrongReview.Result.RequestedGeneration -or
            $stale.Result.AppliedGeneration -cne $applied.engine.policy_generation -or
            $wrongReview.Result.AppliedGeneration -cne $applied.engine.policy_generation) {
            throw 'A stale request produced the wrong result or changed the applied policy.'
        }
        $rollbackArguments = '-Action Rollback'
        if ($reviewedRollback) {
            $generation = $applied.engine.policy_generation
            $restore = & $manager PreviewRollback -ExpectedGeneration $generation -Json | ConvertFrom-Json
            if ($restore.Action -cne 'Rollback' -or $restore.ActiveGeneration -cne $generation -or
                !$restore.LiveActivation -or $restore.RestartRequired -or
                $restore.Target.Build -cne $baseline.configured_deployment.build_id -or
                $restore.Target.Policy -cne $baseline.configured_deployment.policy_id -or
                (Read-Status).engine.policy_generation -cne $generation) {
                throw 'Rollback preview did not show the unchanged service and its intended target.'
            }
            $invalid = Invoke-JsonManager $manager "-Action Rollback -ExpectedGeneration $generation -ExpectedReview $('0' * 64)" 1
            if ($invalid.Result.Code -cne 'stale_review' -or $invalid.Result.AppliedGeneration -cne $generation) {
                throw 'A stale rollback review altered the live generation.'
            }
            $rollbackArguments += " -ExpectedGeneration $generation -ExpectedReview $($restore.ReviewToken)"
        }
        $rollback = (Invoke-JsonManager $manager $rollbackArguments).Result
    } else {
        & $manager Rollback
    }
    $rolledBack = Read-Status
    Assert-SameProcess $baseline $rolledBack
    if ($rolledBack.configured_deployment.policy_id -cne $baseline.configured_deployment.policy_id -or
        [uint64]$rolledBack.engine.policy_generation -le [uint64]$applied.engine.policy_generation) {
        throw 'Live rollback did not restore the previous policy under a fresh generation.'
    }
    if ($structured -and ($rollback.Result -cne 'applied' -or $rollback.Code -cne 'ok' -or !$rollback.LiveActivation -or
        $rollback.RequestedGeneration -cne $rollback.AppliedGeneration -or
        $rollback.AppliedGeneration -cne $rolledBack.engine.policy_generation -or
        $rollback.ConfiguredGeneration -cne $rolledBack.configured_deployment.generation)) {
        throw 'Live rollback did not return the applied generation.'
    }
    Write-Output 'Live apply, same-process probe transition and rollback passed.'

    Interrupt-LiveChange
    $interrupted = Read-Status
    Assert-SameProcess $baseline $interrupted
    if ($interrupted.configured_deployment.policy_id -ceq $baseline.configured_deployment.policy_id -or
        [uint64]$interrupted.engine.policy_generation -le [uint64]$rolledBack.engine.policy_generation) {
        throw 'The interruption must occur after candidate acknowledgment and before commit.'
    }
    $result = & $manager Recover -Json | ConvertFrom-Json
    $recovered = Read-Status
    Assert-SameProcess $baseline $recovered
    if ($result.Recovery -cne 'restored' -or $recovered.configured_deployment.policy_id -cne $baseline.configured_deployment.policy_id -or
        [uint64]$recovered.engine.policy_generation -le [uint64]$interrupted.engine.policy_generation) {
        throw 'Interrupted activation did not restore the previous policy without restarting.'
    }
    if ($structured -and ($result.Result -cne 'recovered' -or $result.Code -cne 'ok' -or
        $result.RequestedGeneration -cne $interrupted.engine.policy_generation -or
        $result.AppliedGeneration -cne $recovered.engine.policy_generation)) {
        throw 'Recovery JSON did not identify the interrupted and recovered generations.'
    }
    & $manager Rollback
    $history = Read-Status
    Assert-SameProcess $baseline $history
    if ($history.configured_deployment.policy_id -cne $applied.configured_deployment.policy_id) {
        throw 'Recovered history did not preserve the previous committed rollback target.'
    }
    Write-Output 'Interrupted live activation and compensation history passed.'

    if ($version -ge [version]'1.3') {
        Assert-ActivationRejected 'policy_load_failed' 'version = invalid'
        Assert-ActivationRejected 'restart_required' (@('version = 3','activation = next-evaluation','preset = default','unmatched = pass') -join [Environment]::NewLine)
    }

    if ($version -ge [version]'2.3') { Test-History }
    $review = & $manager PreviewPolicy -SettingsDirectory $cold.FullName -Json | ConvertFrom-Json
    if (!$review.RestartRequired -or $review.LiveActivation) { throw 'A global change must use the restart path.' }
    & $manager ActivatePolicy -SettingsDirectory $cold.FullName -ExpectedReview $review.ReviewToken
    if ((Read-Status).engine.run_id -ceq $baseline.engine.run_id) { throw 'The global change did not restart the service.' }

    Stop-Service -Name GoodbyeDPI
    $review = & $manager PreviewPolicy -SettingsDirectory $after.FullName -Json | ConvertFrom-Json
    if ($review.RestartRequired -or $review.LiveActivation) { throw 'A stopped service should stay stopped.' }
    if ($structured) {
        $stopped = (Invoke-JsonManager $manager ('-Action ActivatePolicy -SettingsDirectory "{0}" -ExpectedReview {1}' -f
            $after.FullName,$review.ReviewToken)).Result
        if ($stopped.Result -cne 'configured' -or $stopped.Code -cne 'ok' -or $stopped.LiveActivation -or
            !$stopped.RequestedGeneration -or $stopped.RequestedGeneration -cne $stopped.ConfiguredGeneration -or
            $null -ne $stopped.AppliedGeneration) {
            throw 'A stopped service reported an applied generation.'
        }
    } else {
        & $manager ActivatePolicy -SettingsDirectory $after.FullName -ExpectedReview $review.ReviewToken
    }
    if ((Read-Service).State -cne 'Stopped') { throw 'Policy activation started a stopped service.' }
    if ($version -ge [version]'2.8') {
        if ($version -ge [version]'2.9') { Assert-Diagnosis 'stopped' }
        $originalImage = (Read-Service).PathName
        & sc.exe delete GoodbyeDPI | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not simulate a missing registration.' }
        if ($version -ge [version]'2.9') {
            Assert-Diagnosis 'registration_missing'
            if (Read-Service) { throw 'Diagnosis recreated the service.' }
        }
        $registration = & $manager PreviewRepair -Json | ConvertFrom-Json
        if (!$registration.RegisterService) { throw 'Missing service registration was not detected.' }
        $null = & $manager Repair -PackageDirectory $CurrentPackage -ExpectedReview $registration.ReviewToken -Json
        if ((Read-Service).PathName -cne $originalImage -or (Read-Service).State -ne 'Stopped') {
            throw 'Repair did not restore the stopped service.'
        }
    }
    Start-Service -Name GoodbyeDPI
    $restarted = Read-Status
    if ($restarted.engine.policy_generation -cne $restarted.configured_deployment.generation) {
        throw 'The service did not load the committed policy after startup.'
    }
    $CompletedChecks.Add('installation_repair')
    Write-Output 'Global restart path, stopped-service activation and startup replay passed.'
} finally {
    if (Read-Service) { & $manager Uninstall }
}
