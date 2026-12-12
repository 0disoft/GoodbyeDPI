function Assert-ComparisonState($Deployment, $Run, $Expiry) {
    $status = Get-DeploymentStatus $Deployment
    $number = [Convert]::ToUInt64($Deployment.Generation, 16).ToString()
    if (!$status.engine.run_id -or !$status.policy.converged -or
        $status.configured_deployment.build_id -cne $Deployment.BuildId -or
        $status.configured_deployment.policy_id -cne $Deployment.PolicyId -or
        $status.policy.active_generation -cne $number -or
        ($Run -and $status.engine.run_id -cne $Run) -or
        $status.policy.expires_at_unix_ms -ne $Expiry -or
        ($Expiry -and [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() -ge $Expiry)) {
        throw 'The service, generation or trial changed. Comparison unavailable. Check service status.'
    }
    $status.engine.run_id
}

function Invoke-ComparisonBatch($Controller, $Deployment, $Run, $Expiry) {
    $arguments = '--probe-batch ' + (($Targets | ForEach-Object { '"' + $_ + '"' }) -join ' ')
    $batch = Invoke-ProfileCommand $Controller $arguments 'Connection check' 50000 | ConvertFrom-Json
    $null = Assert-ComparisonState $Deployment $Run $Expiry
    if (!$batch.stable -or $batch.results.Count -ne $Targets.Count -or
        $batch.generation -cne [Convert]::ToUInt64($Deployment.Generation,16).ToString()) {
        throw 'Connection samples did not belong to one verified generation. Comparison unavailable.'
    }
    $batch
}

function Invoke-PolicyComparison($Service) {
    foreach ($url in $Targets) {
        if (!$url -or $url.Length -ge 2048 -or $url -match '[^!-~]|["\\]') {
            throw 'Use ASCII HTTP(S) URLs without spaces, quotes or backslashes.'
        }
    }
    $preview = Invoke-DeploymentAction $Service 'PreviewPolicy'
    if ($ExpectedReview -and $ExpectedReview -cne $preview.ReviewToken) {
        Throw-ManagementError 'stale_review' 'The policy review changed.'
    }
    $active = Get-Deployment $Service
    $controller = Get-Paths $active.BuildId
    $controller.Engine = Join-Path $controller.Directory 'goodbyedpi-control.exe'
    if ([version][Diagnostics.FileVersionInfo]::GetVersionInfo($controller.Engine).ProductVersion -lt [version]'2.4') {
        throw 'Comparison requires an installed v2.4 or newer controller.'
    }
    $run = Assert-ComparisonState $active $null $null
    $lock.Dispose()
    # Never hold the deployment lock over network I/O, including during trial expiry.
    $baseline = Invoke-ComparisonBatch $controller $active $run $null
    Assert-Directory $root
    Assert-ProtectedRoot $root
    $held = [IO.File]::Open((Join-Path $root 'manage.lock'), 'Open', 'ReadWrite', 'None')
    try {
        if (Test-Path -LiteralPath $journal) { throw 'Recover the pending service change first.' }
        $null = Assert-ComparisonState $active $run $null
        $ExpectedGeneration = $preview.ActiveGeneration
        $ExpectedReview = $preview.ReviewToken
        $operation = [pscustomobject]@{ Result = $null; RequestedGeneration = $null; LiveActivation = $null }
        Invoke-DeploymentAction (Get-ManagedService) 'ActivatePolicy'
        $trial = Get-Deployment (Get-ManagedService)
        $expiry = [DateTimeOffset]::new((Get-TemporaryPolicy $trial).Deadline).ToUnixTimeMilliseconds()
        $null = Assert-ComparisonState $trial $run $expiry
    } finally { $held.Dispose() }
    $latest = Invoke-ComparisonBatch $controller $trial $run $expiry
    $rows = for ($i = 0; $i -lt $Targets.Count; ++$i) {
        $a = $baseline.results[$i]
        $b = $latest.results[$i]
        $expected = if ($ExpectedStatus.Count -eq 1) { $ExpectedStatus[0] } elseif ($ExpectedStatus) { $ExpectedStatus[$i] }
        $was = if ($expected) { $a.http_status -eq $expected } else { $a.outcome -eq 'success' }
        $now = if ($expected) { $b.http_status -eq $expected } else { $b.outcome -eq 'success' }
        $change = if ($a.outcome -eq $b.outcome -and $a.http_status -eq $b.http_status) { 'unchanged' }
                  elseif ($now -and !$was) { 'now_expected' }
                  elseif (!$now -and $was) { 'lost_expected' }
                  else { 'changed' }
        [pscustomobject]@{ Index = $i + 1; Change = $change; ExpectedStatus = $expected
            BaselineMatched = $was; TrialMatched = $now; Baseline = $a; Trial = $b }
    }
    [pscustomobject]@{
        SchemaVersion = 1; Action = 'ComparePolicy'; Comparable = $true
        BaselineGeneration = $baseline.generation; AppliedGeneration = $latest.generation
        ExpiresAtUnixMs = $expiry; Results = @($rows)
    }
}
