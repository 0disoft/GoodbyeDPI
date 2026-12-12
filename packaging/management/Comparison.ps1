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

function Get-ComparisonNetworkKey {
    # Profile identities are transient comparison guards and never leave the process.
    (@(Get-ConnectedNetworks | ForEach-Object Id | Sort-Object -Unique) -join ',')
}

function Assert-ComparisonNetwork($Guard) {
    if ((Get-ComparisonNetworkKey) -cne $Guard.Key -or
        (Get-Event -SourceIdentifier $Guard.Event -ErrorAction SilentlyContinue)) {
        Throw-ManagementError 'network_changed' 'Network changed. Comparison unavailable.'
    }
}

function Get-SampleSummary($Rounds, [int] $Index, $Expected) {
    $matched = 0
    $times = foreach ($round in $Rounds) {
        $item = $round.results[$Index]
        if ($item.index -ne $Index + 1 -or $null -eq $item.elapsed_ms -or $item.elapsed_ms -lt 0) {
            throw 'Incomplete samples. Comparison unavailable.'
        }
        $ok = if ($Expected) { $item.http_status -eq $Expected } else { $item.outcome -eq 'success' }
        if ($ok) { ++$matched }
        [long]$item.elapsed_ms
    }
    $sorted = @($times | Sort-Object)
    $n = $sorted.Count
    $mid = [int][Math]::Floor($n / 2)
    $median = if ($n % 2) { $sorted[$mid] } else { ($sorted[$mid - 1] + $sorted[$mid]) / 2 }
    [pscustomobject]@{
        Matched = $matched; Rate = [Math]::Round($matched / $n,4)
        MedianMs = $median; P95Ms = $sorted[[int][Math]::Ceiling(0.95 * $n) - 1]
        Samples = @($Rounds | ForEach-Object { $_.results[$Index] })
    }
}

function Compare-SampleCounts([int] $Before, [int] $After, [int] $Count) {
    if ($Count -lt 3) { return 'inconclusive' }
    if ($Before -eq $Count -and $After -eq $Count) { return 'unchanged' }
    if (2 * [Math]::Abs($After - $Before) -lt $Count) { return 'inconclusive' }
    if ($After -gt $Before) { return 'improved' }
    'worsened'
}

function Invoke-ComparisonRounds($Controller, $Deployment, $Run, $Expiry, $Guard) {
    for ($round = 0; $round -lt $Samples; ++$round) {
        Assert-ComparisonNetwork $Guard
        $null = Assert-ComparisonState $Deployment $Run $Expiry
        $batch = Invoke-ComparisonBatch $Controller $Deployment $Run $Expiry
        Assert-ComparisonNetwork $Guard
        $batch
    }
}

function Invoke-PolicyComparison($Service) {
    $key = 'GoodbyeDPI.Compare.' + [guid]::NewGuid().ToString('N')
    Register-ObjectEvent -InputObject ([Net.NetworkInformation.NetworkChange]) -EventName NetworkAddressChanged -SourceIdentifier $key | Out-Null
    try { Invoke-GuardedComparison $Service $key }
    finally {
        Unregister-Event -SourceIdentifier $key -ErrorAction SilentlyContinue
        Remove-Event -SourceIdentifier $key -ErrorAction SilentlyContinue
    }
}

function Invoke-GuardedComparison($Service, [string] $EventKey) {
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
    $guard = @{ Key = Get-ComparisonNetworkKey; Event = $EventKey }
    $before = @(Invoke-ComparisonRounds $controller $active $run $null $guard)
    Assert-ComparisonNetwork $guard
    $baseline = $before[0]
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
    $afterRounds = @(Invoke-ComparisonRounds $controller $trial $run $expiry $guard)
    $latest = $afterRounds[0]
    $rows = for ($i = 0; $i -lt $Targets.Count; ++$i) {
        $a = $baseline.results[$i]
        $b = $latest.results[$i]
        $expected = if ($ExpectedStatus.Count -eq 1) { $ExpectedStatus[0] } elseif ($ExpectedStatus) { $ExpectedStatus[$i] }
        if ($Samples -gt 1) {
            $left = Get-SampleSummary $before $i $expected
            $right = Get-SampleSummary $afterRounds $i $expected
            [pscustomobject]@{ Index = $i + 1; ExpectedStatus = $expected; Baseline = $left; Trial = $right
                Change = Compare-SampleCounts $left.Matched $right.Matched $Samples }
            continue
        }
        $was = if ($expected) { $a.http_status -eq $expected } else { $a.outcome -eq 'success' }
        $now = if ($expected) { $b.http_status -eq $expected } else { $b.outcome -eq 'success' }
        $change = if ($a.outcome -eq $b.outcome -and $a.http_status -eq $b.http_status) { 'unchanged' }
                  elseif ($now -and !$was) { 'now_expected' }
                  elseif (!$now -and $was) { 'lost_expected' }
                  else { 'changed' }
        [pscustomobject]@{ Index = $i + 1; Change = $change; ExpectedStatus = $expected
            BaselineMatched = $was; TrialMatched = $now; Baseline = $a; Trial = $b }
    }
    Assert-ComparisonNetwork $guard
    $null = Assert-ComparisonState $trial $run $expiry
    $result = [pscustomobject]@{
        SchemaVersion = 1; Action = 'ComparePolicy'; Comparable = $true
        BaselineGeneration = $baseline.generation; AppliedGeneration = $latest.generation
        ExpiresAtUnixMs = $expiry; Results = @($rows)
    }
    if ($Samples -gt 1) {
        $result.SchemaVersion = 2
        $result | Add-Member -NotePropertyName Samples -NotePropertyValue $Samples
    }
    $result
}
