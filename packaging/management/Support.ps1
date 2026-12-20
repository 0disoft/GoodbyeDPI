# Build a fresh document from bounded fields. Never copy arbitrary messages or embedded objects.
function Read-SupportInput([string] $Path) {
    $file = Get-Item -LiteralPath $Path -Force
    Assert-RegularFile $file
    if (!$file.Length -or $file.Length -gt 2MB) { throw 'Expected a JSON document up to 2 MiB.' }
    $json = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8
    try { $value = ConvertFrom-Json -InputObject $json -ErrorAction Stop }
    catch { throw 'Invalid support JSON document.' }
    if ($value -isnot [pscustomobject]) { throw 'Expected a single JSON object.' }
    $value
}

function Get-SupportNumber($Value) {
    if ($null -eq $Value) { return $null }
    if (($Value -isnot [int] -and $Value -isnot [long]) -or $Value -lt 0) { throw 'Invalid numeric report field.' }
    $Value
}

function Get-SupportSample($Sample) {
    if ($null -eq $Sample) { return $null }
    $stages = [ordered]@{}
    foreach ($stage in 'dns','tcp','tls','http') {
        $value = $Sample.stages.$stage
        if ($value -isnot [string] -or $value -cnotin 'ok','not_observed','failed','not_applicable','unconfirmed') {
            throw 'Invalid connection stage.'
        }
        $stages[$stage] = $value
    }
    [ordered]@{
        stages = $stages
        http_status = Get-SupportNumber $Sample.http_status
        windows_error = Get-SupportNumber $Sample.windows_error
        elapsed_ms = Get-SupportNumber $Sample.elapsed_ms
    }
}

function Get-SupportComparison($Document) {
    if ($Document.schema_version -eq 2 -and $Document.action -eq 'ComparePolicy') { $Document = $Document.data }
    if ($Document.schema_version -eq 1 -and $Document.transport -eq 'winhttp_direct_tcp' -and
        ($Document.baseline -or $Document.latest)) {
        return [ordered]@{
            baseline = Get-SupportSample $Document.baseline
            latest = Get-SupportSample $Document.latest
            comparable = $Document.comparable -is [bool] -and $Document.comparable
        }
    }
    if ($Document.schema_version -eq 1 -and $Document.stable -is [bool] -and
        $Document.results -is [array] -and $Document.results.Count -in (1..12)) {
        $rows = for ($i = 0; $i -lt $Document.results.Count; ++$i) {
            $item = $Document.results[$i]
            if ($item.transport -cne 'winhttp_direct_tcp' -or (Get-SupportNumber $item.index) -ne ($i + 1)) {
                throw 'Invalid batch result.'
            }
            Get-SupportSample $item
        }
        return [ordered]@{ stable = $Document.stable; results = @($rows) }
    }
    if ($Document.Action -ne 'ComparePolicy' -or $Document.SchemaVersion -notin 1,2 -or
        $Document.Results -isnot [array] -or $Document.Results.Count -notin (1..12)) { throw 'Unsupported comparison report.' }
    $count = if ($Document.SchemaVersion -eq 2) { Get-SupportNumber $Document.Samples } else { 1 }
    if ($count -notin (1..9)) { throw 'Invalid number of samples.' }
    $rows = foreach ($row in $Document.Results) {
        $clean = [ordered]@{}
        foreach ($side in 'Baseline','Trial') {
            $samples = if ($count -gt 1) { $row.$side.Samples } else { $row.$side }
            if (!$samples -or @($samples).Count -ne $count) { throw 'Incomplete comparison.' }
            $clean[$side] = @(foreach ($item in $samples) { Get-SupportSample $item })
        }
        $clean
    }
    [ordered]@{ samples = $count; results = @($rows) }
}

function Get-SupportReceipt($Receipt) {
    if ($Receipt.schema_version -ne 2 -and $Receipt.SchemaVersion -ne 1) { throw 'Unsupported management receipt.' }
    $actions = Get-ManagementContracts
    $canonical = $actions.Keys | Where-Object { [string]::Equals($_, $Receipt.Action, [StringComparison]::OrdinalIgnoreCase) }
    if ($Receipt.Action -isnot [string] -or !$canonical -or
        $Receipt.Code -isnot [string] -or $Receipt.Result -isnot [string]) { throw 'Invalid management receipt.' }
    $codes = @('ok','invalid_options','not_installed','stale_generation','stale_review','stale_expiry','stale_revision',
        'service_changed','trial_pending','no_trial','trial_limit','trial_expired','activation_timeout','no_rollback',
        'restart_required','policy_load_failed','policy_slots_full','out_of_memory',
        'network_changed','busy','recovery_failed','recovery_pending',
        'inspection_failed','timeout','access_denied','operation_failed','unknown_generation','unsupported_activation')
    [ordered]@{
        action = $canonical
        code = if ($Receipt.Code -cin $codes) { $Receipt.Code } else { 'other' }
        failed = $Receipt.Result -eq 'failed'
    }
}

function Export-SupportReport([string] $Package) {
    $inspection = Get-InstallationDiagnosis
    $report = [ordered]@{
        schema_version = 1
        type = 'goodbyedpi_support'
        installation = [ordered]@{
            state = $inspection.State; service = $inspection.ServiceState; version = $inspection.Version
            architecture = $inspection.Architecture; generation = $inspection.Generation
            damaged_files = $inspection.Files.Count
        }
    }
    if ($IncludeRuntime) {
        $controller = @{ Directory = $Package; Engine = Join-Path $Package 'goodbyedpi-control.exe' }
        Assert-RegularFile (Get-Item -LiteralPath $controller.Engine)
        $local = Invoke-ProfileCommand $controller '--diagnose --json' 'Local diagnostics' | ConvertFrom-Json
        $status = $local.managed_service
        $metrics = $status.policy_activation.metrics
        $report.runtime = [ordered]@{
            driver_service = $local.windivert_service.state; filter_readiness = $local.filter_readiness
            phase = $status.engine.phase; active_generation = $status.policy.active_generation
            last_error_stage = $status.engine.last_error_stage; windows_error = $status.engine.last_windows_error
            activation_us = $metrics.processing_us; preparation_us = $metrics.prepare_us
            lock_wait_us = $metrics.lock_wait_us; lock_held_us = $metrics.lock_held_us
        }
    }
    if ($ComparisonPath) { $report.connection = Get-SupportComparison (Read-SupportInput $ComparisonPath) }
    if ($ReceiptPath) { $report.management = Get-SupportReceipt (Read-SupportInput $ReceiptPath) }
    $bytes = [Text.Encoding]::UTF8.GetBytes(($report | ConvertTo-Json -Depth 10))
    Write-NewSettingsFile ($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportPath)) $bytes -Publish
    [pscustomobject]@{ Result = 'exported'; Bytes = $bytes.Length; Sections = @($report.Keys | Select-Object -Skip 2) }
}
