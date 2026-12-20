$ErrorActionPreference = 'Stop'
foreach ($part in 'Contracts','Package','Bundles','Support','Presentation') { . "$PSScriptRoot\..\packaging\management\$part.ps1" }
function Get-InstallationDiagnosis {
    @{ State='running'; ServiceState='Running'; Version='v2.11.0'; Architecture='x64'
       Generation='3'; Files=@(); Detail='private.example' }
}
$folder = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString('N')))
try {
    $ReportPath = Join-Path $folder.FullName 'support.json'
    $ComparisonPath = Join-Path $folder.FullName 'probe.json'
    $ReceiptPath = Join-Path $folder.FullName 'receipt.json'
    # Windows PowerShell parser exceptions can include the entire input document.
    [IO.File]::WriteAllText($ComparisonPath, '{"domain":"private.example","status":')
    foreach ($case in @(
        @{ Reader='Read-SupportInput'; Action='SupportReport'; Kind='support' },
        @{ Reader='Read-SettingsDocument'; Action='PreviewImport'; Kind='settings' }
    )) {
        $failure = $null
        try { $null = & $case.Reader $ComparisonPath } catch { $failure = $_ }
        if (!$failure -or $failure.Exception.Message -cne "Invalid $($case.Kind) JSON document.") {
            throw 'Malformed JSON must be rejected without quoting the document.'
        }
        $envelope = Write-ManagementEnvelope $case.Action @{Stage=$case.Kind} $null $failure
        if ($envelope -match 'private.example' -or ($envelope | ConvertFrom-Json).result -ne 'failed') {
            throw 'Management error exposed input or lost failure status.'
        }
    }
    $sample = @{ elapsed_ms=12;http_status=204;windows_error=0;profile='private.example'
        stages=@{dns='ok';tcp='ok';tls='not_applicable';http='ok'} }
    $document = @{ schema_version=1;transport='winhttp_direct_tcp';baseline=$sample;latest=$null
        url='https://private.example';comparable=$false }
    $document | ConvertTo-Json -Depth 6 | Set-Content $ComparisonPath -Encoding UTF8
    @{schema_version=2;action='Repair';code='stale_review';result='failed';message='private.example';data=@{pid=42}} |
        ConvertTo-Json -Depth 6 | Set-Content $ReceiptPath -Encoding UTF8
    $null = Export-SupportReport ''
    $raw = Get-Content $ReportPath -Raw
    $report = $raw | ConvertFrom-Json
    if ($raw -match 'private|pid|https|profile|message' -or $report.runtime -or
        $report.management.code -ne 'stale_review' -or !$report.management.failed -or
        $report.connection.baseline.http_status -ne 204) { throw 'Failed to minimize report.' }
    $before = @(Get-ChildItem -LiteralPath $folder.FullName -Force -Name)
    try { Export-SupportReport ''; throw 'Overwrote support file.' }
    catch [IO.IOException] {}
    $after = @(Get-ChildItem -LiteralPath $folder.FullName -Force -Name)
    if ((Compare-Object $before $after) -or (Get-Content $ReportPath -Raw) -cne $raw) {
        throw 'Failed export left temporary files or changed the previous report.'
    }
    [IO.File]::Delete($ReportPath)
    $null = Export-SupportReport ''
    if ((Get-Content $ReportPath -Raw) -cne $raw) { throw 'Retry produced an incomplete report.' }
    $batch = @{ schema_version=1; stable=$false; generation=$null; results=@(
        ($sample + @{index=1;transport='winhttp_direct_tcp';explanation='private.example'}),
        @{ index=2; transport='winhttp_direct_tcp'; elapsed_ms=37; http_status=$null; windows_error=12029
           stages=@{dns='not_applicable';tcp='failed';tls='not_applicable';http='not_observed'} }
    ) }
    $batch | ConvertTo-Json -Depth 6 | Set-Content $ComparisonPath -Encoding UTF8
    $ReportPath = Join-Path $folder.FullName 'batch.json'
    $null = Export-SupportReport ''
    $raw = Get-Content $ReportPath -Raw
    $connection = ($raw | ConvertFrom-Json).connection
    if ($connection.stable -ne $false -or $connection.results.Count -ne 2 -or
        $connection.results[0].http_status -ne 204 -or $connection.results[1].windows_error -ne 12029 -or
        $connection.results[1].stages.tcp -ne 'failed' -or $raw -match 'private|explanation|profile') {
        throw 'Saved batch did not retain ordered connection results.'
    }
    & {
        $Action = 'recover'
        $operation = @{ Recovery='none' }
        $Json = $true
        $receipt = Write-OperationResult 'no_change' 'ok' | ConvertFrom-Json
        $envelope = Write-ManagementEnvelope 'rEcOvEr' @{} $receipt | ConvertFrom-Json
        foreach ($value in $receipt,$envelope) {
            $summary = Get-SupportReceipt $value
            if ($summary.action -cne 'Recover' -or $summary.code -cne 'ok' -or $summary.failed) {
                throw 'Valid case variant of management action lost.'
            }
        }
        $receipt.Action = 'UnknownAction'
        try { Get-SupportReceipt $receipt; throw 'Accepted unknown action.' }
        catch { if ($_.Exception.Message -notmatch 'Invalid management receipt') { throw } }
    }
    & {
        . "$PSScriptRoot\..\packaging\management\Recovery.ps1"
        $Action = 'ActivatePolicy'
        $operation = @{ Recovery = 'restored' }
        foreach ($code in 'out_of_memory','policy_slots_full','unknown_result') {
            $expected = if ($code -eq 'unknown_result') { 'other' } else { $code }
            $receipt = Write-OperationResult 'failed' $code
            try { Throw-ManagementError $code 'Activation failed.' }
            catch { $envelope = Write-ManagementEnvelope $Action @{ Stage = 'policy' } $receipt $_ | ConvertFrom-Json }
            foreach ($value in $receipt,$envelope) {
                $summary = Get-SupportReceipt $value
                if (!$summary.failed -or $summary.code -cne $expected) {
                    throw "Incorrect support summary for activation code $code."
                }
            }
        }
    }
    $single = @{SchemaVersion=1;Action='ComparePolicy';Results=@(@{Baseline=$sample;Trial=$sample})}
    if ((Get-SupportComparison $single).results[0].Trial[0].elapsed_ms -ne 12) { throw 'Legacy comparison failed.' }
    $sample.stages.http = 'private.example'
    try { Get-SupportComparison $single; throw 'Copied unsafe stage.' }
    catch { if ($_.Exception.Message -notmatch 'Invalid connection stage') { throw } }
    $sample.stages.http = 'ok'
    $sample.elapsed_ms = 'private.example'
    try { Get-SupportComparison $single; throw 'Copied unsafe duration.' }
    catch { if ($_.Exception.Message -notmatch 'Invalid numeric') { throw } }
} finally { Remove-Item -LiteralPath $folder.FullName -Recurse -Force }
Write-Output 'Support report privacy, compatibility and overwrite protection passed.'
