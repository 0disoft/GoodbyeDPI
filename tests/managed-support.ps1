$ErrorActionPreference = 'Stop'
foreach ($part in 'Contracts','Package','Bundles','Support') { . "$PSScriptRoot\..\packaging\management\$part.ps1" }
function Get-InstallationDiagnosis {
    @{ State='running'; ServiceState='Running'; Version='v2.11.0'; Architecture='x64'
       Generation='3'; Files=@(); Detail='private.example' }
}
$folder = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString('N')))
try {
    $ReportPath = Join-Path $folder.FullName 'support.json'
    $ComparisonPath = Join-Path $folder.FullName 'probe.json'
    $ReceiptPath = Join-Path $folder.FullName 'receipt.json'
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
    try { Export-SupportReport ''; throw 'Overwrote support file.' }
    catch [IO.IOException] {}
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
