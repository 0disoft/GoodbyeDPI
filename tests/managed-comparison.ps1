# A response may arrive after a restart, an expiry, or a generation change.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\..\packaging\management\Comparison.ps1"

$deployment = @{ BuildId = 'a' * 32; PolicyId = 'b' * 32; Generation = '000000000000002a' }
$expiry = [DateTimeOffset]::UtcNow.AddHours(1).ToUnixTimeMilliseconds()
$status = @{
    engine = @{ run_id = 'test-run' }
    configured_deployment = @{ build_id = $deployment.BuildId; policy_id = $deployment.PolicyId }
    policy = @{ converged = $true; active_generation = '42'; expires_at_unix_ms = $expiry }
}
$Targets = @('http://localhost/a', 'http://localhost/b')
$batchResult = @{ generation = '42'; stable = $true; results = @(@{ index = 1 }, @{ index = 2 }) }
function Get-DeploymentStatus { $script:status }
function Invoke-ProfileCommand { $script:batchResult | ConvertTo-Json -Depth 5 }
function Check-Batch { Invoke-ComparisonBatch @{} $deployment 'test-run' $expiry }

if ((Check-Batch).results.Count -ne 2) { throw 'A stable batch was rejected.' }
foreach ($case in @(
    @{ Object = $status.engine; Key = 'run_id'; Value = 'another-run' }
    @{ Object = $status.policy; Key = 'active_generation'; Value = '43' }
    @{ Object = $status.policy; Key = 'converged'; Value = $false }
    @{ Object = $status.policy; Key = 'expires_at_unix_ms'; Value = $null }
    @{ Object = $status.configured_deployment; Key = 'policy_id'; Value = 'c' * 32 }
    @{ Object = $batchResult; Key = 'stable'; Value = $false }
    @{ Object = $batchResult; Key = 'generation'; Value = '41' }
    @{ Object = $batchResult; Key = 'results'; Value = @(@{ index = 1 }) }
)) {
    $original = $case.Object[$case.Key]
    try {
        $case.Object[$case.Key] = $case.Value
        $null = Check-Batch
        throw "Accepted invalid comparison: $($case.Key)"
    } catch {
        if ($_.Exception.Message -notlike '*Comparison unavailable*') { throw }
    } finally {
        $case.Object[$case.Key] = $original
    }
}
$expiry = [DateTimeOffset]::UtcNow.AddMinutes(-1).ToUnixTimeMilliseconds()
$status.policy.expires_at_unix_ms = $expiry
try {
    $null = Check-Batch
    throw 'Accepted expired trial.'
} catch {
    if ($_.Exception.Message -notlike '*Comparison unavailable*') { throw }
}
Write-Output 'Comparison rejects changed service, policy, expiry and incomplete batches.'
