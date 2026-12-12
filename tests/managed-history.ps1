# Model shared revisions and policies without accessing a machine installation.
$ErrorActionPreference = 'Stop'
foreach ($part in 'Policy','History','Recovery') {
    . "$PSScriptRoot\..\packaging\management\$part.ps1"
}
function Get-NetworkBindings { if ($script:binding) { $script:binding } }
function Get-DriverBuilds { $script:driverBuild }
function Get-HistoryRecords($Active) { $script:records }
$previous = $null
$records = @()
foreach ($i in 1..7) {
    $active = [pscustomobject]@{
        Format = 3; Generation = $i.ToString('x16')
        BuildId = $(if ($i -eq 3) { '3' * 32 } else { 'a' * 32 })
        PolicyId = $(if ($i -eq 7) { (2).ToString('x32') } else { $i.ToString('x32') })
    }
    $records = @([pscustomobject]@{ Candidate = $active; Previous = $previous }) + $records
    $previous = $active
}
$KeepLast = 1
$KeepGeneration = @('1')
$plan = Get-PrunePlan $active
if (($plan.Generations -join ',') -cne '5,4,3,2' -or $plan.Builds.Count -ne 1 -or
    $plan.Builds[0] -cne ('3' * 32) -or ($plan.Policies -join ',') -cne ('{0:x32},{1:x32}' -f 3,4)) {
    throw 'Active, pinned, shared or rollback resources were not protected.'
}
$script:driverBuild = '3' * 32
$protected = Get-PrunePlan $active
if ($protected.Builds.Count -or '3' -in $protected.Generations -or $protected.ReviewToken -eq $plan.ReviewToken) {
    throw 'Cleanup would remove the revision still hosting the WinDivert service.'
}
$script:driverBuild = $null
$script:binding = @{ PolicyId = (4).ToString('x32') }
$bound = Get-PrunePlan $active
if ('4' -in $bound.Generations -or $binding.PolicyId -in $bound.Policies) { throw 'Bound policy was pruned.' }
$script:binding = $null
$ExpectedReview = $plan.ReviewToken
$KeepLast = 5
try { Invoke-HistoryPrune (Get-PrunePlan $active); throw 'Accepted a stale review.' }
catch { if ($_.Exception.Data['GoodbyeDPICode'] -ne 'stale_review') { throw } }
Write-Output 'History retention, review binding and shared resources passed.'
