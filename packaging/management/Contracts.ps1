# Access describes ownership of manage.lock and the pending change journal.
# Review blocks recovery, Guarded additionally allows a commit, Change recovers first.
# Independent actions own any locking themselves. Inspect must never create a lock.
function New-ManagementContract($Group, $Access, $Output, [string[]] $Options = @(), [string[]] $Required = @()) {
    $allowed = @($Options) + @($Required)
    if ($Output -in 'Receipt','Data') { $allowed += 'Json' }
    if ($Output -ne 'Dialog') { $allowed += 'JsonV2' }
    [pscustomobject]@{ Group = $Group; Access = $Access; Output = $Output; Allowed = $allowed; Required = $Required }
}

function Get-ManagementContracts {
    $package = @('PackageDirectory','SettingsDirectory','Profile','AllowUnsigned','ExpectedPublisher')
    $upgrade = $package + @('ExpectedRevision','ExpectedGeneration')
    $policy = @('ExpectedGeneration','Restart')
    $trial = $policy + 'TemporarySeconds'
    $retention = @('ExpectedGeneration','KeepLast','KeepGeneration')
    $network = @('ExpectedGeneration','NetworkId')
    @{
        Install        = New-ManagementContract Service Change Receipt $package
        Update         = New-ManagementContract Service Change Receipt ($upgrade + 'ExpectedReview')
        PreviewUpdate  = New-ManagementContract Service Review Data $upgrade
        PreviewProfile = New-ManagementContract Service Review Data 'ExpectedRevision' 'Profile'
        SwitchProfile  = New-ManagementContract Service Change Text @('ExpectedRevision','ExpectedReview','ReviewInDialog') 'Profile'
        Uninstall      = New-ManagementContract Service Change Text
        Recover        = New-ManagementContract Service Change Receipt
        PreviewPolicy  = New-ManagementContract Policy Review Data $trial 'SettingsDirectory'
        ActivatePolicy = New-ManagementContract Policy Change Receipt ($trial + @('ExpectedReview','ReviewInDialog','WaitForConvergence')) 'SettingsDirectory'
        ComparePolicy  = New-ManagementContract Comparison Guarded Data @('ExpectedReview','ExpectedGeneration','ExpectedStatus','Samples') @('Targets','TemporarySeconds','SettingsDirectory')
        ConfirmPolicy  = New-ManagementContract Policy Change Receipt 'ReviewInDialog' 'ExpectedGeneration'
        ExtendPolicy   = New-ManagementContract Policy Change Receipt 'ReviewInDialog' @('ExpectedGeneration','ExpectedExpiryMs','TemporarySeconds')
        PreviewRollback = New-ManagementContract Policy Review Data $policy
        Rollback       = New-ManagementContract Service Change Receipt ($policy + @('ExpectedReview','ReviewInDialog','WaitForConvergence'))
        History        = New-ManagementContract History Review Data 'ExpectedGeneration'
        PreviewRestore = New-ManagementContract History Review Data $policy 'Generation'
        Restore        = New-ManagementContract History Guarded Receipt ($policy + @('ExpectedReview','ReviewInDialog')) 'Generation'
        PreviewPrune   = New-ManagementContract History Review Data $retention
        Prune          = New-ManagementContract History Guarded Data $retention 'ExpectedReview'
        Networks       = New-ManagementContract Network Independent Data
        BindNetwork    = New-ManagementContract Network Independent Data ($network + @('Automatic','NetworkAlias','PolicyLabel'))
        UnbindNetwork  = New-ManagementContract Network Independent Data @() 'NetworkId'
        CheckNetwork   = New-ManagementContract Network Independent Data $network
        ApplyNetwork   = New-ManagementContract Network Independent Data 'ExpectedGeneration' @('NetworkId','ExpectedReview')
        WatchNetwork   = New-ManagementContract Network Independent Dialog 'TrayProcessId'
        Backups        = New-ManagementContract Maintenance Independent Dialog
        ExportBundle   = New-ManagementContract Bundle Review Data 'BackupGeneration' 'BundlePath'
        PreviewImport  = New-ManagementContract Bundle Review Data @('Generation','ExpectedGeneration') 'BundlePath'
        ImportBundle   = New-ManagementContract Bundle Guarded Receipt 'Generation' @('BundlePath','ExpectedGeneration','ExpectedReview')
        BuildPolicy    = New-ManagementContract Build Independent Data @() @('RecipePath','Profile','SettingsDirectory')
        Maintenance    = New-ManagementContract Maintenance Independent Dialog
        CheckUpdate    = New-ManagementContract Maintenance Independent Data
        SupportReport  = New-ManagementContract Support Inspect Data @('IncludeRuntime','ComparisonPath','ReceiptPath') 'ReportPath'
        Diagnose       = New-ManagementContract Diagnostics Inspect Data 'ReviewInDialog'
        PreviewRepair  = New-ManagementContract Repair Review Data
        Repair         = New-ManagementContract Repair Guarded Data 'PackageDirectory' 'ExpectedReview'
    }
}

function Assert-ManagementOptions($Name, $Contract, $Bound) {
    if (!$Contract) { Throw-ManagementError 'invalid_options' 'Unknown management action.' }
    foreach ($key in $Contract.Required) {
        if ($key -eq 'Generation' -and $Name -eq 'Restore' -and $Bound.ReviewInDialog) { continue }
        if (!$Bound[$key]) { Throw-ManagementError 'invalid_options' "$Name requires -$key." }
    }
    foreach ($key in $Bound.Keys) {
        if ($key -eq 'Action' -or $key -in [Management.Automation.PSCmdlet]::CommonParameters -or
            $key -in $Contract.Allowed -or (!$Bound[$key] -and $Bound[$key] -is [switch])) { continue }
        # v2.8 callers may supply default source parameters even on actions that ignore them.
        if (!$Bound.JsonV2 -and $Name -ne 'Diagnose' -and
            (($key -eq 'PackageDirectory' -and $Name -notin 'PreviewProfile','SwitchProfile') -or
             ($key -in 'SettingsDirectory','ExpectedRevision','Profile' -and $Contract.Group -in 'Service','History','Policy' -and
              $Name -notin 'PreviewProfile','SwitchProfile'))) { continue }
        Throw-ManagementError 'invalid_options' "$Name does not accept -$key."
    }
    if (($Bound.ExpectedRevision -and $Bound.ExpectedGeneration) -or
        ($Bound.TemporarySeconds -and $Bound.Restart) -or ($Bound.ExpectedPublisher -and $Bound.AllowUnsigned) -or
        ($Bound.Json -and $Bound.JsonV2) -or ($Bound.ReviewInDialog -and ($Bound.ExpectedReview -or $Bound.Json -or $Bound.JsonV2)) -or
        ($Bound.ContainsKey('ExpectedStatus') -and $Bound.ExpectedStatus.Count -notin 1,$Bound.Targets.Count)) {
        Throw-ManagementError 'invalid_options' "Conflicting options for $Name."
    }
}
