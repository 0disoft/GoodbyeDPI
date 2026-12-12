#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Install', 'PreviewUpdate', 'Update', 'PreviewProfile', 'SwitchProfile', 'PreviewPolicy', 'ActivatePolicy', 'ComparePolicy', 'ConfirmPolicy','ExtendPolicy', 'Recover', 'PreviewRollback', 'Rollback', 'History', 'PreviewRestore', 'Restore', 'PreviewPrune', 'Prune', 'Uninstall',
        'Networks','BindNetwork','UnbindNetwork','WatchNetwork','CheckNetwork','ApplyNetwork','ExportBundle','PreviewImport','ImportBundle','BuildPolicy',
        'Maintenance','CheckUpdate','PreviewRepair','Repair')]
    [string] $Action,
    [ValidatePattern('^[a-f0-9]{32}$')]
    [string] $NetworkId,
    [switch] $Automatic,
    [string] $BundlePath,
    [string] $RecipePath,
    [string] $PackageDirectory,
    [string] $SettingsDirectory,
    [ValidateCount(1,12)]
    [string[]] $Targets,
    [ValidateRange(200,599)]
    [int[]] $ExpectedStatus,
    [ValidatePattern('^[a-zA-Z0-9_-]{1,63}$')]
    [string] $Profile,
    [ValidatePattern('^[a-f0-9]{32}$')]
    [string] $ExpectedRevision,
    [ValidatePattern('^[1-9][0-9]{0,19}$')]
    [string] $ExpectedGeneration,
    [ValidatePattern('^[1-9][0-9]{0,19}$')]
    [string] $Generation,
    [ValidateRange(1,1000000)]
    [int] $KeepLast = 10,
    [ValidatePattern('^[1-9][0-9]{0,19}$')]
    [string[]] $KeepGeneration,
    [ValidatePattern('^[1-9][0-9]{0,18}$')]
    [string] $ExpectedExpiryMs,
    [ValidatePattern('^[a-f0-9]{64}$')]
    [string] $ExpectedReview,
    [switch] $ReviewInDialog,
    [switch] $Restart,
    [switch] $WaitForConvergence,
    [ValidateRange(10,86400)]
    [int] $TemporarySeconds,
    [switch] $AllowUnsigned,
    [ValidatePattern('^[a-fA-F0-9]{40}$')]
    [string] $ExpectedPublisher,
    [switch] $Json
)

$ErrorActionPreference = 'Stop'
# Windows PowerShell can populate $PSScriptRoot after parameter binding with -File.
if (!$PSBoundParameters.ContainsKey('PackageDirectory')) { $PackageDirectory = $PSScriptRoot }
$serviceName = 'GoodbyeDPI'
$legacyFiles = @('goodbyedpi.exe','WinDivert.dll','WinDivert64.sys','LICENSE',
    'WinDivert-LICENSE.txt','THIRD_PARTY_NOTICES.txt','WinDivert-2.2.0-source.tar.gz')
$packageFiles = $legacyFiles + @('goodbyedpi-control.exe','README.md','start.cmd','manage.ps1')
$manifestName = 'package-manifest.json'
$sealName = 'package-integrity.psd1'

. "$PSScriptRoot\management\Service.ps1"
. "$PSScriptRoot\management\Package.ps1"
. "$PSScriptRoot\management\Profiles.ps1"
. "$PSScriptRoot\management\Recovery.ps1"
. "$PSScriptRoot\management\Policy.ps1"
. "$PSScriptRoot\management\Deployment.ps1"
. "$PSScriptRoot\management\Updates.ps1"
. "$PSScriptRoot\management\Repair.ps1"
. "$PSScriptRoot\management\Maintenance.ps1"
. "$PSScriptRoot\management\Networks.ps1"
. "$PSScriptRoot\management\Bundles.ps1"
. "$PSScriptRoot\management\History.ps1"
. "$PSScriptRoot\management\Actions.ps1"
. "$PSScriptRoot\management\Comparison.ps1"
. "$PSScriptRoot\management\Presentation.ps1"

$modulePath = $env:PSModulePath
$registry = $null
$lock = $null
$policyDialog = $ReviewInDialog -and $Action -in 'ActivatePolicy','Rollback','Restore','ConfirmPolicy','ExtendPolicy'
$operation = if (($Json -or $policyDialog) -and $Action -in 'ActivatePolicy','ConfirmPolicy','ExtendPolicy','Install','Update','Rollback','Restore','Recover','ImportBundle') {
    [pscustomobject]@{ Result = $null; RequestedGeneration = $null; LiveActivation = $null; Recovery = 'none' }
}
try {
    # The controller can launch management across an elevation boundary.
    $env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
    $repairAction = $Action -in 'PreviewRepair','Repair'
    if (($Action -eq 'Maintenance' -and $Json) -or ($Action -eq 'Repair' -and !$ExpectedReview) -or
        (($repairAction -or $Action -in 'CheckUpdate','Maintenance') -and ($Profile -or $ExpectedRevision -or $SettingsDirectory))) {
        Throw-ManagementError 'invalid_options' 'Invalid maintenance options.'
    }
    $networkAction = $Action -in 'Networks','BindNetwork','UnbindNetwork','CheckNetwork','ApplyNetwork','WatchNetwork'
    $bundleAction = $Action -in 'ExportBundle','PreviewImport','ImportBundle'
    $buildAction = $Action -eq 'BuildPolicy'
    if (($bundleAction -ne [bool]$BundlePath) -or ($buildAction -ne [bool]$RecipePath) -or
        ($buildAction -and (!$Profile -or !$SettingsDirectory -or $ExpectedRevision)) -or
        (($networkAction -or $bundleAction) -and ($Profile -or $SettingsDirectory -or $ExpectedRevision)) -or
        ($Automatic -and $Action -ne 'BindNetwork') -or
        ($NetworkId -and $Action -notin 'BindNetwork','UnbindNetwork','CheckNetwork','ApplyNetwork') -or
        ($Action -in 'UnbindNetwork','ApplyNetwork' -and !$NetworkId) -or
        ($Action -in 'ApplyNetwork','ImportBundle' -and !$ExpectedReview) -or
        ($Action -eq 'ImportBundle' -and !$ExpectedGeneration) -or ($Action -eq 'WatchNetwork' -and $Json)) {
        Throw-ManagementError 'invalid_options' 'Invalid network, bundle or recipe arguments.'
    }
    $historyAction = $Action -in 'History','PreviewRestore','Restore','PreviewPrune','Prune'
    $compare = $Action -eq 'ComparePolicy'
    if (($PSBoundParameters.ContainsKey('ExpectedStatus') -and (!$compare -or $ExpectedStatus.Count -notin 1,$Targets.Count)) -or
        ($compare -ne $PSBoundParameters.ContainsKey('Targets')) -or
        ($compare -and (!$TemporarySeconds -or !$SettingsDirectory -or $Profile -or $ExpectedRevision)) -or
        (($Action -in 'PreviewRestore','Restore') -ne [bool]$Generation -and !($policyDialog -and $Action -eq 'Restore')) -or
        (($KeepGeneration -or $PSBoundParameters.ContainsKey('KeepLast')) -and $Action -notin 'PreviewPrune','Prune') -or
        ($Action -eq 'Prune' -and !$ExpectedReview) -or
        ($Action -in 'ConfirmPolicy','ExtendPolicy' -and !$ExpectedGeneration) -or
        ($Action -eq 'ExtendPolicy' -and (!$TemporarySeconds -or !$ExpectedExpiryMs)) -or
        ($ExpectedExpiryMs -and $Action -ne 'ExtendPolicy') -or
        ($TemporarySeconds -and ($Action -notin 'PreviewPolicy','ActivatePolicy','ExtendPolicy','ComparePolicy' -or $Restart)) -or
        ($WaitForConvergence -and $Action -notin 'ActivatePolicy','Rollback') -or
        ($ExpectedReview -and !$compare -and $Action -notin 'Repair','ApplyNetwork','ImportBundle','Update','SwitchProfile','ActivatePolicy','Rollback','Restore','Prune') -or
        ($ReviewInDialog -and ($Action -notin 'SwitchProfile','ActivatePolicy','Rollback','Restore','ConfirmPolicy','ExtendPolicy' -or $ExpectedReview -or ($policyDialog -and $Json))) -or
        ($Json -and !$repairAction -and $Action -ne 'CheckUpdate' -and !$networkAction -and !$bundleAction -and !$buildAction -and !$compare -and !$operation -and !$historyAction -and $Action -notin 'PreviewUpdate','PreviewProfile','PreviewPolicy','PreviewRollback') -or
        ($ExpectedGeneration -and ($ExpectedRevision -or !$compare -and !$historyAction -and $Action -notin 'BindNetwork','CheckNetwork','ApplyNetwork','PreviewImport','ImportBundle','PreviewUpdate','Update','PreviewPolicy','ActivatePolicy','PreviewRollback','Rollback','ConfirmPolicy','ExtendPolicy')) -or
        ($Restart -and $Action -notin 'PreviewPolicy','ActivatePolicy','PreviewRollback','Rollback','PreviewRestore','Restore')) {
        Throw-ManagementError 'invalid_options' 'Invalid review options for this action.'
    }
    if (($AllowUnsigned -and $ExpectedPublisher) -or
        (($AllowUnsigned -or $ExpectedPublisher) -and $Action -notin 'Install','Update','PreviewUpdate')) {
        Throw-ManagementError 'invalid_options' 'Invalid publisher options for this action.'
    }
    if ($buildAction) {
        Write-ManagementResult (Build-RecipePolicy $RecipePath $Profile $SettingsDirectory $PSScriptRoot)
        return
    }
    $registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    $windows = $registry.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion')
    try { $programFiles = $windows.GetValue('ProgramFilesDir') } finally { $windows.Dispose() }
    if (!$programFiles -or !(Test-Path -LiteralPath $programFiles -PathType Container)) {
        throw 'Cannot locate the machine Program Files directory.'
    }
    $root = Join-Path $programFiles 'GoodbyeDPI'
    $revisions = Join-Path $root 'revisions'
    $policies = Join-Path $root 'policies'
    $history = Join-Path $root 'deployments'
    $journal = Join-Path $root 'service-change.json'
    if (!(Test-Path -LiteralPath $root)) {
        if ($Action -eq 'Recover') {
            if ($operation) { Write-OperationResult 'no_change' 'ok' }
            else { Write-ManagementResult ([pscustomobject]@{ Recovery = 'none' }) }
            return
        }
        if ($Action -ne 'Install') { throw 'The managed GoodbyeDPI service is not installed.' }
        New-Item -ItemType Directory -Path $root | Out-Null
        Protect-Root
    }
    Assert-Directory $root
    Assert-ProtectedRoot $root
    if (!(Test-Path -LiteralPath $revisions)) { New-Item -ItemType Directory -Path $revisions | Out-Null }
    Assert-Directory $revisions
    if ($Action -eq 'Maintenance') { Show-Maintenance $PSCommandPath; return }
    if ($Action -eq 'CheckUpdate') {
        Write-ManagementResult (Invoke-OfficialUpdate $PSCommandPath -CheckOnly)
        return
    }
    if ($networkAction) {
        if ($Action -eq 'WatchNetwork') { Show-NetworkMonitor }
        else { Write-ManagementResult (Invoke-NetworkOperation $Action $NetworkId ([bool]$Automatic) $ExpectedReview) }
        return
    }
    $lock = [IO.File]::Open((Join-Path $root 'manage.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    $preview = $repairAction -or $bundleAction -or $compare -or $Action -in 'History','PreviewRestore','PreviewPrune','PreviewUpdate','PreviewProfile','PreviewPolicy','PreviewRollback'
    if (($preview -or $policyDialog -or $historyAction) -and (Test-Path -LiteralPath $journal)) {
        throw 'A service change is pending recovery. Run Recover before reviewing another change.'
    }
    if (!$preview -and !$policyDialog) {
        try {
            $recovery = Resolve-ServiceChange
        } catch {
            if ($operation) {
                $operation.Recovery = 'failed'
                Throw-ManagementError 'recovery_failed' $_.Exception.Message
            }
            throw
        }
        if ($operation) { $operation.Recovery = $recovery }
        if ($Action -eq 'Recover') {
            if ($operation) {
                $result = if ($recovery -eq 'none') { 'no_change' } else { 'recovered' }
                Write-OperationResult $result 'ok'
            } else {
                Write-ManagementResult ([pscustomobject]@{ Recovery = $recovery })
            }
            return
        }
        if (!$operation -and $recovery -ne 'none') { Write-Warning "Previous service change recovery: $recovery." }
    }
    if ($policyDialog -and $Action -in 'ConfirmPolicy','ExtendPolicy') {
        $lock.Dispose()
        $lock = $null
        Add-Type -AssemblyName System.Windows.Forms
        $question = if ($Action -eq 'ExtendPolicy') {
            "Extend the trial for generation $ExpectedGeneration by $TemporarySeconds seconds?"
        } else { "Keep policy generation $ExpectedGeneration permanently?" }
        if ([Windows.Forms.MessageBox]::Show($question,
            'GoodbyeDPI', 'OKCancel', 'Question', 'Button2') -ne 'OK') { return }
        Assert-ProtectedRoot $root
        $lock = [IO.File]::Open((Join-Path $root 'manage.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
        if (Test-Path -LiteralPath $journal) { throw 'A service change is pending recovery.' }
    }
    $service = Get-ManagedService
    if ($repairAction) {
        Assert-Directory $policies
        Assert-Directory $history
        Write-ManagementResult (Invoke-InstallationRepair $service)
        return
    }
    $deploymentAction = $bundleAction -or $compare -or $historyAction -or ($service -and $service.PathName -clike '* --managed-service-v[23]') -or
        $Action -in 'PreviewPolicy','ActivatePolicy','PreviewRollback','ConfirmPolicy','ExtendPolicy' -or $policyDialog -or
        ($Action -eq 'Rollback' -and ($ExpectedGeneration -or $ExpectedReview))
    if (!$deploymentAction -and $Action -in 'Install','PreviewUpdate','Update') {
        $file = Join-Path $PackageDirectory 'goodbyedpi.exe'
        if (Test-Path -LiteralPath $file -PathType Leaf) {
            $deploymentAction = [Diagnostics.FileVersionInfo]::GetVersionInfo($file).FileMajorPart -ge 1
        }
    }
    if ($deploymentAction) {
        foreach ($directory in $policies,$history) {
            if (!(Test-Path -LiteralPath $directory)) { New-Item -ItemType Directory -Path $directory | Out-Null }
            Assert-Directory $directory
        }
        if ($bundleAction) {
            if ($Action -eq 'ImportBundle') {
                Invoke-BundleAction $service
                if ($operation) { Write-OperationResult $operation.Result 'ok' }
            } else { Write-ManagementResult (Invoke-BundleAction $service) }
            return
        }
        if ($compare) {
            $comparison = Invoke-PolicyComparison $service
            if ($Json) { Write-ManagementResult $comparison }
            else { Show-Comparison $comparison }
            return
        }
        if ($policyDialog -and $Action -notin 'ConfirmPolicy','ExtendPolicy') {
            if ($Action -eq 'Restore' -and !$Generation) {
                $snapshots = Invoke-DeploymentAction $service 'History'
                $lock.Dispose()
                $lock = $null
                $Generation = Select-HistorySnapshot $snapshots
                if (!$Generation) { return }
                Assert-Directory $root
                Assert-ProtectedRoot $root
                $lock = [IO.File]::Open((Join-Path $root 'manage.lock'), 'Open', 'ReadWrite', 'None')
                if (Test-Path -LiteralPath $journal) { throw 'A service change is pending recovery.' }
                $service = Get-ManagedService
            }
            $previewAction = if ($Action -eq 'Rollback') { 'PreviewRollback' }
                             elseif ($Action -eq 'Restore') { 'PreviewRestore' }
                             else { 'PreviewPolicy' }
            $review = Invoke-DeploymentAction $service $previewAction
            $lock.Dispose()
            $lock = $null
            if (!(Confirm-PolicyChange $review)) { return }
            Assert-Directory $root
            Assert-ProtectedRoot $root
            $lock = [IO.File]::Open((Join-Path $root 'manage.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
            if (Test-Path -LiteralPath $journal) {
                Throw-ManagementError 'stale_review' 'A service change is pending recovery. Recover it and review the change again.'
            }
            $ExpectedGeneration = $review.ActiveGeneration
            $ExpectedReview = $review.ReviewToken
            $service = Get-ManagedService
        }
        if ($preview -or $Action -eq 'Prune') { Write-ManagementResult (Invoke-DeploymentAction $service) }
        else { Invoke-DeploymentAction $service }
        if ($operation) { Write-OperationResult $operation.Result 'ok' }
        return
    }
    if ($ExpectedGeneration) { throw 'A managed policy deployment is required for -ExpectedGeneration.' }
    if ($Action -eq 'Install') {
        if ($service) { throw 'GoodbyeDPI already has a service. Use Update for a managed installation.' }
        if (!$Profile) { $Profile = 'default' }
        Switch-Revision $null (New-Revision $null $Profile -ExternalPackage) $Profile
    } else {
        $active = Get-ActiveRevision $service
        switch ($Action) {
            { $_ -in 'Update','PreviewUpdate','SwitchProfile','PreviewProfile' } {
                $switchProfile = $Action -in 'SwitchProfile','PreviewProfile'
                if ($ExpectedRevision -and $ExpectedRevision -cne $active.Id) {
                    Throw-ManagementError 'stale_revision' 'The active revision changed. Review the service change again.'
                }
                if ($switchProfile) {
                    if (!$Profile -or $SettingsDirectory -or $PSBoundParameters.ContainsKey('PackageDirectory')) {
                        throw "$Action requires -Profile and uses the installed settings and files."
                    }
                    if ($Profile -cne $active.Name -and (!(Supports-ManagedProfiles $active) -or
                        $Profile -cnotin (Get-Content -LiteralPath $active.Catalog))) {
                        throw "Profile '$Profile' is not available in the active revision."
                    }
                } elseif (!$Profile) {
                    $Profile = (Get-Content -LiteralPath $active.Profile -Raw).Trim()
                    if ($Profile -notmatch '^[a-zA-Z0-9_-]{1,63}$') { throw 'Invalid stored profile name.' }
                }
                $noChange = $switchProfile -and $Profile -ceq $active.Name
                if ($noChange -and !$preview -and !$ExpectedReview) {
                    Write-Output "Profile '$Profile' is already active."
                    break
                }
                $source = if ($switchProfile) { $active.Directory } else { $PackageDirectory }
                $kind = if ($switchProfile) { 'SwitchProfile' } else { 'Update' }
                $reviewToken = $ExpectedReview
                if ($Action -eq 'PreviewProfile' -or $ReviewInDialog) {
                    Test-ReleasePayload $active
                    Get-SettingsFiles $active.Settings | Out-Null
                    Test-Profile $active $Profile
                    $review = Get-ChangeReview $service $active $active $Profile $kind
                    if ($preview -or $Action -eq 'Prune') { Write-ManagementResult $review; break }
                    if (!(Confirm-ServiceChange $review)) { break }
                    $reviewToken = $review.ReviewToken
                }
                $publisher = if (!$switchProfile) { Get-ReleasePublisher $active }
                $candidate = New-Revision $active $Profile $source -RequireManifest:(!$switchProfile) `
                    -ExternalPackage:(!$switchProfile) -ActivePublisher $publisher
                $activating = $false
                $stageFailure = $null
                try {
                    if ($preview -or $reviewToken) {
                        $review = Get-ChangeReview $service $active $candidate $Profile $kind
                        if ($preview -or $Action -eq 'Prune') { Write-ManagementResult $review; break }
                        if ($review.ReviewToken -cne $reviewToken) {
                            Throw-ManagementError 'stale_review' 'The reviewed change no longer matches the service or candidate files. Review the service change again.'
                        }
                    }
                    if ($noChange) { Write-Output "Profile '$Profile' is already active."; break }
                    $activating = $true
                    Switch-Revision $service $candidate $Profile
                } catch {
                    $stageFailure = $_
                    throw
                } finally {
                    if (!$activating) { Remove-StagedFiles $candidate '' $stageFailure }
                }
            }
            'Rollback' {
                if (!(Test-Path -LiteralPath $active.Parent)) { throw 'There is no previous revision to restore.' }
                $previous = Get-Paths (Get-Content -LiteralPath $active.Parent -Raw).Trim()
                $name = (Get-Content -LiteralPath $previous.Profile -Raw).Trim()
                if ($name -notmatch '^[a-zA-Z0-9_-]{1,63}$') { throw 'Invalid stored profile name.' }
                Test-ReleasePayload $previous | Out-Null
                Test-Profile $previous $name
                Switch-Revision $service $previous $name
            }
            'Uninstall' {
                Stop-ManagedService
                Remove-ManagedService
                Write-Output "Revisions and profiles remain in $root."
            }
        }
    }
    if ($operation) { Write-OperationResult $operation.Result 'ok' }
} catch {
    if ($operation) {
        $code = $_.Exception.Data['GoodbyeDPICode']
        if (!$code) { $code = 'operation_failed' }
        Write-OperationResult 'failed' $code $_.Exception.Message
        if ($policyDialog) { exit 2 }
    }
    throw
} finally {
    if ($lock) { $lock.Dispose() }
    if ($registry) { $registry.Dispose() }
    $env:PSModulePath = $modulePath
}
