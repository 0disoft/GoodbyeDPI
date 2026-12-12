#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Install', 'PreviewUpdate', 'Update', 'PreviewProfile', 'SwitchProfile', 'PreviewPolicy', 'ActivatePolicy', 'ComparePolicy', 'ConfirmPolicy','ExtendPolicy', 'Recover', 'PreviewRollback', 'Rollback', 'History', 'PreviewRestore', 'Restore', 'PreviewPrune', 'Prune', 'Uninstall',
        'Networks','BindNetwork','UnbindNetwork','WatchNetwork','CheckNetwork','ApplyNetwork','ExportBundle','PreviewImport','ImportBundle','BuildPolicy',
        'Backups','Maintenance','CheckUpdate','PreviewRepair','Repair','Diagnose','SupportReport')]
    [string] $Action,
    [ValidatePattern('^[a-f0-9]{32}$')]
    [string] $NetworkId,
    [switch] $Automatic,
    [ValidatePattern('\A[^\p{Cc}]{1,64}\z')]
    [string] $NetworkAlias,
    [ValidatePattern('\A[^\p{Cc}]{1,64}\z')]
    [string] $PolicyLabel,
    [ValidateRange(1,2147483647)]
    [int] $TrayProcessId,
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
    [switch] $Json,
    [switch] $JsonV2,
    [ValidateRange(1,9)]
    [int] $Samples = 1,
    [string] $ReportPath,
    [string] $ComparisonPath,
    [string] $ReceiptPath,
    [switch] $IncludeRuntime,
    [ValidateCount(1,32)]
    [ValidatePattern('^[1-9][0-9]{0,19}$')]
    [string[]] $BackupGeneration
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
. "$PSScriptRoot\management\ReleaseChecks.ps1"
. "$PSScriptRoot\management\Updates.ps1"
. "$PSScriptRoot\management\Repair.ps1"
. "$PSScriptRoot\management\Maintenance.ps1"
. "$PSScriptRoot\management\Networks.ps1"
. "$PSScriptRoot\management\NetworkMonitor.ps1"
. "$PSScriptRoot\management\Bundles.ps1"
. "$PSScriptRoot\management\Backups.ps1"
. "$PSScriptRoot\management\History.ps1"
. "$PSScriptRoot\management\Actions.ps1"
. "$PSScriptRoot\management\Comparison.ps1"
. "$PSScriptRoot\management\Support.ps1"
. "$PSScriptRoot\management\Presentation.ps1"

. "$PSScriptRoot\management\Contracts.ps1"
. "$PSScriptRoot\management\Diagnostics.ps1"

$commandOptions = $PSBoundParameters
$commandState = @{ Stage = 'validation'; Receipt = $null }
function Invoke-ManagementCommand {
    $modulePath = $env:PSModulePath
    $registry = $null
    $lock = $null
    $contract = (Get-ManagementContracts)[$Action]
    $policyDialog = $ReviewInDialog -and !$JsonV2 -and $contract.Output -eq 'Receipt'
    $operation = if (($Json -or $JsonV2 -or $policyDialog) -and $contract.Output -eq 'Receipt') {
        [pscustomobject]@{ Result = $null; RequestedGeneration = $null; LiveActivation = $null; Recovery = 'none' }
    }
    try {
        # The controller can launch management across an elevation boundary.
        $env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
        Assert-ManagementOptions $Action $contract $commandOptions
        $commandState.Stage = 'installation'
        $historyAction = $contract.Group -eq 'History'
        $bundleAction = $contract.Group -eq 'Bundle'
        $compare = $contract.Group -eq 'Comparison'
        $preview = $contract.Access -eq 'Review'
        if ($contract.Group -eq 'Build') {
            $commandState.Stage = 'build'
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
        if ($contract.Access -eq 'Inspect') {
            if ($contract.Group -eq 'Support') {
                Write-ManagementResult (Export-SupportReport $PSScriptRoot)
                return
            }
            $diagnosis = Get-InstallationDiagnosis
            if ($JsonV2 -and $diagnosis.State -in 'busy','inspection_failed') {
                $commandState.Receipt = $diagnosis
                Throw-ManagementError $diagnosis.State $diagnosis.Detail
            }
            if ($ReviewInDialog) { Show-InstallationDiagnosis $diagnosis $PSCommandPath }
            else { Write-ManagementResult $diagnosis }
            return
        }
        if (!(Test-Path -LiteralPath $root)) {
            if ($Action -eq 'Recover') {
                if ($operation) { Write-OperationResult 'no_change' 'ok' }
                else { Write-ManagementResult ([pscustomobject]@{ Recovery = 'none' }) }
                return
            }
            if ($Action -ne 'Install') { Throw-ManagementError 'not_installed' 'The managed GoodbyeDPI service is not installed.' }
            New-Item -ItemType Directory -Path $root | Out-Null
            Protect-Root
        }
        Assert-Directory $root
        Assert-ProtectedRoot $root
        if (!(Test-Path -LiteralPath $revisions)) { New-Item -ItemType Directory -Path $revisions | Out-Null }
        Assert-Directory $revisions
        $commandState.Stage = $contract.Group.ToLowerInvariant()
        if ($Action -eq 'Backups') { Show-Backups $PSCommandPath; return }
        if ($Action -eq 'Maintenance') { Show-Maintenance $PSCommandPath; return }
        if ($Action -eq 'CheckUpdate') {
            Write-ManagementResult (Invoke-OfficialUpdate $PSCommandPath -CheckOnly)
            return
        }
        if ($contract.Group -eq 'Network') {
            if ($Action -eq 'WatchNetwork') { Show-NetworkMonitor }
            else { Write-ManagementResult (Invoke-NetworkOperation $Action $NetworkId ([bool]$Automatic) $ExpectedReview $NetworkAlias $PolicyLabel) }
            return
        }
        $lock = [IO.File]::Open((Join-Path $root 'manage.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
        if (($contract.Access -ne 'Change' -or $policyDialog) -and (Test-Path -LiteralPath $journal)) {
            Throw-ManagementError 'recovery_pending' 'A service change is pending recovery. Run Recover before reviewing another change.'
        }
        if ($contract.Access -eq 'Change' -and !$policyDialog) {
            $commandState.Stage = 'recovery'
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
        $commandState.Stage = $contract.Group.ToLowerInvariant()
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
        if ($contract.Group -eq 'Repair') {
            Assert-Directory $policies
            Assert-Directory $history
            Write-ManagementResult (Invoke-InstallationRepair $service)
            return
        }
        $deploymentAction = $bundleAction -or $compare -or $historyAction -or ($service -and $service.PathName -clike '* --managed-service-v[23]') -or
            $contract.Group -eq 'Policy' -or $policyDialog -or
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
                if ($Json -or $JsonV2) { Write-ManagementResult $comparison }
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
                        if (!$Profile -or $SettingsDirectory -or $commandOptions.ContainsKey('PackageDirectory')) {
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
            if ($JsonV2) { $commandState.Receipt = Write-OperationResult 'failed' $code $_.Exception.Message }
            else { Write-OperationResult 'failed' $code $_.Exception.Message }
            if ($policyDialog) { exit 2 }
        }
        throw
    } finally {
        if ($lock) { $lock.Dispose() }
        if ($registry) { $registry.Dispose() }
        $env:PSModulePath = $modulePath
    }
}

if (!$JsonV2) { Invoke-ManagementCommand; return }
try {
    $data = Invoke-ManagementCommand
    Write-ManagementEnvelope $Action $commandState $data
} catch {
    Write-ManagementEnvelope $Action $commandState $commandState.Receipt $_
    throw
}
