# Exercise the manager's recovery against scripted SCM transitions.
$ErrorActionPreference = 'Stop'
$manager = Join-Path $PSScriptRoot '..\packaging\manage.ps1'
$tokens = $null
$errors = $null
$sources = @($manager) + @(Get-ChildItem "$PSScriptRoot\..\packaging\management" -Filter '*.ps1' | ForEach-Object FullName)
$ast = [Management.Automation.Language.Parser]::ParseInput(((Get-Content -LiteralPath $sources -Raw) -join [Environment]::NewLine), [ref] $tokens, [ref] $errors)
if ($errors) { throw ($errors | Out-String) }
$functions = 'Assert-Directory','Assert-RegularFile','Wait-ServiceState','Stop-ManagedService','Start-ManagedService',
    'Clear-Diagnostics','Write-ChangeJournal','Get-ChangeImages','Resolve-ServiceChange','Throw-ManagementError',
    'Restore-FailedChange','Switch-Revision','Test-LivePolicyChange','Convert-Activation','Get-DeploymentImage',
    'Get-Deployment','Get-TemporaryPolicy','Set-DeploymentRecord','Resolve-DeploymentChange','Invoke-DeploymentAction','Invoke-ProfileCommand',
    'Get-DeploymentStatus','Wait-DeploymentReady','Remove-StagedFiles'
foreach ($name in $functions) {
    $definition = $ast.Find({ param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $false)
    . ([scriptblock]::Create($definition.Extent.Text))
}

function Read-PolicyPreview($Build, $Id) { $script:policyPreview }

$policyService = @{ State = 'Running' }
$policyBuild = @{ Id = 'build' }
$activePolicy = @{ Format = 2; BuildId = 'build'; PolicyId = 'policy' }
$legacyKey = [pscustomobject]@{ preset = 'default'; observe_tls = $false }
$script:policyPreview = @{ reload_contract = $legacyKey }
if (Test-LivePolicyChange $policyService $activePolicy $policyBuild $script:policyPreview) {
    throw 'An older engine without the comparison key was accepted for live activation.'
}
$currentKey = [pscustomobject]@{ preset = 'default'; observe_tls = $false; comparison_key = @('default','false','packet','passive') }
$candidatePolicy = @{ reload_contract = $currentKey }
if (Test-LivePolicyChange $policyService $activePolicy $policyBuild $candidatePolicy) {
    throw 'A mismatched contract format was accepted.'
}
$script:policyPreview = $candidatePolicy
if (!(Test-LivePolicyChange $policyService $activePolicy $policyBuild $candidatePolicy)) {
    throw 'Equivalent engine comparison keys were rejected.'
}
$different = @{ reload_contract = [pscustomobject]@{
    preset = 'default'; observe_tls = $false; comparison_key = @('default','false','PACKET','passive')
} }
if (Test-LivePolicyChange $policyService $activePolicy $policyBuild $different) {
    throw 'A changed capture filter was accepted as an eligible live change.'
}

$fixture = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ('gdpi-recovery-' + [Guid]::NewGuid().ToString('N')))
$journal = Join-Path $fixture.FullName 'service-change.json'
$marker = Join-Path $fixture.FullName 'file'
$statusFixture = Join-Path $fixture.FullName 'goodbyedpi-control.exe'
[IO.File]::WriteAllText($marker, 'fixture')
$serviceName = 'GoodbyeDPI'
$oldId = '11111111111111111111111111111111'
$newId = '22222222222222222222222222222222'
$controller = [pscustomobject] @{}
$controller | Add-Member ScriptProperty Status { $script:state }
$controller | Add-Member ScriptMethod Refresh {
    if ($script:nextState) {
        $script:state = $script:nextState
        $script:nextState = $null
    }
}
$controller | Add-Member ScriptMethod Dispose {}
$controller | Add-Member ScriptMethod Start {
    if ($script:state -ne 'Stopped') { throw 'Start requested before the service stopped.' }
    ++$script:starts
    if ($script:fault -eq 'start-response') {
        $script:fault = $null
        $script:state = 'StartPending'
        $script:nextState = 'Running'
        throw 'start-response lost'
    }
    if ($script:fault -eq 'restore-error' -and $script:image -eq 'candidate') {
        throw 'candidate start failed'
    }
    $script:state = 'Running'
}
$registry = [pscustomobject] @{}
$registry | Add-Member ScriptMethod OpenSubKey {
    if ($script:fault -eq 'diagnostics') { throw 'diagnostics unavailable' }
}

function Get-Service([string] $Name) { $controller }
function Get-ManagedService {
    if ($script:image) { [pscustomobject] @{ PathName = $script:image; State = $script:state } }
}
function Get-Paths([string] $Revision) {
    @{ Id = $Revision; Directory = $fixture.FullName; Settings = $fixture.FullName; Engine = $marker; Config = $marker }
}
function Get-ImagePath($Paths, [string] $Name) {
    if ($Paths.Id -eq $oldId) { 'previous' }
    elseif ($Paths.Id -eq $newId) { 'candidate' }
    else { throw 'Unexpected test revision.' }
}
function Get-ActiveRevision($Service) {
    if ($Service.PathName -ne 'previous') { throw 'Unexpected test service.' }
    @{ Id = $oldId; Name = 'default' }
}
function Stop-Service([string] $Name, [switch] $NoWait) {
    if (!$NoWait -or $script:state -ne 'Running') { throw 'Unexpected stop request.' }
    ++$script:stops
    if ($script:fault -eq 'stop-response') {
        $script:fault = $null
        $script:state = 'StopPending'
        $script:nextState = 'Stopped'
        throw 'stop-response lost'
    }
    $script:state = 'Stopped'
}
function Set-ImagePath([string] $ImagePath) {
    if ($script:state -ne 'Stopped') { throw 'Image changed before the service stopped.' }
    if ($script:fault -eq 'restore-error' -and $ImagePath -eq 'previous') {
        throw 'image restore failed'
    }
    if ($script:fault -eq 'foreign-image' -and $ImagePath -eq 'candidate') {
        $script:image = 'foreign'
        throw 'change-response lost'
    }
    $script:image = $ImagePath
    if ($script:fault -eq 'change-response') {
        $script:fault = $null
        throw 'change-response lost'
    }
}
function New-Service([string] $Name, [string] $BinaryPathName, [string] $StartupType) {
    $script:image = $BinaryPathName
    $script:state = 'Stopped'
    if ($script:fault -eq 'install-response') { throw 'install-response lost' }
}
function Remove-ManagedService {
    if ($script:state -ne 'Stopped') { throw 'Removed a service before it stopped.' }
    $script:image = $null
    ++$script:removals
}
function Get-PolicyFormat { 3 }
function Get-ActivationValue($Name) {
    if ($Name -ceq 'ActiveDeploymentV2') { $script:activation }
}
function Set-ActivationValue([string] $Name, [string] $Value) {
    if ($Name -ceq 'ActiveDeploymentV3' -and !$Value) { return }
    if ($Name -cne 'ActiveDeploymentV2' -or $Value) { throw 'Unexpected activation write.' }
    if ($script:fault -eq 'activation-clear') {
        $script:fault = $null
        throw 'activation clearance failed'
    }
    $script:activation = $null
}

function Check-Recovery([string] $Fault, [string] $Before, [int] $Starts, [int] $Stops) {
    $script:fault = $Fault
    $script:state = $Before
    $script:image = if ($Before) { 'previous' } else { $null }
    $script:starts = $script:stops = 0
    $script:nextState = $null
    $previous = Get-ManagedService
    try {
        Switch-Revision $previous (Get-Paths $newId) 'default'
        throw 'Expected activation to fail.'
    } catch {
        if ($_.Exception.GetBaseException().Message -ne "$Fault lost") { throw }
    }
    if ($script:image -ne $previous.PathName -or ($Before -and $script:state -ne $Before) -or
        $script:starts -ne $Starts -or $script:stops -ne $Stops -or (Test-Path -LiteralPath $journal)) {
        throw "Recovery failed for $Fault (image $script:image, state $script:state, starts $script:starts, stops $script:stops)."
    }
}

function Check-RecoveryFailure([string] $Fault, [string] $ActivationError, [string] $RecoveryError,
                               [string] $ExpectedImage, [int] $Starts) {
    $script:fault = $Fault
    $script:image = 'previous'
    $script:state = 'Running'
    $script:starts = $script:stops = 0
    $script:nextState = $null
    $failure = ''
    $operation = [pscustomobject]@{ Recovery = 'none' }
    $code = $null
    try {
        Switch-Revision (Get-ManagedService) (Get-Paths $newId) 'default' | Out-Null
    } catch {
        $failure = $_.Exception.Message
        $code = $_.Exception.Data['GoodbyeDPICode']
    }
    if (!$failure.Contains($ActivationError) -or !$failure.Contains($RecoveryError) -or
        $code -cne 'operation_failed' -or $operation.Recovery -cne 'failed') {
        throw "Both error causes are required for $Fault. Received: $failure"
    }
    if ($script:image -ne $ExpectedImage -or $script:state -ne 'Stopped' -or
        $script:starts -ne $Starts -or $script:stops -ne 1 -or !(Test-Path -LiteralPath $journal)) {
        throw "Unexpected service changes after $Fault (image $script:image, state $script:state, starts $script:starts, stops $script:stops)."
    }
    [IO.File]::Delete($journal)
}

try {
    Check-Recovery 'stop-response' 'Running' 1 1
    Check-Recovery 'change-response' 'Running' 1 1
    Check-Recovery 'change-response' 'Stopped' 0 0
    Check-Recovery 'start-response' 'Running' 2 2
    Check-Recovery 'install-response' '' 0 0
    Check-RecoveryFailure 'restore-error' 'candidate start failed' 'image restore failed' 'candidate' 1
    Check-RecoveryFailure 'foreign-image' 'change-response lost' 'service image path changed outside this operation' 'foreign' 0

    $script:fault = 'diagnostics'
    $script:image = 'previous'
    $script:state = 'Running'
    $messages = @(Switch-Revision (Get-ManagedService) (Get-Paths $newId) 'default' 3>&1)
    if ($script:image -ne 'candidate' -or $script:state -ne 'Running' -or
        !($messages | Where-Object { $_ -match 'Could not clear service diagnostics' })) {
        throw 'Diagnostic storage failure prevented activation or was not reported.'
    }

    $script:fault = $null
    $record = [pscustomobject]@{ Schema = 1; PreviousRevision = $oldId; PreviousProfile = 'default'
        CandidateRevision = $newId; CandidateProfile = 'default'; WasRunning = $true; Phase = 'prepared' }
    Write-ChangeJournal $record 'committed'
    $script:state = 'Stopped'
    if ((Resolve-ServiceChange) -ne 'committed' -or (Resolve-ServiceChange) -ne 'none' -or
        $script:state -ne 'Stopped' -or $script:image -ne 'candidate') {
        throw 'Recovery did not preserve a committed revision after the service stopped.'
    }

    $record.CandidateRevision = '..\outside'
    Write-ChangeJournal $record 'configured'
    try {
        Resolve-ServiceChange | Out-Null
        throw 'Expected an invalid journal to be refused.'
    } catch {
        if ($_.Exception.Message -notmatch 'journal is invalid' -or !(Test-Path -LiteralPath $journal)) { throw }
    }
    [IO.File]::Delete($journal)

    $deployment = [pscustomobject]@{ Format = 2; BuildId = $oldId; PolicyId = $newId; Generation = '0000000000000001' }
    $script:image = Get-DeploymentImage $deployment
    $script:activation = Convert-Activation $deployment
    $script:state = 'Running'
    $script:removals = 0
    $script:fault = 'activation-clear'
    try {
        Invoke-DeploymentAction (Get-ManagedService) 'Uninstall'
        throw 'Expected the activation clearance to fail.'
    } catch {
        if ($_.Exception.Message -cne 'activation clearance failed') { throw }
    }
    if ($script:image -or $script:removals -ne 1 -or !$script:activation -or !(Test-Path -LiteralPath $journal)) {
        throw 'Partial uninstall must retain enough state to finish after losing the SCM registration.'
    }
    if ((Resolve-ServiceChange) -ne 'restored' -or (Resolve-ServiceChange) -ne 'none' -or
        $script:activation -or $script:removals -ne 1) {
        throw 'Uninstall recovery must clear the activation without repeating service removal.'
    }

    $processFixture = @{ Directory = $fixture.FullName; Engine = Join-Path $PSHOME 'powershell.exe' }
    try {
        Invoke-ProfileCommand $processFixture '-NoProfile -NonInteractive -Command "Start-Sleep -Seconds 2"' `
            'controlled child' 200 | Out-Null
        throw 'Child process ignored the caller-supplied timeout.'
    } catch [TimeoutException] {
        if ($_.Exception.Message -cne 'controlled child timed out.') { throw }
    }

    [IO.File]::WriteAllText($statusFixture, 'fixture')
    $script:statusBudgets = @()
    function Invoke-ProfileCommand($Paths, [string] $Arguments, [string] $Context, [int] $TimeoutMs) {
        if ($Paths.Engine -cne $statusFixture -or $Arguments -cne '--status --json' -or
            $TimeoutMs -le 0 -or $TimeoutMs -gt 10000) { throw 'Invalid readiness probe or timeout.' }
        $script:statusBudgets += $TimeoutMs
        if ($script:statusBudgets.Count -eq 1) { return '{}' }
        throw [TimeoutException]::new('The controlled readiness probe timed out.')
    }
    try {
        Wait-DeploymentReady $deployment
        throw 'Expected readiness to time out.'
    } catch {
        if ($_.Exception.Data['GoodbyeDPICode'] -cne 'activation_timeout' -or
            $_.Exception.Message -cne 'The controlled readiness probe timed out.') { throw }
    }
    if ($script:statusBudgets.Count -ne 2 -or $script:statusBudgets[1] -ge $script:statusBudgets[0]) {
        throw 'Repeated readiness probes must share one shrinking timeout budget.'
    }

    $script:image = Get-DeploymentImage $deployment
    $script:activation = Convert-Activation $deployment
    $script:state = 'Running'
    $SettingsDirectory = $fixture.FullName
    $ExpectedReview = 'outdated'
    $script:cleanupAttempts = @()
    function Get-ReleasePublisher { return }
    function New-BuildRevision { Get-Paths $newId }
    function New-PolicyRevision { $newId }
    function Get-PolicyReview { @{ ReviewToken = 'current' } }
    function Remove-PolicyStage {
        $script:cleanupAttempts += 'policy'
        throw 'policy stage cleanup failed'
    }
    function Remove-UnactivatedRevision {
        $script:cleanupAttempts += 'build'
        throw 'build stage cleanup failed'
    }
    try {
        Invoke-DeploymentAction (Get-ManagedService) 'Update'
        throw 'Expected the staged update to fail.'
    } catch {
        $message = $_.Exception.Message
        if ($_.Exception.Data['GoodbyeDPICode'] -cne 'stale_review' -or
            !$message.Contains('reviewed change no longer matches') -or
            !$message.Contains('policy stage cleanup failed') -or !$message.Contains('build stage cleanup failed')) { throw }
    }
    if (($script:cleanupAttempts -join ',') -cne 'policy,build') {
        throw 'A failed cleanup prevented the other staged files from being cleaned up.'
    }
    Write-Output 'Managed service recovery checks passed.'
} finally {
    [IO.File]::Delete($journal)
    [IO.File]::Delete($marker)
    [IO.File]::Delete($statusFixture)
    [IO.Directory]::Delete($fixture.FullName)
}
