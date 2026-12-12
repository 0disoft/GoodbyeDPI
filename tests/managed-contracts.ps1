$ErrorActionPreference = 'Stop'
foreach ($part in 'Service','Package','Contracts','Recovery','Presentation','Diagnostics') {
    . "$PSScriptRoot\..\packaging\management\$part.ps1"
}
$manager = Get-Command "$PSScriptRoot\..\packaging\manage.ps1"
$actions = ($manager.Parameters.Action.Attributes | Where-Object { $_ -is [Management.Automation.ValidateSetAttribute] }).ValidValues
$table = Get-ManagementContracts
if (!$actions -or (Compare-Object $actions @($table.Keys))) { throw 'Command contracts differ from the public action set.' }
function Assert-Rejected($Name,$Options) {
    try { Assert-ManagementOptions $Name $table[$Name] $Options }
    catch { if ($_.Exception.Data['GoodbyeDPICode'] -eq 'invalid_options') { return }; throw }
    throw "Unexpected option acceptance for $Name ($($Options.Keys -join ','))."
}
$legacyJson = 'Install','PreviewUpdate','Update','PreviewProfile','PreviewPolicy','ActivatePolicy','ComparePolicy',
    'ConfirmPolicy','ExtendPolicy','Recover','PreviewRollback','Rollback','History','PreviewRestore','Restore',
    'PreviewPrune','Prune','Networks','BindNetwork','UnbindNetwork','CheckNetwork','ApplyNetwork','ExportBundle',
    'PreviewImport','ImportBundle','BuildPolicy','CheckUpdate','PreviewRepair','Repair','Diagnose','SupportReport'
foreach ($name in $actions) {
    $spec = $table[$name]
    if ($spec.Access -notin 'Review','Change','Guarded','Independent','Inspect' -or
        ($name -in $legacyJson) -ne ('Json' -in $spec.Allowed)) { throw "Incorrect contract for $name." }
    $minimum = @{ Action = $name }
    foreach ($option in $spec.Required) { $minimum[$option] = 'value' }
    Assert-ManagementOptions $name $spec $minimum
    foreach ($option in $spec.Required) {
        $missing = $minimum.Clone()
        $missing.Remove($option)
        Assert-Rejected $name $missing
    }
    foreach ($option in $spec.Allowed) {
        if (!$manager.Parameters.ContainsKey($option)) { throw "Unknown option $option." }
        $with = $minimum.Clone()
        $with[$option] = 'value'
        Assert-ManagementOptions $name $spec $with
    }
    $batch = $minimum.Clone()
    $batch.JsonV2 = $true
    if ($name -in 'WatchNetwork','Maintenance','Backups') { Assert-Rejected $name $batch; continue }
    Assert-ManagementOptions $name $spec $batch
    foreach ($option in $manager.ScriptBlock.Ast.ParamBlock.Parameters.Name.VariablePath.UserPath) {
        if ($option -eq 'Action' -or $option -in $spec.Allowed) { continue }
        $bad = $batch.Clone()
        $bad[$option] = 'value'
        Assert-Rejected $name $bad
    }
}
Assert-ManagementOptions Restore $table.Restore @{ ReviewInDialog = $true }
Assert-Rejected Restore @{ ReviewInDialog = $true; JsonV2 = $true }
Assert-Rejected Install @{ AllowUnsigned = $true; ExpectedPublisher = 'publisher' }
Assert-Rejected Update @{ ExpectedRevision = 'revision'; ExpectedGeneration = 1 }
Assert-Rejected PreviewPolicy @{ SettingsDirectory = 'x'; TemporarySeconds = 20; Restart = $true }
Assert-Rejected ComparePolicy @{ SettingsDirectory = 'x'; TemporarySeconds = 20; Targets = @('a','b'); ExpectedStatus = @(200,201,202) }
Assert-Rejected History @{ Json = $true; JsonV2 = $true }
try { Throw-ManagementError 'stale_review' 'Changed.' }
catch { $result = Write-ManagementEnvelope Repair @{ Stage = 'repair' } $null $_ | ConvertFrom-Json }
if ($result.schema_version -ne 2 -or $result.next_action -ne 'PreviewRepair' -or !$result.retryable -or
    $result.stage -ne 'validation' -or $result.code -ne 'stale_review') { throw 'Incorrect review guidance.' }

function Get-ManagedService {}
function Get-ActivationValue {}
$root = Join-Path $env:TEMP ([guid]::NewGuid().ToString('N'))
if ((Get-InstallationDiagnosis).State -ne 'not_installed' -or (Test-Path -LiteralPath $root)) {
    throw 'Diagnosis created installation state or failed to identify a clean machine.'
}

# An outstanding journal and lock are observations, never permission to recover.
function Assert-ProtectedRoot {}
$journal = Join-Path $root 'service-change.json'
$lockPath = Join-Path $root 'manage.lock'
New-Item -ItemType Directory -Path $root | Out-Null
try {
    [IO.File]::WriteAllText($journal,'pending')
    $pending = Get-InstallationDiagnosis
    if ($pending.State -ne 'recovery_pending' -or $pending.NextAction -ne 'Recover' -or
        [IO.File]::ReadAllText($journal) -ne 'pending' -or (Test-Path -LiteralPath $lockPath)) {
        throw 'Diagnosis changed the journal or created a lock.'
    }
    $held = [IO.File]::Open($lockPath,'CreateNew','ReadWrite','None')
    try {
        $busy = Get-InstallationDiagnosis
        if ($busy.State -ne 'busy' -or $busy.NextAction -ne 'Diagnose') { throw "Unexpected lock handling: $($busy.Detail)" }
    } finally { $held.Dispose() }
} finally {
    [IO.File]::Delete($lockPath)
    [IO.File]::Delete($journal)
    [IO.Directory]::Delete($root)
}
Write-Output "Validated $($actions.Count) management contracts, JSON guidance and read-only diagnosis."
