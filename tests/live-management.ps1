# Run against extracted packages in a disposable Windows VM.
param(
    [Parameter(Mandatory)][string] $PreviousPackage,
    [Parameter(Mandatory)][string] $CurrentPackage,
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+\.0$')][string] $ExpectedFileVersion
)

$ErrorActionPreference = 'Stop'
$manager = Join-Path $CurrentPackage 'manage.ps1'
$control = Join-Path $CurrentPackage 'goodbyedpi-control.exe'
$fixtures = Join-Path $env:TEMP ('gdpi-settings-' + [Guid]::NewGuid().ToString('N'))
$before = Join-Path $fixtures 'before'
$after = Join-Path $fixtures 'after'
New-Item -ItemType Directory -Path $fixtures,$before,$after | Out-Null
foreach ($name in 'before','after') {
    $directory = Join-Path $fixtures $name
    @('version = 1',"[profile $name]",'arg = -r','include = hosts.txt') |
        Set-Content -LiteralPath (Join-Path $directory 'profiles.ini') -Encoding ASCII
    "$name.example.test" | Set-Content -LiteralPath (Join-Path $directory 'hosts.txt') -Encoding ASCII
}
@('[profile alternate]','arg = -1','include = hosts.txt','[profile broken]','arg = --port=0') |
    Add-Content -LiteralPath (Join-Path $after 'profiles.ini') -Encoding ASCII

function Read-Service { Get-CimInstance -ClassName Win32_Service -Filter "Name = 'GoodbyeDPI'" }
function Get-InstalledFile([string] $Leaf) {
    $image = (Read-Service).PathName
    if ($image -notmatch '^"([^"]+)"') { throw "Unexpected service image path $image" }
    Join-Path (Split-Path -Parent $Matches[1]) $Leaf
}

function Invoke-Control([string] $Option, [int] $Expected = 0, [string] $Executable = $control) {
    $launch = New-Object Diagnostics.ProcessStartInfo
    $launch.FileName = $Executable
    $launch.Arguments = $Option
    $launch.UseShellExecute = $false
    $launch.CreateNoWindow = $true
    $launch.RedirectStandardOutput = $true
    $launch.RedirectStandardError = $true
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $launch
    try {
        if (!$process.Start()) { throw "Could not launch Control $Option." }
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(45000)) { $process.Kill(); throw "Control $Option timed out." }
        $detail = $errors.GetAwaiter().GetResult().Trim()
        if ($process.ExitCode -ne $Expected) { throw "Control $Option exited $($process.ExitCode), expected $Expected. $detail" }
        $output.GetAwaiter().GetResult()
    } finally {
        $process.Dispose()
    }
}

function Test-StandardUser([string] $ExpectedProfile) {
    $account = 'gdpi_test_reader'
    $password = ConvertTo-SecureString ([Guid]::NewGuid().ToString('N') + 'Z2!') -AsPlainText -Force
    New-LocalUser -Name $account -Password $password | Out-Null
    try {
        $standard = Join-Path 'C:\Users\Public\Documents' ('gdpi-standard-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $standard | Out-Null
        $sid = (Get-LocalUser -Name $account).SID.Value
        & icacls.exe $standard /grant ('*{0}:(OI)(CI)M' -f $sid) | Out-Null
        if ($LASTEXITCODE) { throw 'Could not prepare the standard-user test directory.' }
        $test = Join-Path $standard 'read.ps1'
        @'
param([string] $Control,[string] $Config,[string] $Catalog,[string] $Output,[switch] $Diagnose)
$ErrorActionPreference = 'Stop'
$read = Start-Process -FilePath $Control -ArgumentList '--status --json' -RedirectStandardOutput "$Output\status.json" -PassThru -Wait
if ($read.ExitCode -ne 0) { exit 20 }
$profiles = Start-Process -FilePath $Control -ArgumentList '--list-profiles' -RedirectStandardOutput "$Output\profiles.txt" -PassThru -Wait
if ($profiles.ExitCode -ne 0) { exit 23 }
if ($Diagnose) {
    $diagnosis = Start-Process -FilePath $Control -ArgumentList '--diagnose --json' -RedirectStandardOutput "$Output\diagnosis.json" -PassThru -Wait
    if ($diagnosis.ExitCode -ne 0) { exit 25 }
}
$stop = Start-Process -FilePath $Control -ArgumentList '--stop' -RedirectStandardError "$Output\stop.txt" -PassThru -Wait
if ($stop.ExitCode -ne 5) { exit 21 }
try { $handle = [IO.File]::Open($Config, 'Open', 'Write'); $handle.Dispose(); exit 22 }
catch [System.UnauthorizedAccessException] {}
try { $handle = [IO.File]::Open($Catalog, 'Open', 'Write'); $handle.Dispose(); exit 24 }
catch [System.UnauthorizedAccessException] {}
exit 0
'@ | Set-Content -LiteralPath $test -Encoding ASCII
        $app = Get-InstalledFile 'goodbyedpi-control.exe'
        $config = Get-InstalledFile 'settings\profiles.ini'
        $catalog = Get-InstalledFile 'profiles.txt'
        $launch = New-Object Diagnostics.ProcessStartInfo
        $launch.FileName = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
        $launch.Arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Control "{1}" -Config "{2}" -Catalog "{3}" -Output "{4}"' -f $test,$app,$config,$catalog,$standard
        $diagnose = [version]$ExpectedFileVersion -ge [version]'0.10.0.0'
        if ($diagnose) { $launch.Arguments += ' -Diagnose' }
        $launch.WorkingDirectory = $standard
        $launch.UseShellExecute = $false
        $launch.CreateNoWindow = $true
        $launch.LoadUserProfile = $true
        $launch.Domain = $env:COMPUTERNAME
        $launch.UserName = $account
        $launch.Password = $password
        $run = New-Object Diagnostics.Process
        $run.StartInfo = $launch
        try {
            if (!$run.Start()) { throw 'Could not launch the standard-user test.' }
            if (!$run.WaitForExit(45000)) { $run.Kill(); throw 'The standard-user test timed out.' }
            if ($run.ExitCode -ne 0) { throw "The standard-user check failed with exit $($run.ExitCode)." }
        } finally {
            $run.Dispose()
        }
        $status = Get-Content (Join-Path $standard 'status.json') -Raw | ConvertFrom-Json
        if ($status.diagnostics_source -ne 'v2' -or $status.engine.profile -ne $ExpectedProfile) {
            throw 'The standard user could not read engine diagnostics.'
        }
        if ((Get-Content -LiteralPath (Join-Path $standard 'profiles.txt') -Raw).Trim() -cne "* $ExpectedProfile") {
            throw 'The standard user could not list the active profile.'
        }
        if ($diagnose) {
            $report = Get-Content -LiteralPath (Join-Path $standard 'diagnosis.json') -Raw | ConvertFrom-Json
            if ($report.elevation_error -ne 0 -or $report.elevated -ne $false -or
                $report.managed_service.engine.profile -ne $ExpectedProfile) {
                throw 'A standard user could not collect local diagnostics without elevation.'
            }
            Write-Output 'Standard user could collect local diagnostics without elevation.'
        }
        Write-Output 'Standard user could read status and profiles. Service stop and profile writes were denied.'
    } finally {
        Remove-LocalUser -Name $account
    }
}

if (Read-Service) { throw 'Use a fresh test VM.' }
$previousEngine = Get-Item -LiteralPath (Join-Path $PreviousPackage 'goodbyedpi.exe')
$oldHash = (Get-FileHash -LiteralPath $previousEngine.FullName).Hash
$baselineStructured = [version]$previousEngine.VersionInfo.ProductVersion -ge [version]'0.7.0.0'
foreach ($exe in 'goodbyedpi.exe','goodbyedpi-control.exe') {
    $version = (Get-Item -LiteralPath (Join-Path $CurrentPackage $exe)).VersionInfo
    if ($version.ProductVersion -ne $ExpectedFileVersion -or $version.FileVersion -ne $ExpectedFileVersion) {
        throw "Expected product and file version $ExpectedFileVersion on $exe."
    }
}
try {
    & $manager Install -PackageDirectory $PreviousPackage -SettingsDirectory $before -Profile before
    if ((Read-Service).State -ne 'Running' -or (Get-FileHash (Get-InstalledFile 'goodbyedpi.exe')).Hash -ne $oldHash) {
        throw 'The baseline service did not start.'
    }
    $baseline = Invoke-Control '--status --json' | ConvertFrom-Json
    $expectedSource = if ($baselineStructured) { 'v2' } else { 'v1' }
    $expectedProfile = if ($baselineStructured) {
        $baseline.engine.profile -eq 'before' -and $baseline.engine.pid -eq $baseline.service_pid
    } else {
        !$baseline.engine -and $baseline.legacy_text -match 'Profile: before'
    }
    if ($baseline.service_state -ne 'running' -or $baseline.diagnostics_source -ne $expectedSource -or
        $baseline.diagnostics_scope -ne 'current' -or !$expectedProfile) {
        throw 'The new controller could not read the previous release diagnostics.'
    }
    $oldImage = (Read-Service).PathName
    $revisions = Split-Path -Parent (Get-InstalledFile 'goodbyedpi.exe')
    $revisions = Split-Path -Parent $revisions
    $revisionCount = @(Get-ChildItem -LiteralPath $revisions -Directory).Count
    $preview = & $manager PreviewUpdate -PackageDirectory $CurrentPackage -SettingsDirectory $after -Profile after
    $previousVersion = [version]$previousEngine.VersionInfo.ProductVersion
    if ($preview.CurrentVersion -ne ('v{0}.{1}.{2}' -f $previousVersion.Major, $previousVersion.Minor, $previousVersion.Build) -or
        $preview.CandidateVersion -ne ('v' + $ExpectedFileVersion.Substring(0, $ExpectedFileVersion.Length - 2)) -or
        $preview.CurrentProfile -ne 'before' -or $preview.CandidateProfile -ne 'after' -or
        $preview.ServiceState -ne 'Running' -or !$preview.RestartRequired -or
        (Read-Service).PathName -ne $oldImage -or (Read-Service).ProcessId -ne $baseline.service_pid -or
        @(Get-ChildItem -LiteralPath $revisions -Directory).Count -ne $revisionCount) {
        throw 'Update preview did not report the candidate accurately or left changes behind.'
    }
    $tampered = Join-Path $fixtures 'tampered'
    Copy-Item -LiteralPath $CurrentPackage -Destination $tampered -Recurse
    $readme = Join-Path $tampered 'README.md'
    Add-Content -LiteralPath $readme -Value 'Invalid fixture checksum.'
    $rejectedPayload = $false
    try { & $manager Update -PackageDirectory $tampered }
    catch {
        if ($_.Exception.Message -notmatch 'checksum mismatch: README.md') { throw }
        $rejectedPayload = $true
    }
    if (!$rejectedPayload -or (Read-Service).PathName -ne $oldImage -or (Read-Service).ProcessId -ne $baseline.service_pid -or
        @(Get-ChildItem -LiteralPath $revisions -Directory).Count -ne $revisionCount) {
        throw 'A corrupted package changed the installation or left a staged revision.'
    }
    Remove-Item -LiteralPath (Join-Path $tampered 'package-manifest.json')
    $missingManifest = $false
    try { & $manager PreviewUpdate -PackageDirectory $tampered }
    catch {
        if ($_.Exception.Message -notmatch 'missing package-manifest.json') { throw }
        $missingManifest = $true
    }
    if (!$missingManifest -or (Read-Service).PathName -ne $oldImage -or (Read-Service).ProcessId -ne $baseline.service_pid -or
        @(Get-ChildItem -LiteralPath $revisions -Directory).Count -ne $revisionCount) {
        throw 'A package without a manifest changed the installation or left a staged revision.'
    }
    Write-Output 'Update preview, hash rejection and missing-manifest rejection preserved the running service and revision count.'
    $invalid = $false
    try { & $manager Update -PackageDirectory $CurrentPackage -SettingsDirectory $after -Profile missing }
    catch {
        if ($_.Exception.Message -notmatch 'failed --check-config') { throw }
        $invalid = $true
    }
    if (!$invalid -or (Read-Service).PathName -ne $oldImage -or (Read-Service).State -ne 'Running') {
        throw 'Failed validation changed the running installation.'
    }
    & $manager Update -PackageDirectory $CurrentPackage -SettingsDirectory $after -Profile after -ExpectedRevision $preview.ActiveRevision
    $status = Invoke-Control '--status'
    if ($status -notmatch 'Service: running' -or $status -notmatch 'Engine: ready' -or
        $status -notmatch 'Profile: after' -or $status -notmatch 'Packets received: \d+') {
        throw "Incomplete status after update: $status"
    }
    $legacyControl = Join-Path $PreviousPackage 'goodbyedpi-control.exe'
    if ((Invoke-Control '--status' -Executable $legacyControl) -notmatch 'Profile: after') {
        throw 'The previous controller could not read the new release diagnostics.'
    }
    $live = Invoke-Control '--status --json' | ConvertFrom-Json
    $expectedVersion = 'v' + $ExpectedFileVersion.Substring(0, $ExpectedFileVersion.Length - 2)
    if ($live.schema_version -ne 1 -or $live.service_state -ne 'running' -or
        $live.diagnostics_scope -ne 'current' -or $live.diagnostics_source -ne 'v2' -or
        $live.engine.pid -ne $live.service_pid -or $live.engine.phase -ne 'ready' -or
        $live.engine.profile -ne 'after' -or $live.engine.version -ne $expectedVersion -or
        $live.engine.run_id -notmatch '^\d+-[0-9a-f]{16}$' -or $null -eq $live.engine.packets_received) {
        throw 'The controller did not return structured diagnostics for the active service.'
    }
    if ([version]$ExpectedFileVersion -ge [version]'0.10.0.0') {
        $diagnosis = Invoke-Control '--diagnose --json' | ConvertFrom-Json
        if (!$diagnosis.elevated -or $diagnosis.bfe.state -ne 'running' -or
            $diagnosis.windivert_service.state -ne 'running' -or
            $diagnosis.filter_readiness -ne 'managed_engine_reported_ready' -or
            $diagnosis.managed_service.engine.run_id -ne $live.engine.run_id -or
            $diagnosis.bundle.engine.state -ne 'present' -or
            $diagnosis.bundle.windivert_dll.state -ne 'present' -or
            $diagnosis.bundle.native_driver.state -ne 'present') {
            throw 'Local diagnosis did not identify the active installed engine and its bundle.'
        }
        Write-Output 'Local diagnosis recognized the running engine and WinDivert service.'
    }
    if ((Get-Content (Get-InstalledFile 'settings\hosts.txt') -Raw).Trim() -ne 'after.example.test') {
        throw 'The updated settings were not loaded.'
    }
    $updatedImage = (Read-Service).PathName
    $newHash = (Get-FileHash (Get-InstalledFile 'goodbyedpi.exe')).Hash
    $profiles = (Invoke-Control '--list-profiles').TrimEnd() -split '\r?\n'
    if (($profiles -join '|') -cne '* after|  alternate|  broken') { throw 'Unexpected installed profile list.' }
    Invoke-Control '--switch-profile missing' 1168 | Out-Null
    Invoke-Control '--switch-profile after' | Out-Null
    $invalid = $false
    try { & $manager SwitchProfile -Profile broken }
    catch {
        if ($_.Exception.Message -notmatch "(?s)failed --check-config.*Profile 'broken'.*:9") { throw }
        $invalid = $true
    }
    if (!$invalid -or (Read-Service).PathName -ne $updatedImage -or (Read-Service).ProcessId -ne $live.service_pid) {
        throw 'A rejected or same-profile switch changed the running installation.'
    }
    $oldRevision = '0' * 32
    $stale = $false
    try { & $manager SwitchProfile -Profile alternate -ExpectedRevision $oldRevision }
    catch {
        if ($_.Exception.Message -notmatch 'active revision changed') { throw }
        $stale = $true
    }
    if (!$stale -or (Read-Service).PathName -ne $updatedImage) { throw 'A stale switch changed the service.' }
    Invoke-Control '--switch-profile alternate' | Out-Null
    $switched = Invoke-Control '--status --json' | ConvertFrom-Json
    if ($switched.service_state -ne 'running' -or $switched.engine.profile -ne 'alternate' -or
        $switched.engine.run_id -eq $live.engine.run_id -or (Get-FileHash (Get-InstalledFile 'goodbyedpi.exe')).Hash -ne $newHash -or
        (Invoke-Control '--list-profiles') -notmatch '(?m)^\* alternate\r?$') {
        throw 'The controller did not switch the running service with the installed binary.'
    }
    & $manager Rollback
    $live = Invoke-Control '--status --json' | ConvertFrom-Json
    if ($live.service_state -ne 'running' -or $live.engine.profile -ne 'after' -or (Read-Service).PathName -ne $updatedImage) {
        throw 'Rollback did not restore the prior running profile.'
    }
    Write-Output 'Profile listing, rejected switches, running switch and rollback passed.'
    $tray = Start-Process -FilePath $control -PassThru
    try {
        Start-Sleep -Milliseconds 800
        if ($tray.HasExited) { throw 'Tray did not remain open.' }
        $duplicate = Start-Process -FilePath $control -PassThru
        if (!$duplicate.WaitForExit(5000) -or $duplicate.ExitCode) { throw 'Tray allowed a duplicate instance.' }
    } finally {
        if (!$tray.HasExited) { Stop-Process -Id $tray.Id }
    }

    Invoke-Control '--stop' | Out-Null
    (Get-Service GoodbyeDPI).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))
    if ((Invoke-Control '--status') -notmatch 'Engine: stopped') { throw 'Missing final diagnostics.' }
    $last = Invoke-Control '--status --json' | ConvertFrom-Json
    if ($last.diagnostics_scope -ne 'last_run' -or $last.diagnostics_source -ne 'v2' -or
        $last.engine.run_id -ne $live.engine.run_id -or $last.engine.phase -ne 'stopped') {
        throw 'The final snapshot does not identify the previous running instance.'
    }
    if ([version]$ExpectedFileVersion -ge [version]'0.10.0.0') {
        $diagnosis = Invoke-Control '--diagnose --json' | ConvertFrom-Json
        if ($diagnosis.filter_readiness -ne 'unconfirmed' -or
            $diagnosis.managed_service.diagnostics_scope -ne 'last_run' -or
            $diagnosis.managed_service.engine.run_id -ne $last.engine.run_id) {
            throw 'Local diagnosis did not distinguish the stopped service from its last run.'
        }
    }
    & $manager SwitchProfile -Profile alternate
    if ((Read-Service).State -ne 'Stopped' -or (Invoke-Control '--list-profiles') -notmatch '(?m)^\* alternate\r?$') {
        throw 'Switching profiles started a stopped service or failed to update its selection.'
    }
    & $manager Rollback
    if ((Read-Service).State -ne 'Stopped' -or (Read-Service).PathName -ne $updatedImage) {
        throw 'Profile rollback did not restore the stopped service.'
    }
    Write-Output 'Profile switch and rollback preserved the stopped service.'
    $stoppedPreview = & $manager PreviewUpdate -PackageDirectory $CurrentPackage
    if ($stoppedPreview.RestartRequired -or $stoppedPreview.ServiceState -ne 'Stopped' -or
        (Read-Service).State -ne 'Stopped' -or (Read-Service).PathName -ne $updatedImage) {
        throw 'Preview for an already stopped service reported a restart or changed the service.'
    }
    & $manager Rollback
    if ((Read-Service).State -ne 'Stopped' -or (Read-Service).PathName -ne $oldImage -or
        (Get-FileHash (Get-InstalledFile 'goodbyedpi.exe')).Hash -ne $oldHash -or
        (Get-Content (Get-InstalledFile 'settings\hosts.txt') -Raw).Trim() -ne 'before.example.test') {
        throw 'Rollback did not restore the baseline binary, settings and stopped state.'
    }
    $rolledBack = Invoke-Control '--status --json' | ConvertFrom-Json
    if ($rolledBack.diagnostics_scope -ne 'none' -or $rolledBack.engine) {
        throw 'The rolled-back service exposed diagnostics from the replaced revision.'
    }
    Write-Output 'Rollback restored the baseline binary, settings and stopped state.'
    Invoke-Control '--start' | Out-Null
    (Get-Service GoodbyeDPI).WaitForStatus('Running', [TimeSpan]::FromSeconds(20))
    & $manager Update -PackageDirectory $CurrentPackage
    if ((Invoke-Control '--status') -notmatch 'Profile: before') { throw 'Update without settings lost the restored profile.' }
    Write-Output 'Installation, update, failed validation and rollback passed.'
    Test-StandardUser 'before'
    & $manager Uninstall
    Invoke-Control '--status' 1060 | Out-Null
    $missing = Invoke-Control '--status --json' 1060 | ConvertFrom-Json
    if ($missing.service_state -ne 'not_installed' -or $missing.query_error -ne 1060 -or $missing.engine) {
        throw 'The status JSON did not describe the missing service.'
    }
    Write-Output 'Installation, update, failed validation, rollback and uninstall passed.'
} finally {
    if (Read-Service) { & $manager Uninstall }
}
