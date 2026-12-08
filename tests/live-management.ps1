# Run against extracted packages in a disposable Windows VM.
param(
    [Parameter(Mandatory)][string] $PreviousPackage,
    [Parameter(Mandatory)][string] $CurrentPackage,
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+\.0$')][string] $ExpectedFileVersion,
    [switch] $AllowUnsignedCandidate
)

$ErrorActionPreference = 'Stop'
$manager = Join-Path $CurrentPackage 'manage.ps1'
$control = Join-Path $CurrentPackage 'goodbyedpi-control.exe'
$fixtures = Join-Path $env:TEMP ('gdpi-settings-' + [Guid]::NewGuid().ToString('N'))
$before = Join-Path $fixtures 'before'
$after = Join-Path $fixtures 'after'
$hasTlsObservation = [version]$ExpectedFileVersion -ge [version]'0.16.0.0'
$hasCompatibilityReport = [version]$ExpectedFileVersion -ge [version]'0.17.0.0'
New-Item -ItemType Directory -Path $fixtures,$before,$after | Out-Null
foreach ($name in 'before','after') {
    $directory = Join-Path $fixtures $name
    @('version = 1',"[profile $name]",'arg = -r','include = hosts.txt') |
        Set-Content -LiteralPath (Join-Path $directory 'profiles.ini') -Encoding ASCII
    "$name.example.test" | Set-Content -LiteralPath (Join-Path $directory 'hosts.txt') -Encoding ASCII
}
if ($hasTlsObservation) { Add-Content -LiteralPath (Join-Path $after 'profiles.ini') 'arg = --observe-tls' }
@('[profile alternate]','arg = -1','include = hosts.txt','[profile broken]','arg = --port=0') |
    Add-Content -LiteralPath (Join-Path $after 'profiles.ini') -Encoding ASCII

function Read-Service { Get-CimInstance -ClassName Win32_Service -Filter "Name = 'GoodbyeDPI'" }
function Get-InstalledFile([string] $Leaf) {
    $image = (Read-Service).PathName
    if ($image -notmatch '^"([^"]+)"') { throw "Unexpected service image path $image" }
    Join-Path (Split-Path -Parent $Matches[1]) $Leaf
}

function Read-CompatibilityReport {
    $socket = [Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork,
        [Net.Sockets.SocketType]::Stream, [Net.Sockets.ProtocolType]::Tcp)
    try {
        $socket.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
        $address = $socket.LocalEndPoint.ToString()
        $output = Invoke-Control "--compat-report http://$address/private-path?secret=test" 1
        if ($output.Contains($address) -or $output.Contains('private-path') -or
            $output.Contains('secret=test') -or $output.Contains('Program Files')) {
            throw 'A local endpoint, URL path, or install path leaked into the compatibility report.'
        }
        $report = $output | ConvertFrom-Json
        if ($report.schema_version -ne 1 -or $report.target.address_kind -cne 'ipv4' -or
            $report.connection.stages.tcp -cne 'failed' -or $report.connection.stages.http -cne 'not_observed' -or
            !$report.connection.context_stable) {
            throw 'The compatibility report did not identify the controlled connection failure.'
        }
        $report
    } finally {
        $socket.Dispose()
    }
}

function Interrupt-ProfileSwitch([string] $Phase) {
    $copy = Join-Path $fixtures "interrupt-$Phase.ps1"
    $source = Get-Content -LiteralPath $manager -Raw
    $anchor = '        Write-ChangeJournal $change ''' + $Phase + ''''
    $point = [regex]::new('(?m)^[ ]*' + [regex]::Escape($anchor.TrimStart()) + '\r?$')
    if ($point.Matches($source).Count -ne 1) { throw "Could not locate the $Phase checkpoint." }
    $hook = '$process = [Diagnostics.Process]::GetCurrentProcess(); $process.Kill()'
    $source = $point.Replace($source, [System.Text.RegularExpressions.MatchEvaluator] {
        param($match)
        $match.Value.TrimEnd() + [Environment]::NewLine + "        $hook"
    })
    [IO.File]::WriteAllText($copy, $source)
    $launch = New-Object Diagnostics.ProcessStartInfo
    $launch.FileName = Join-Path $PSHOME 'powershell.exe'
    $launch.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Action SwitchProfile -Profile alternate' -f $copy
    $launch.UseShellExecute = $false
    $launch.CreateNoWindow = $true
    $launch.RedirectStandardOutput = $true
    $launch.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($launch)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(80000)) { $process.Kill(); throw "The $Phase interruption timed out." }
        $record = Get-Content -LiteralPath $journal -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json
        if ($process.ExitCode -eq 0 -or $record.Phase -cne $Phase) {
            throw "The manager did not stop at $Phase (exit $($process.ExitCode)). $($stdout.Result) $($stderr.Result)"
        }
    } finally {
        $process.Dispose()
        [IO.File]::Delete($copy)
    }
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
param([string] $Control,[string] $Config,[string] $Catalog,[string] $Output,[switch] $Diagnose,[switch] $Setup)
$ErrorActionPreference = 'Stop'
$read = Start-Process -FilePath $Control -ArgumentList '--status --json' -RedirectStandardOutput "$Output\status.json" -PassThru -Wait
if ($read.ExitCode -ne 0) { exit 20 }
$profiles = Start-Process -FilePath $Control -ArgumentList '--list-profiles' -RedirectStandardOutput "$Output\profiles.txt" -PassThru -Wait
if ($profiles.ExitCode -ne 0) { exit 23 }
if ($Diagnose) {
    $diagnosis = Start-Process -FilePath $Control -ArgumentList '--diagnose --json' -RedirectStandardOutput "$Output\diagnosis.json" -PassThru -Wait
    if ($diagnosis.ExitCode -ne 0) { exit 25 }
}
if ($Setup) {
    $plan = Start-Process -FilePath $Control -ArgumentList '--setup --json' -RedirectStandardOutput "$Output\setup.json" -PassThru -Wait
    if ($plan.ExitCode -ne 0) { exit 26 }
    $preview = Start-Process -FilePath $Control -ArgumentList '--preview-config-json' -RedirectStandardOutput "$Output\preview.json" -PassThru -Wait
    if ($preview.ExitCode -ne 0) { exit 27 }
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
        $setup = [version]$ExpectedFileVersion -ge [version]'0.13.0.0'
        if ($setup) { $launch.Arguments += ' -Setup' }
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
        if ($setup) {
            $plan = Get-Content -LiteralPath (Join-Path $standard 'setup.json') -Raw | ConvertFrom-Json
            $preview = Get-Content -LiteralPath (Join-Path $standard 'preview.json') -Raw | ConvertFrom-Json
            if (!$plan.actions.preview -or $plan.actions.install -or $plan.actions.run_once -or
                $preview.default_preset -ne '-9' -or !$preview.settings.quic_block) {
                throw 'A standard user could not review setup and default settings.'
            }
            Write-Output 'Standard user could preview setup and settings without elevation.'
        }
        Write-Output 'Standard user could read status and profiles. Service stop and profile writes were denied.'
    } finally {
        Remove-LocalUser -Name $account
    }
}

if (Read-Service) { throw 'Use a fresh test VM.' }
$previousEngine = Get-Item -LiteralPath (Join-Path $PreviousPackage 'goodbyedpi.exe')
$changeReview = [version]$ExpectedFileVersion -ge [version]'0.11.0.0'
$oldHash = (Get-FileHash -LiteralPath $previousEngine.FullName).Hash
$baselineStructured = [version]$previousEngine.VersionInfo.ProductVersion -ge [version]'0.7.0.0'
$publisherPolicy = [version]$ExpectedFileVersion -ge [version]'0.15.0.0'
$candidatePolicy = @{}
if ($AllowUnsignedCandidate) { $candidatePolicy.AllowUnsigned = $true }
$previousPolicy = @{}
if ($publisherPolicy -and (Get-AuthenticodeSignature -LiteralPath $previousEngine.FullName).Status -eq 'NotSigned') {
    $previousPolicy.AllowUnsigned = $true
}
foreach ($exe in 'goodbyedpi.exe','goodbyedpi-control.exe') {
    $version = (Get-Item -LiteralPath (Join-Path $CurrentPackage $exe)).VersionInfo
    if ($version.ProductVersion -ne $ExpectedFileVersion -or $version.FileVersion -ne $ExpectedFileVersion) {
        throw "Expected product and file version $ExpectedFileVersion on $exe."
    }
}
try {
    & $manager Install -PackageDirectory $PreviousPackage -SettingsDirectory $before -Profile before @previousPolicy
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
    if ($hasCompatibilityReport -and [version]$previousEngine.VersionInfo.ProductVersion -eq [version]'0.16.0.0') {
        $diagnosis = Read-CompatibilityReport
        if ($diagnosis.engine.version -cne 'v0.16.0' -or $null -ne $diagnosis.engine.effective_settings) {
            throw 'The report attributed current settings to a previous running engine.'
        }
    }
    $oldImage = (Read-Service).PathName
    $revisions = Split-Path -Parent (Get-InstalledFile 'goodbyedpi.exe')
    $revisions = Split-Path -Parent $revisions
    $journal = Join-Path (Split-Path -Parent $revisions) 'service-change.json'
    $revisionCount = @(Get-ChildItem -LiteralPath $revisions -Directory).Count
    if ($AllowUnsignedCandidate) {
        $rejected = $false
        try { & $manager PreviewUpdate -PackageDirectory $CurrentPackage }
        catch {
            if ($_.Exception.Message -notmatch 'Unsigned development package') { throw }
            $rejected = $true
        }
        if (!$rejected -or (Read-Service).PathName -ne $oldImage -or (Read-Service).ProcessId -ne $baseline.service_pid -or
            @(Get-ChildItem -LiteralPath $revisions -Directory).Count -ne $revisionCount) {
            throw 'The unsigned update was accepted by default or changed the installation.'
        }
        Write-Output 'Unsigned update preview requires explicit opt-in.'
    }
    $preview = & $manager PreviewUpdate -PackageDirectory $CurrentPackage -SettingsDirectory $after -Profile after @candidatePolicy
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
    $tamperedManifest = Join-Path $tampered 'package-manifest.json'
    if ($publisherPolicy -and !$AllowUnsignedCandidate) {
        $payload = Get-Content -LiteralPath $tamperedManifest -Raw | ConvertFrom-Json
        $payload.files.'README.md' = (Get-FileHash -LiteralPath $readme).Hash.ToLowerInvariant()
        $payload | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $tamperedManifest -Encoding ASCII
        $rejected = $false
        try { & $manager PreviewUpdate -PackageDirectory $tampered }
        catch {
            if ($_.Exception.Message -notmatch 'signed package integrity file does not match the manifest') { throw }
            $rejected = $true
        }
        if (!$rejected -or (Read-Service).PathName -ne $oldImage -or (Read-Service).ProcessId -ne $baseline.service_pid -or
            @(Get-ChildItem -LiteralPath $revisions -Directory).Count -ne $revisionCount) {
            throw 'A rebuilt manifest bypassed the signed package integrity check.'
        }
        Write-Output 'A rebuilt manifest could not replace the signed file list.'
    }
    Remove-Item -LiteralPath $tamperedManifest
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
    try { & $manager Update -PackageDirectory $CurrentPackage -SettingsDirectory $after -Profile missing @candidatePolicy }
    catch {
        if ($_.Exception.Message -notmatch 'failed --check-config') { throw }
        $invalid = $true
    }
    if (!$invalid -or (Read-Service).PathName -ne $oldImage -or (Read-Service).State -ne 'Running') {
        throw 'Failed validation changed the running installation.'
    }
    $update = @{ PackageDirectory = $CurrentPackage; SettingsDirectory = $after; Profile = 'after'
        ExpectedRevision = $preview.ActiveRevision }
    if ($changeReview) {
        $review = & $manager PreviewUpdate @update @candidatePolicy -Json | ConvertFrom-Json
        $candidateHash = (Get-FileHash -LiteralPath (Join-Path $CurrentPackage 'goodbyedpi.exe')).Hash
        if ($review.Action -cne 'Update' -or $review.ReviewToken -notmatch '^[a-f0-9]{64}$' -or
            $review.ReviewToken -cne $preview.ReviewToken -or $review.CandidateFingerprint -cne $preview.CandidateFingerprint -or
            $review.CandidateFiles.'goodbyedpi.exe' -ne $candidateHash -or
            'hosts.txt' -cnotin $review.SettingsFileChanges.Name -or
            $review.EffectiveChangesAvailable -ne ($previousVersion -ge [version]'0.10.0.0')) {
            throw 'Update review did not report stable fingerprints and settings changes.'
        }
        $update.ExpectedReview = $review.ReviewToken
        $sample = Join-Path $after 'hosts.txt'
        $saved = [IO.File]::ReadAllBytes($sample)
        try {
            Add-Content -LiteralPath $sample 'another.example.test'
            $rejected = $false
            try { & $manager Update @update @candidatePolicy } catch {
                if ($_.Exception.Message -notmatch 'reviewed change no longer matches') { throw }
                $rejected = $true
            }
            if (!$rejected -or (Read-Service).PathName -ne $oldImage -or (Read-Service).ProcessId -ne $baseline.service_pid -or
                @(Get-ChildItem -LiteralPath $revisions -Directory).Count -ne $revisionCount) {
                throw 'An update with changed settings was applied or left a staged revision.'
            }
        } finally {
            [IO.File]::WriteAllBytes($sample, $saved)
        }
        Write-Output 'Update review rejected settings changed after preview.'
    }
    & $manager Update @update @candidatePolicy
    if ($publisherPolicy -and !$AllowUnsignedCandidate -and $previousPolicy.AllowUnsigned -and $previousVersion -ge [version]'0.9') {
        $rejected = $false
        try { & $manager PreviewUpdate -PackageDirectory $PreviousPackage -SettingsDirectory $before -Profile before -AllowUnsigned }
        catch {
            if ($_.Exception.Message -notmatch 'signed installation requires a signed update') { throw }
            $rejected = $true
        }
        if (!$rejected -or (Read-Service).PathName -eq $oldImage) { throw 'A signed installation accepted an unsigned update.' }
        Write-Output 'Signed installation rejected an unsigned update even with development opt-in.'
    }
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
        if ($hasTlsObservation -and ($null -eq $live.engine.tls_observation.reassembled -or
            $null -eq $diagnosis.managed_service.engine.tls_observation.unresolved -or
            $status -notmatch 'TLS observation:')) {
            throw 'The controller did not report TLS observation for the active service.'
        }
        Write-Output 'Local diagnosis recognized the running engine and WinDivert service.'
    }
    if ($hasCompatibilityReport) {
        $diagnosis = Read-CompatibilityReport
        if ($diagnosis.engine.version -cne $expectedVersion -or
            !$diagnosis.engine.effective_settings.observe_tls -or !$diagnosis.engine.effective_settings.rewrite_host_name -or
            $diagnosis.engine.effective_settings.include_count -ne 1 -or
            $null -eq $diagnosis.engine.tls_observation_before.reassembled) {
            throw 'The compatibility report did not capture the effective settings and counters for the live profile.'
        }
        Write-Output 'The compatibility report preserved the failure stage and active settings while redacting the endpoint.'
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
        $brokenLine = if ($hasTlsObservation) { 10 } else { 9 }
        if ($_.Exception.Message -notmatch "(?s)failed --check-config.*Profile 'broken'.*:$brokenLine\b") { throw }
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
    if ($hasTlsObservation -and $null -ne $switched.engine.tls_observation) {
        throw 'The controller exposed TLS counters from an inactive run.'
    }
    & $manager Rollback
    $live = Invoke-Control '--status --json' | ConvertFrom-Json
    if ($live.service_state -ne 'running' -or $live.engine.profile -ne 'after' -or (Read-Service).PathName -ne $updatedImage) {
        throw 'Rollback did not restore the prior running profile.'
    }
    if ($hasTlsObservation -and $null -eq $live.engine.tls_observation.named) {
        throw 'Profile rollback did not restore TLS observation.'
    }
    Write-Output 'Profile listing, rejected switches, running switch and rollback passed.'
    if ($changeReview) {
        if ($publisherPolicy) {
            $eventName = 'gdpi-revision-created'
            $watcher = [IO.FileSystemWatcher]::new($revisions)
            try {
                Register-ObjectEvent -InputObject $watcher -EventName Created -SourceIdentifier $eventName | Out-Null
                $watcher.EnableRaisingEvents = $true
                $review = & $manager PreviewProfile -Profile alternate -Json | ConvertFrom-Json
                if (Wait-Event -SourceIdentifier $eventName -Timeout 1) { throw 'Profile preview staged a new revision.' }
            } finally {
                Unregister-Event -SourceIdentifier $eventName -ErrorAction SilentlyContinue
                Remove-Event -SourceIdentifier $eventName -ErrorAction SilentlyContinue
                $watcher.Dispose()
            }
            Write-Output 'Profile preview did not write a staged revision.'
        } else {
            $review = & $manager PreviewProfile -Profile alternate -Json | ConvertFrom-Json
        }
        if ($review.Action -cne 'SwitchProfile' -or $review.CurrentProfile -cne 'after' -or
            $review.CandidateProfile -cne 'alternate' -or !$review.EffectiveChangesAvailable -or
            !$review.EffectiveChanges.Count -or $review.SettingsFileChanges.Count -or !$review.RestartRequired) {
            throw 'Profile review did not report the effective settings and restart requirement.'
        }
        $list = Get-InstalledFile 'settings\hosts.txt'
        $saved = [IO.File]::ReadAllBytes($list)
        $rejected = $false
        try {
            Add-Content -LiteralPath $list 'changed.example.test'
            try { & $manager SwitchProfile -Profile alternate -ExpectedReview $review.ReviewToken }
            catch {
                if ($_.Exception.Message -notmatch 'reviewed change no longer matches') { throw }
                $rejected = $true
            }
        } finally {
            [IO.File]::WriteAllBytes($list, $saved)
        }
        if (!$rejected -or (Read-Service).PathName -ne $updatedImage -or (Read-Service).ProcessId -ne $live.service_pid) {
            throw 'A stale profile review changed the running service.'
        }
        & $manager SwitchProfile -Profile alternate -ExpectedReview $review.ReviewToken
        if ((Invoke-Control '--list-profiles') -notmatch '(?m)^\* alternate\r?$') { throw 'The reviewed profile was not applied.' }
        & $manager Rollback
        foreach ($phase in 'stopped','configured','started','committed') {
            Interrupt-ProfileSwitch $phase
            $interrupted = Read-Service
            $expectedState = if ($phase -in 'started','committed') { 'Running' } else { 'Stopped' }
            if ($interrupted.State -ne $expectedState -or ($interrupted.PathName -eq $updatedImage) -ne ($phase -eq 'stopped')) {
                throw "The service never reached the expected SCM state at $phase."
            }
            if ($phase -eq 'stopped') {
                $blocked = $false
                try { & $manager PreviewProfile -Profile alternate } catch {
                    if ($_.Exception.Message -notmatch 'pending recovery') { throw }
                    $blocked = $true
                }
                if (!$blocked -or (Read-Service).State -ne 'Stopped') { throw 'Preview interfered with pending recovery.' }
            }
            $recovery = & $manager Recover -Json | ConvertFrom-Json
            $result = if ($phase -eq 'committed') { 'committed' } else { 'restored' }
            $image = if ($phase -eq 'committed') { $interrupted.PathName } else { $updatedImage }
            if ($recovery.Recovery -cne $result -or (Read-Service).PathName -ne $image -or
                (Read-Service).State -ne 'Running' -or (Test-Path -LiteralPath $journal) -or
                (& $manager Recover).Recovery -cne 'none') {
                throw "Recovery was incomplete or not repeatable after $phase."
            }
            if ($phase -eq 'committed') {
                if ((Read-Service).ProcessId -ne $interrupted.ProcessId) { throw 'Recovery restarted a committed service.' }
                & $manager Rollback
            }
            Write-Output "Recovery after forced manager exit at $phase passed."
        }
        $live = Invoke-Control '--status --json' | ConvertFrom-Json
    }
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
    if ($changeReview) {
        Interrupt-ProfileSwitch 'configured'
        & $manager SwitchProfile -Profile after
        if ((Read-Service).State -ne 'Stopped' -or (Read-Service).PathName -ne $updatedImage -or
            (Test-Path -LiteralPath $journal)) {
            throw 'The next manager invocation did not restore the original stopped service.'
        }
        Write-Output 'The next management command recovered an interrupted stopped service.'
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
    $stoppedPreview = & $manager PreviewUpdate -PackageDirectory $CurrentPackage @candidatePolicy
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
    & $manager Update -PackageDirectory $CurrentPackage @candidatePolicy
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
    if ([version]$ExpectedFileVersion -ge [version]'0.13.0.0') {
        $plan = Invoke-Control '--setup --json' | ConvertFrom-Json
        $default = Invoke-Control '--preview-config-json' | ConvertFrom-Json
        if (!$plan.actions.preview -or !$plan.actions.run_once -or !$plan.actions.install -or
            $default.default_preset -ne '-9' -or (Read-Service)) {
            throw 'Fresh setup did not offer its actions or changed the service while previewing.'
        }
        $enginePath = (Join-Path $CurrentPackage 'goodbyedpi.exe')
        $portable = $null
        try {
            $launch = Start-Process -FilePath $control -ArgumentList '--setup-run' -WindowStyle Hidden -PassThru
            if (!$launch.WaitForExit(30000) -or $launch.ExitCode -ne 0) { throw 'Run once could not start the engine.' }
            $deadline = [DateTime]::UtcNow.AddSeconds(10)
            do {
                $portable = Get-Process -Name goodbyedpi -ErrorAction SilentlyContinue |
                    Where-Object { $_.Path -eq $enginePath }
                if ($portable) { break }
                Start-Sleep -Milliseconds 200
            } while ([DateTime]::UtcNow -lt $deadline)
            Start-Sleep -Milliseconds 800
            if (!$portable -or $portable.HasExited -or (Read-Service)) {
                throw 'Run once did not leave a running portable engine with the service absent.'
            }
        } finally {
            if ($portable -and !$portable.HasExited) { Stop-Process -Id $portable.Id -Force }
        }
        $install = '--setup-install'
        if ($AllowUnsignedCandidate) {
            Invoke-Control $install 1 | Out-Null
            if (Read-Service) { throw 'Setup installed an unsigned package without opt-in.' }
            $install += ' --allow-unsigned'
        }
        Invoke-Control $install | Out-Null
        $installed = Invoke-Control '--setup --json' | ConvertFrom-Json
        if ((Read-Service).State -ne 'Running' -or $installed.actions.install -or $installed.actions.run_once -or
            (Invoke-Control '--status') -notmatch 'Profile: default') {
            throw 'Setup did not install and start the default managed profile.'
        }
        & $manager Uninstall
        Write-Output 'First-run setup preview, portable execution and service installation passed.'
        if ([version]$ExpectedFileVersion -ge [version]'0.14.0.0') {
            Invoke-Control "$install --keep-quic" | Out-Null
            $status = Invoke-Control '--status --json' | ConvertFrom-Json
            $profiles = (Invoke-Control '--list-profiles').TrimEnd() -split '\r?\n'
            if ((Read-Service).State -ne 'Running' -or $status.engine.profile -cne 'keep-http3' -or
                ($profiles -join ',') -cne '  default,* keep-http3') {
                throw 'First-run setup did not install the selected HTTP/3 profile and list both built-ins.'
            }
            & $manager Uninstall
            Write-Output 'First-run HTTP/3 profile installation passed.'
        }
    }
} finally {
    if (Read-Service) { & $manager Uninstall }
}
