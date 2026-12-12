#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string] $PreviousPackage,
    [Parameter(Mandatory)][string] $CurrentPackage,
    [switch] $AllowUnsignedCandidate,
    [Collections.Generic.List[string]] $CompletedChecks = [Collections.Generic.List[string]]::new()
)

$ErrorActionPreference = 'Stop'
$manager = Join-Path $CurrentPackage 'manage.ps1'
$control = Join-Path $CurrentPackage 'goodbyedpi-control.exe'
$fixture = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ('gdpi-policy-live-' + [Guid]::NewGuid().ToString('N')))
$legacy = New-Item -ItemType Directory -Path (Join-Path $fixture.FullName 'legacy')
$native = New-Item -ItemType Directory -Path (Join-Path $fixture.FullName 'native')
@('version = 1', '[profile local]', 'arg = -r', 'include = names.txt') |
    Set-Content -LiteralPath (Join-Path $legacy.FullName 'profiles.ini') -Encoding ASCII
'example.test' | Set-Content -LiteralPath (Join-Path $legacy.FullName 'names.txt') -Encoding ASCII
$policyPath = Join-Path $native.FullName 'policy.ini'
@('version = 2','preset = keep-http3','unmatched = pass','observe-tls = true',
  '[policy local-http]','priority = 10','protocol = http','mode = http-host-case','include = names.txt',
  '[policy local-tls]','priority = 20','protocol = tls','mode = pass','include = names.txt') |
    Set-Content -LiteralPath $policyPath -Encoding ASCII
'example.test' | Set-Content -LiteralPath (Join-Path $native.FullName 'names.txt') -Encoding ASCII

function Read-Service {
    Get-CimInstance -ClassName Win32_Service -Filter "Name = 'GoodbyeDPI'"
}

function Invoke-Control([string] $Arguments, [int] $ExitCode = 0, [scriptblock] $Respond) {
    $launch = [Diagnostics.ProcessStartInfo]::new($control, $Arguments)
    $launch.UseShellExecute = $false
    $launch.CreateNoWindow = $true
    $launch.RedirectStandardOutput = $true
    $launch.RedirectStandardError = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $launch
    try {
        if (!$process.Start()) { throw 'Could not launch the controller.' }
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        if ($Respond) {
            try { & $Respond }
            catch {
                if (!$process.HasExited) { $process.Kill() }
                throw
            }
        }
        if (!$process.WaitForExit(45000)) { $process.Kill(); throw 'The controller timed out.' }
        if ($process.ExitCode -ne $ExitCode) {
            throw "Controller exited $($process.ExitCode), expected $ExitCode. $($errors.GetAwaiter().GetResult())"
        }
        $output.GetAwaiter().GetResult()
    } finally { $process.Dispose() }
}

function Read-Status {
    Invoke-Control '--status --json' | ConvertFrom-Json
}

function Read-Report {
    $socket = [Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork,
        [Net.Sockets.SocketType]::Stream, [Net.Sockets.ProtocolType]::Tcp)
    try {
        $socket.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 0))
        $address = $socket.LocalEndPoint.ToString()
        $output = Invoke-Control "--compat-report http://$address/private-path?private-value=1" 1
        if ($output -match '127\.0\.0\.1|private-path|private-value') {
            throw 'The controlled connection failure or endpoint redaction did not match expectations.'
        }
        $report = $output | ConvertFrom-Json
        if ($report.schema_version -ne 2 -or $report.connection.stages.tcp -cne 'failed' -or
            !$report.connection.context_stable -or !$report.engine.policy_generation) {
            throw 'The compatibility report did not identify the active generation.'
        }
        $report
    } finally { $socket.Dispose() }
}

function Confirm-Loopback([string] $Generation) {
    foreach ($kind in 'ipv4','ipv6') {
        $ip = if ($kind -eq 'ipv4') { [Net.IPAddress]::Loopback } else { [Net.IPAddress]::IPv6Loopback }
        $listener = [Net.Sockets.TcpListener]::new($ip, 0)
        try {
            $listener.Start()
            $endpoint = $listener.LocalEndpoint.ToString()
            $accept = $listener.AcceptTcpClientAsync()
            $output = Invoke-Control "--compat-report http://$endpoint/private-loopback" 0 {
                if (!$accept.Wait(8000)) { throw "No $kind connection from the packaged controller." }
                $client = $accept.GetAwaiter().GetResult()
                try {
                    $stream = $client.GetStream()
                    $stream.ReadTimeout = 5000
                    $stream.WriteTimeout = 5000
                    $reader = [IO.StreamReader]::new($stream)
                    if ($reader.ReadLine() -cnotmatch '^GET /private-loopback HTTP/1\.[01]$') {
                        throw "Unexpected $kind probe request."
                    }
                    for ($line = 0; $line -lt 40; $line++) {
                        if ($reader.ReadLine() -ceq '') { break }
                    }
                    if ($line -eq 40) { throw "Incomplete $kind probe request headers." }
                    $crlf = [string][char]13 + [char]10
                    $response = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 204 No Content" + $crlf +
                        "Connection: close" + $crlf + $crlf)
                    $stream.Write($response, 0, $response.Length)
                } finally { $client.Dispose() }
            }
            $report = $output | ConvertFrom-Json
            if ($output.Contains($endpoint) -or $output.Contains('private-loopback') -or
                $report.target.address_kind -cne $kind -or $report.connection.http_status -ne 204 -or
                $report.connection.stages.tcp -cne 'ok' -or $report.connection.stages.http -cne 'ok' -or
                !$report.connection.context_stable -or $report.engine.policy_generation -cne $Generation) {
                throw "The $kind probe did not verify the running generation and redacted HTTP response."
            }
        } finally { $listener.Stop() }
    }
    Write-Output "IPv4 and IPv6 loopback HTTP probes passed at generation $Generation."
}

function Confirm-Rejected([scriptblock] $Command, [string] $Message) {
    try { & $Command | Out-Null }
    catch { if ($_.Exception.Message -match $Message) { return }; throw }
    throw "Unexpectedly accepted operation. Expected error containing '$Message'."
}

function Confirm-StandardAccess($Status) {
    $image = (Read-Service).PathName
    if ($image -cnotmatch '^"([^"]+)" --managed-service-v3$') { throw 'Unexpected controlled service image.' }
    $installedControl = Join-Path (Split-Path -Parent $Matches[1]) 'goodbyedpi-control.exe'
    $name = 'gdpi_policy_reader'
    $password = ConvertTo-SecureString ([Guid]::NewGuid().ToString('N') + 'Z2!') -AsPlainText -Force
    $user = New-LocalUser -Name $name -Password $password
    try {
        $work = New-Item -ItemType Directory -Path (Join-Path 'C:\Users\Public\Documents' ('gdpi-policy-access-' + [Guid]::NewGuid().ToString('N')))
        & icacls.exe $work.FullName /grant ('*{0}:(OI)(CI)M' -f $user.SID.Value) | Out-Null
        if ($LASTEXITCODE) { throw 'Could not prepare the unprivileged test directory.' }
        $test = Join-Path $work.FullName 'read.ps1'
        @'
param([string] $Control, [string] $Generation)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 16 }
$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')
try {
    $leaf = 'SOFTWARE\0disoft\GoodbyeDPI\Deployment'
    $value = $base.OpenSubKey($leaf)
    if (!$value) { exit 10 }
    $value.Dispose()
    $statusKey = $base.OpenSubKey('SOFTWARE\0disoft\GoodbyeDPI')
    if (!$statusKey) { exit 14 }
    try {
        if ($statusKey.GetValue('ManagedStatusV3') -isnot [byte[]]) { exit 15 }
    } finally { $statusKey.Dispose() }
    try {
        $write = $base.OpenSubKey($leaf, $true)
        if ($write) { $write.Dispose(); exit 11 }
    } catch [System.Security.SecurityException] {}
      catch [System.UnauthorizedAccessException] {}
} finally { $base.Dispose() }
$json = Join-Path (Get-Location) 'status.json'
$process = Start-Process -FilePath $Control -ArgumentList '--status --json' -WindowStyle Hidden -Wait -PassThru -RedirectStandardOutput $json
if ($process.ExitCode) { exit 12 }
$report = Get-Content -LiteralPath $json -Raw | ConvertFrom-Json
if ($report.schema_version -ne 3 -or $report.engine.policy_generation -cne $Generation -or
    $report.engine.process_identity_verified -isnot [bool]) { exit 13 }
exit 0
'@ | Set-Content -LiteralPath $test -Encoding ASCII
        $launch = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'powershell.exe'),
            ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Control "{1}" -Generation {2}' -f $test, $installedControl, $Status.engine.policy_generation))
        $launch.WorkingDirectory = $work.FullName
        $launch.UseShellExecute = $false
        $launch.CreateNoWindow = $true
        $launch.LoadUserProfile = $true
        $launch.Domain = $env:COMPUTERNAME
        $launch.UserName = $name
        $launch.Password = $password
        $process = [Diagnostics.Process]::Start($launch)
        try {
            if (!$process.WaitForExit(45000)) { $process.Kill(); throw 'The standard user test timed out.' }
            if ($process.ExitCode) { throw "The standard user test failed (exit $($process.ExitCode))." }
        } finally { $process.Dispose() }
    } finally { Remove-LocalUser -Name $name }
    Write-Output 'A standard user could read the applied policy but could not open the activation for writing.'
}

function Interrupt-Deployment {
    $source = Get-Content -LiteralPath $manager -Raw
    $anchor = [regex]::Escape("Write-ChangeJournal "+'$change'+" 'configured'") + '\s+if \(\$running\) \{\s+Start-ManagedService\s+Wait-DeploymentReady \$Candidate'
    $pattern = [regex]::new($anchor)
    if ($pattern.Matches($source).Count -ne 1) { throw 'Could not find the deployment interruption point.' }
    $fault = Join-Path $fixture.FullName 'interrupt.ps1'
    $interrupted = $pattern.Replace($source, { param($match)
        $match.Value.Replace('Start-ManagedService', 'Stop-Process -Id $PID -Force')
    }, 1)
    [IO.File]::WriteAllText($fault, $interrupted)
    $arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Action ActivatePolicy -SettingsDirectory "{1}"' -f $fault,$native.FullName
    if ([version](Get-Item -LiteralPath $control).VersionInfo.ProductVersion -ge [version]'1.1') {
        $arguments += ' -Restart'
    }
    $process = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $arguments -WindowStyle Hidden -PassThru
    try {
        if (!$process.WaitForExit(90000)) {
            $process.Kill()
            throw 'Interrupted deployment did not stop.'
        }
    } finally { $process.Dispose() }
    & $manager Recover -Json | ConvertFrom-Json
}

if (Read-Service) { throw 'Use a fresh test VM.' }
$previousPolicy = @{}
if ((Get-AuthenticodeSignature -LiteralPath (Join-Path $PreviousPackage 'goodbyedpi.exe')).Status -eq 'NotSigned') {
    $previousPolicy.AllowUnsigned = $true
}
$candidatePolicy = @{}
if ($AllowUnsignedCandidate) { $candidatePolicy.AllowUnsigned = $true }
$oldVersion = [version](Get-Item -LiteralPath (Join-Path $PreviousPackage 'goodbyedpi.exe')).VersionInfo.ProductVersion
$newVersion = [version](Get-Item -LiteralPath (Join-Path $CurrentPackage 'goodbyedpi.exe')).VersionInfo.ProductVersion

try {
    & $manager Install -PackageDirectory $PreviousPackage -SettingsDirectory $legacy.FullName -Profile local @previousPolicy
    $oldImage = (Read-Service).PathName
    $control = Join-Path $PreviousPackage 'goodbyedpi-control.exe'
    $old = Read-Status
    $oldProfile = if ($old.schema_version -in 2,3) {
        (Invoke-Control '--status --json-v1' | ConvertFrom-Json).engine.profile
    } else { $old.engine.profile }
    $control = Join-Path $CurrentPackage 'goodbyedpi-control.exe'
    if ($old.service_state -cne 'running' -or $oldProfile -cne 'local') {
        throw ('Legacy baseline did not start with the requested profile. ' + ($old | ConvertTo-Json -Compress -Depth 6))
    }
    if ($AllowUnsignedCandidate) {
        Confirm-Rejected { & $manager PreviewUpdate -PackageDirectory $CurrentPackage } 'Unsigned development package'
    }
    $review = & $manager PreviewUpdate -PackageDirectory $CurrentPackage -Json @candidatePolicy | ConvertFrom-Json
    if ($review.SchemaVersion -ne 2 -or $review.Policy.imported_profile -cne 'local' -or
        !$review.Policy.base_settings.rewrite_host_name -or $review.Policy.base_settings.include_count -ne 1 -or
        (Read-Service).PathName -cne $oldImage) {
        throw 'Migration preview did not preserve the legacy effective settings.'
    }
    if ($newVersion -ge [version]'1.4') {
        $update = & $manager Update -PackageDirectory $CurrentPackage -ExpectedReview $review.ReviewToken -Json @candidatePolicy |
            ConvertFrom-Json
    } else {
        & $manager Update -PackageDirectory $CurrentPackage -ExpectedReview $review.ReviewToken @candidatePolicy
    }
    $migrated = Read-Status
    if ($newVersion -ge [version]'1.4' -and ($update.Action -cne 'Update' -or
        $update.Result -cne 'applied' -or $update.Code -cne 'ok' -or $update.LiveActivation -or
        $update.RequestedGeneration -cne $migrated.engine.policy_generation -or
        $update.AppliedGeneration -cne $migrated.engine.policy_generation)) {
        throw 'Update did not return a receipt for the running generation.'
    }
    if ($newVersion -ge [version]'2.8') { $CompletedChecks.Add('reviewed_update') }
    $first = Read-Report
    $v3Image = (Read-Service).PathName
    if ($migrated.schema_version -ne 3 -or $migrated.engine.phase -cne 'ready' -or !$migrated.engine.process_identity_verified -or
        $migrated.engine.policy_rule_count -ne 1 -or $v3Image -cnotlike '* --managed-service-v3' -or
        $first.engine.policy_generation -cne $migrated.engine.policy_generation -or
        !$first.engine.effective_settings.rewrite_host_name -or $first.engine.effective_settings.include_count -ne 1) {
        throw 'Migrated policy did not preserve the live effective settings.'
    }
    $legacyView = Invoke-Control '--status --json-v1' | ConvertFrom-Json
    if ($legacyView.schema_version -ne 1 -or $legacyView.engine.profile -cne 'local') {
        throw 'The explicit legacy projection did not report the imported profile.'
    }
    Write-Output 'Legacy migration and live schema-v2 compatibility report passed.'
    Confirm-Loopback $migrated.engine.policy_generation

    $next = & $manager PreviewPolicy -SettingsDirectory $native.FullName -Json | ConvertFrom-Json
    $generation = $migrated.engine.policy_generation
    if ($next.ActiveGeneration -cne $generation -or @($next.Policy.rules).Count -ne 2 -or
        (Read-Status).engine.policy_generation -cne $generation) {
        throw 'Policy preview staged an unexpected configuration.'
    }
    Add-Content -LiteralPath (Join-Path $native.FullName 'names.txt') 'new.example.test'
    Confirm-Rejected {
        & $manager ActivatePolicy -SettingsDirectory $native.FullName -ExpectedReview $next.ReviewToken
    } 'reviewed change no longer matches'
    Confirm-Rejected {
        & $manager ActivatePolicy -SettingsDirectory $native.FullName -ExpectedGeneration ([string]([uint64]$generation + 99))
    } 'policy generation changed'
    $next = & $manager PreviewPolicy -SettingsDirectory $native.FullName -ExpectedGeneration $generation -Json | ConvertFrom-Json
    & $manager ActivatePolicy -SettingsDirectory $native.FullName -ExpectedGeneration $generation -ExpectedReview $next.ReviewToken
    $active = Read-Status
    $current = Read-Report
    if ($active.engine.policy_rule_count -ne 2 -or $active.engine.policy_generation -eq $generation -or
        $active.configured_deployment.build_id -cne $migrated.configured_deployment.build_id -or
        $active.configured_deployment.policy_id -ceq $migrated.configured_deployment.policy_id -or
        (Read-Service).PathName -cne $v3Image -or !$current.engine.effective_settings.observe_tls) {
        throw 'Policy-only activation did not keep the build and acknowledge the new policy.'
    }
    Confirm-StandardAccess $active
    if (Invoke-Control '--status --json-v1' 50) { throw 'A native policy set exported a misleading legacy projection.' }
    $interrupted = Interrupt-Deployment
    if ($interrupted.Recovery -cne 'restored' -or
        (Read-Status).engine.policy_generation -cne $active.engine.policy_generation) {
        throw 'Interrupted policy activation was not recovered.'
    }
    Write-Output 'Review tokens, generation checks, independent policy activation and interrupted recovery passed.'

    & $manager Rollback
    $reverted = Read-Status
    if ($reverted.configured_deployment.policy_id -cne $migrated.configured_deployment.policy_id -or
        [uint64]$reverted.engine.policy_generation -le [uint64]$active.engine.policy_generation) {
        throw 'Policy rollback did not acknowledge the prior settings under a new generation.'
    }
    Confirm-Loopback $reverted.engine.policy_generation

    # A fresh migration keeps the old registration as its immediate predecessor.
    & $manager Uninstall
    & $manager Install -PackageDirectory $PreviousPackage -SettingsDirectory $legacy.FullName -Profile local @previousPolicy
    $oldImage = (Read-Service).PathName
    Stop-Service -Name GoodbyeDPI
    & $manager Update -PackageDirectory $CurrentPackage @candidatePolicy
    if ((Read-Service).State -cne 'Stopped' -or (Read-Status).schema_version -ne 3) {
        throw 'Migration changed a stopped service into a running service.'
    }
    & $manager Rollback
    if ((Read-Service).State -cne 'Stopped' -or (Read-Service).PathName -cne $oldImage) {
        throw 'Downgrade did not restore the exact legacy registration and stopped state.'
    }
    & $manager Uninstall
    & $manager Install -PackageDirectory $CurrentPackage -Profile keep-http3 @candidatePolicy
    $fresh = Read-Report
    if ($fresh.engine.effective_settings.quic_block -or (Read-Status).engine.phase -cne 'ready') {
        throw 'Fresh v3 installation did not load its selected preset.'
    }
    Write-Output 'Policy rollback, downgrade of a stopped service and fresh v3 installation passed.'

    if ($newVersion.Major -ge 2 -and $oldVersion.Major -eq 1) {
        & $manager Uninstall
        & $manager Install -PackageDirectory $PreviousPackage -SettingsDirectory $native.FullName @previousPolicy
        $priorImage = (Read-Service).PathName
        $priorControl = Join-Path $PreviousPackage 'goodbyedpi-control.exe'
        $prior = & $priorControl --status --json | ConvertFrom-Json
        $migration = & $manager PreviewUpdate -PackageDirectory $CurrentPackage -Json @candidatePolicy | ConvertFrom-Json
        if (!$migration.PolicyMigration -or !$migration.RestartRequired -or $migration.LiveActivation -or
            $migration.Policy.activation -cne 'next-evaluation' -or $migration.Policy.rules.Count -ne 2) {
            throw 'Native migration did not disclose the activation change.'
        }
        & $manager Update -PackageDirectory $CurrentPackage -ExpectedReview $migration.ReviewToken @candidatePolicy
        $upgraded = Read-Status
        if ($upgraded.schema_version -ne 3 -or !$upgraded.policy.active_generation -or
            $upgraded.policy.active_generation -cne $upgraded.policy.configured_generation -or
            $upgraded.configured_deployment.policy_id -ceq $prior.configured_deployment.policy_id) {
            throw 'Native migration did not activate a distinct v3 policy.'
        }
        & $manager Rollback
        $restored = & $priorControl --status --json | ConvertFrom-Json
        if ($restored.schema_version -ne 2 -or $restored.engine.phase -cne 'ready' -or
            $restored.configured_deployment.policy_id -cne $prior.configured_deployment.policy_id -or
            (Read-Service).PathName -cne $priorImage) { throw 'Native policy downgrade failed.' }
    }
    if ($newVersion -ge [version]'1.4' -and $oldVersion -ge [version]'1.1' -and $oldVersion -lt [version]'1.4') {
        & $manager Uninstall
        & $manager Install -PackageDirectory $PreviousPackage -SettingsDirectory $native.FullName @previousPolicy
        $control = Join-Path $PreviousPackage 'goodbyedpi-control.exe'
        $previous = Read-Status
        $legacyReview = & $manager PreviewPolicy -SettingsDirectory $native.FullName -Json | ConvertFrom-Json
        if ($legacyReview.LiveActivation -or !$legacyReview.RestartRequired -or !$legacyReview.Policy.reload_contract -or
            $legacyReview.Policy.reload_contract.PSObject.Properties['comparison_key']) {
            throw 'The manager did not require a restart with the installed older engine.'
        }
        $guard = @{ ExpectedGeneration = $legacyReview.ActiveGeneration; ExpectedReview = $legacyReview.ReviewToken }
        $legacyResult = & $manager ActivatePolicy -SettingsDirectory $native.FullName -Json @guard | ConvertFrom-Json
        $legacyApplied = Read-Status
        if ($legacyResult.Code -cne 'ok' -or $legacyResult.Result -cne 'applied' -or $legacyResult.LiveActivation -or
            $legacyResult.AppliedGeneration -cne $legacyApplied.engine.policy_generation -or
            $legacyApplied.engine.run_id -ceq $previous.engine.run_id -or
            [uint64]$legacyApplied.engine.policy_generation -le [uint64]$previous.engine.policy_generation) {
            throw 'The new manager could not apply policy by restarting the older engine.'
        }
        Write-Output 'An older engine without the comparison key applied policy after restarting.'
    }
} finally {
    if (Read-Service) { & $manager Uninstall }
}
