#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string] $CurrentPackage,
    [switch] $AllowUnsignedCandidate
)

$ErrorActionPreference = 'Stop'
$manager = Join-Path $CurrentPackage 'manage.ps1'
$control = Join-Path $CurrentPackage 'goodbyedpi-control.exe'
$fixture = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ('gdpi-live-reload-' + [Guid]::NewGuid().ToString('N')))
$before = New-Item -ItemType Directory -Path (Join-Path $fixture.FullName 'before')
$after = New-Item -ItemType Directory -Path (Join-Path $fixture.FullName 'after')
$cold = New-Item -ItemType Directory -Path (Join-Path $fixture.FullName 'cold')
$reject = New-Item -ItemType Directory -Path (Join-Path $fixture.FullName 'rejected')
foreach ($entry in @(@($before,'keep-http3','http-host-case'),@($after,'keep-http3','pass'),@($cold,'default','pass'))) {
    @('version = 2', "preset = $($entry[1])", 'unmatched = pass', '[policy fixture]', 'priority = 1',
      'protocol = http', "mode = $($entry[2])", 'include = hosts.txt') |
        Set-Content -LiteralPath (Join-Path $entry[0].FullName 'policy.ini') -Encoding ASCII
    'example.test' | Set-Content -LiteralPath (Join-Path $entry[0].FullName 'hosts.txt') -Encoding ASCII
}
Copy-Item -LiteralPath (Join-Path $after.FullName 'policy.ini'),(Join-Path $after.FullName 'hosts.txt') -Destination $reject.FullName

function Read-Service {
    Get-CimInstance -ClassName Win32_Service -Filter "Name = 'GoodbyeDPI'"
}

function Start-Control([string] $Arguments) {
    $info = [Diagnostics.ProcessStartInfo]::new($control, $Arguments)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    [Diagnostics.Process]::Start($info)
}

function Read-Status {
    $process = Start-Control '--status --json'
    try {
        $text = $process.StandardOutput.ReadToEndAsync()
        if (!$process.WaitForExit(10000)) { $process.Kill(); throw 'Status timed out.' }
        if ($process.ExitCode) { throw "Status failed: $($process.ExitCode)." }
        $text.GetAwaiter().GetResult() | ConvertFrom-Json
    } finally { $process.Dispose() }
}

function Assert-SameProcess($Previous, $Current) {
    if ($Current.service_state -cne 'running' -or $Previous.service_pid -ne $Current.service_pid -or
        $Previous.engine.run_id -cne $Current.engine.run_id) {
        throw 'The managed service process changed during a live policy change.'
    }
}

function Start-PausedActivation($Review) {
    $script = Join-Path $fixture.FullName 'paused.ps1'
    $source = Get-Content -LiteralPath $manager -Raw
    $point = [regex]'if \(\$Live\) \{\s+Set-ActivationValue ''ActiveDeploymentV2'' \$value'
    if ($point.Matches($source).Count -ne 1) { throw 'Missing live activation point.' }
    $pause = @'
if ($Live) {
            [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'ready'), '')
            $until = [DateTime]::UtcNow.AddSeconds(30)
            while (![IO.File]::Exists((Join-Path $PSScriptRoot 'resume'))) {
                if ([DateTime]::UtcNow -ge $until) { throw 'Probe handshake timed out.' }
                Start-Sleep -Milliseconds 20
            }
            Set-ActivationValue 'ActiveDeploymentV2' $value
'@
    [IO.File]::WriteAllText($script, $point.Replace($source, { $pause }, 1))
    $arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Action ActivatePolicy -SettingsDirectory "{1}" -ExpectedGeneration {2} -ExpectedReview {3}' -f
        $script,$after.FullName,$Review.ActiveGeneration,$Review.ReviewToken
    Start-Process (Join-Path $PSHOME 'powershell.exe') -ArgumentList $arguments -PassThru -WindowStyle Hidden `
        -RedirectStandardError (Join-Path $fixture.FullName 'activation.err')
}

function Interrupt-LiveChange {
    $fault = Join-Path $fixture.FullName 'interrupted.ps1'
    $source = Get-Content -LiteralPath $manager -Raw
    $line = 'Wait-DeploymentReady $Candidate $current.ProcessId'
    if ([regex]::Matches($source, [regex]::Escape($line)).Count -ne 1) { throw 'Missing live fault point.' }
    [IO.File]::WriteAllText($fault, $source.Replace($line, $line + [Environment]::NewLine + '            Stop-Process -Id $PID -Force'))
    $args = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Action ActivatePolicy -SettingsDirectory "{1}"' -f $fault,$after.FullName
    $worker = Start-Process (Join-Path $PSHOME 'powershell.exe') -ArgumentList $args -PassThru -WindowStyle Hidden
    try {
        if (!$worker.WaitForExit(90000)) { $worker.Kill(); throw 'Interrupted activation timed out.' }
        if ($worker.ExitCode -eq 0) { throw 'The interruption did not terminate the manager.' }
    } finally { $worker.Dispose() }
}

function Assert-ActivationRejected([string] $Kind, [string] $InvalidPolicy) {
    $old = Read-Status
    $fault = Join-Path $fixture.FullName "$Kind.ps1"
    $source = Get-Content -LiteralPath $manager -Raw
    $point = [regex]'if \(\$Live\) \{\s+Set-ActivationValue ''ActiveDeploymentV2'' \$value'
    if ($point.Matches($source).Count -ne 1) { throw 'Missing activation rejection test point.' }
    $replacement = @'
if ($Live) {
            [IO.File]::Copy((Join-Path $PSScriptRoot 'invalid-policy.ini'),
                (Join-Path (Get-PolicyDirectory $Candidate.PolicyId) 'policy.ini'), $true)
            Set-ActivationValue 'ActiveDeploymentV2' $value
'@
    Set-Content -LiteralPath (Join-Path $fixture.FullName 'invalid-policy.ini') -Value $InvalidPolicy -Encoding Ascii
    [IO.File]::WriteAllText($fault, $point.Replace($source, { $replacement }, 1))
    $message = $null
    try {
        & $fault ActivatePolicy -SettingsDirectory $reject.FullName
    } catch { $message = $_.Exception.Message }
    if (!$message -or !$message.Contains("($Kind)")) {
        throw "The manager did not report the engine's rejection ($Kind). Result was [$message]."
    }
    $restored = Read-Status
    Assert-SameProcess $old $restored
    if ($restored.configured_deployment.policy_id -cne $old.configured_deployment.policy_id -or
        [uint64]$restored.engine.policy_generation -le [uint64]$old.engine.policy_generation -or
        $restored.policy_activation.result -ceq $Kind) {
        throw 'A rejection did not restore the previous policy or left a stale result.'
    }
    Write-Output "The engine reported $Kind and the manager recovered in place."
}

if (Read-Service) { throw 'Use a disposable Windows VM without an installed GoodbyeDPI service.' }
$install = @{}
if ($AllowUnsignedCandidate) { $install.AllowUnsigned = $true }
try {
    & $manager Install -PackageDirectory $CurrentPackage -SettingsDirectory $before.FullName @install
    $baseline = Read-Status
    $review = & $manager PreviewPolicy -SettingsDirectory $after.FullName -Json | ConvertFrom-Json
    $restart = & $manager PreviewPolicy -SettingsDirectory $after.FullName -Restart -Json | ConvertFrom-Json
    if (!$review.LiveActivation -or $review.RestartRequired -or $review.ReviewToken -ceq $restart.ReviewToken -or
        !$restart.RestartRequired -or $restart.LiveActivation) {
        throw 'The policy preview did not distinguish live and restart activation.'
    }

    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $probe = $null
    $peer = $null
    $activation = $null
    try {
        $activation = Start-PausedActivation $review
        $deadline = [DateTime]::UtcNow.AddSeconds(90)
        while (!(Test-Path -LiteralPath (Join-Path $fixture.FullName 'ready'))) {
            if ($activation.HasExited) { throw (Get-Content -Raw -LiteralPath (Join-Path $fixture.FullName 'activation.err')) }
            if ([DateTime]::UtcNow -ge $deadline) { throw 'Policy activation did not reach the live switch.' }
            Start-Sleep -Milliseconds 50
        }
        $listener.Start()
        $address = $listener.LocalEndpoint.ToString()
        $waiting = $listener.AcceptTcpClientAsync()
        $probe = Start-Control "--probe http://$address/ --json"
        $text = $probe.StandardOutput.ReadToEndAsync()
        if (!$waiting.Wait(10000)) { throw 'The controlled probe did not connect.' }
        $peer = $waiting.GetAwaiter().GetResult()
        [IO.File]::WriteAllText((Join-Path $fixture.FullName 'resume'), '')
        if (!$activation.WaitForExit(15000) -or $activation.ExitCode) {
            throw ('Live activation failed. ' + (Get-Content -Raw -LiteralPath (Join-Path $fixture.FullName 'activation.err')))
        }
        $bytes = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 204 No Content" + [char]13 + [char]10 + "Connection: close" + [char]13 + [char]10 + [char]13 + [char]10)
        $peer.GetStream().Write($bytes, 0, $bytes.Length)
        if (!$probe.WaitForExit(15000)) { $probe.Kill(); throw 'The controlled probe did not return.' }
        $diagnosis = $text.GetAwaiter().GetResult() | ConvertFrom-Json
        if ($probe.ExitCode -or $diagnosis.http_status -ne 204 -or $diagnosis.schema_version -ne 2 -or $diagnosis.context_stable -or
            $diagnosis.before.applied_generation -cne $baseline.engine.policy_generation -or
            $diagnosis.before.pid -ne $diagnosis.after.pid) { throw 'The probe missed the in-process policy transition.' }
    } finally {
        if ($activation) {
            if (!$activation.HasExited) { $activation.Kill() }
            $activation.Dispose()
        }
        if ($peer) { $peer.Dispose() }
        if ($probe) { $probe.Dispose() }
        $listener.Stop()
    }

    $applied = Read-Status
    Assert-SameProcess $baseline $applied
    if ([uint64]$applied.engine.policy_generation -le [uint64]$baseline.engine.policy_generation -or
        $diagnosis.after.applied_generation -cne $applied.engine.policy_generation) {
        throw 'The live policy generation did not advance.'
    }
    & $manager Rollback
    $rolledBack = Read-Status
    Assert-SameProcess $baseline $rolledBack
    if ($rolledBack.configured_deployment.policy_id -cne $baseline.configured_deployment.policy_id -or
        [uint64]$rolledBack.engine.policy_generation -le [uint64]$applied.engine.policy_generation) {
        throw 'Live rollback did not restore the previous policy under a fresh generation.'
    }
    Write-Output 'Live apply, same-process probe transition and rollback passed.'

    Interrupt-LiveChange
    $interrupted = Read-Status
    Assert-SameProcess $baseline $interrupted
    if ($interrupted.configured_deployment.policy_id -ceq $baseline.configured_deployment.policy_id -or
        [uint64]$interrupted.engine.policy_generation -le [uint64]$rolledBack.engine.policy_generation) {
        throw 'The interruption must occur after candidate acknowledgment and before commit.'
    }
    $result = & $manager Recover -Json | ConvertFrom-Json
    $recovered = Read-Status
    Assert-SameProcess $baseline $recovered
    if ($result.Recovery -cne 'restored' -or $recovered.configured_deployment.policy_id -cne $baseline.configured_deployment.policy_id -or
        [uint64]$recovered.engine.policy_generation -le [uint64]$interrupted.engine.policy_generation) {
        throw 'Interrupted activation did not restore the previous policy without restarting.'
    }
    & $manager Rollback
    $history = Read-Status
    Assert-SameProcess $baseline $history
    if ($history.configured_deployment.policy_id -cne $applied.configured_deployment.policy_id) {
        throw 'Recovered history did not preserve the previous committed rollback target.'
    }
    Write-Output 'Interrupted live activation and compensation history passed.'

    if ([version](Get-Item -LiteralPath $control).VersionInfo.ProductVersion -ge [version]'1.3') {
        Assert-ActivationRejected 'policy_load_failed' 'version = invalid'
        Assert-ActivationRejected 'restart_required' (@('version = 2','preset = default','unmatched = pass') -join [Environment]::NewLine)
    }

    $review = & $manager PreviewPolicy -SettingsDirectory $cold.FullName -Json | ConvertFrom-Json
    if (!$review.RestartRequired -or $review.LiveActivation) { throw 'A global change must use the restart path.' }
    & $manager ActivatePolicy -SettingsDirectory $cold.FullName -ExpectedReview $review.ReviewToken
    if ((Read-Status).engine.run_id -ceq $baseline.engine.run_id) { throw 'The global change did not restart the service.' }

    Stop-Service -Name GoodbyeDPI
    $review = & $manager PreviewPolicy -SettingsDirectory $after.FullName -Json | ConvertFrom-Json
    if ($review.RestartRequired -or $review.LiveActivation) { throw 'A stopped service should stay stopped.' }
    & $manager ActivatePolicy -SettingsDirectory $after.FullName -ExpectedReview $review.ReviewToken
    if ((Read-Service).State -cne 'Stopped') { throw 'Policy activation started a stopped service.' }
    Start-Service -Name GoodbyeDPI
    $restarted = Read-Status
    if ($restarted.engine.policy_generation -cne $restarted.configured_deployment.generation) {
        throw 'The service did not load the committed policy after startup.'
    }
    Write-Output 'Global restart path, stopped-service activation and startup replay passed.'
} finally {
    if (Read-Service) { & $manager Uninstall }
}
