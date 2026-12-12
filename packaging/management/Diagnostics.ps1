# Never create files, recover changes, start a service or execute the installed engine here.
function Get-InstallationDiagnosis {
    $report = [pscustomobject]@{
        SchemaVersion = 1; State = 'unknown'; ServiceState = 'unknown'; Version = $null
        Architecture = $null; Generation = $null; Files = @(); NextAction = $null; Detail = $null
    }
    $reader = $null
    try {
        $exists = Test-Path -LiteralPath $root
        if ($exists) {
            Assert-Directory $root
            Assert-ProtectedRoot $root
            $path = Join-Path $root 'manage.lock'
            if (Test-Path -LiteralPath $path) {
                Assert-RegularFile (Get-Item -LiteralPath $path -Force)
                try { $reader = [IO.File]::Open($path,'Open','Read','Read') }
                catch [IO.IOException] {
                    if (($_.Exception.HResult -band 65535) -notin 32,33) { throw }
                    $report.State = 'busy'
                    $report.Detail = 'Another management operation holds the installation lock.'
                    $report.NextAction = 'Diagnose'
                    return $report
                }
            }
        }
        $service = Get-ManagedService
        $report.ServiceState = if ($service) { $service.State } else { 'absent' }
        if ($exists -and (Test-Path -LiteralPath $journal)) {
            $report.State = 'recovery_pending'
            $report.NextAction = 'Recover'
            return $report
        }
        $active = Get-ActivationValue 'ActiveDeploymentV3'
        if (!$active) {
            if (!$service -and !(Get-ActivationValue 'ActiveDeploymentV2')) {
                $report.State = 'not_installed'
                $report.NextAction = 'Install'
            } else {
                $report.State = 'unmanaged_or_legacy'
                $report.Detail = 'No managed v3 activation matches this installation.'
            }
            return $report
        }
        if (!$exists) { throw 'Activation record exists without an installation directory.' }
        foreach ($directory in $revisions,$policies,$history) { Assert-Directory $directory }
        $plan = Get-RepairPlan $service
        $report.Generation = [Convert]::ToUInt64($plan.Deployment.Generation,16).ToString()
        $report.Version = $plan.Version
        $report.Architecture = $plan.Architecture
        $report.Files = @(foreach ($name in $plan.Files.Keys) {
            $reason = if ($plan.Files[$name] -eq 'missing') { 'missing' } else { 'checksum_mismatch' }
            [pscustomobject]@{ Name = $name; Reason = $reason }
        })
        if ($plan.RegisterService -or $report.Files.Count) {
            $report.State = if ($plan.RegisterService) { 'registration_missing' } else { 'damaged' }
            $report.NextAction = 'PreviewRepair'
        } else {
            $report.State = if ($service.State -eq 'Stopped') { 'stopped' } else { 'running' }
            $report.Detail = 'Manifest files and service registration match. Network connectivity was not tested.'
        }
    } catch {
        $report.State = if ($_.Exception.Data['GoodbyeDPICode'] -eq 'trial_pending') { 'trial_pending' } else { 'inspection_failed' }
        $report.Detail = $_.Exception.Message
    } finally {
        if ($reader) { $reader.Dispose() }
    }
    $report
}

function Show-InstallationDiagnosis($Report, [string] $Manager) {
    Add-Type -AssemblyName System.Windows.Forms
    $lines = @("Installation: $($Report.State)", "Service: $($Report.ServiceState)")
    if ($Report.Version) { $lines += "$($Report.Version) ($($Report.Architecture)) - generation $($Report.Generation)" }
    foreach ($item in $Report.Files) { $lines += "$($item.Name) - $($item.Reason)" }
    if ($Report.Detail) { $lines += $Report.Detail }
    if ($Report.NextAction -eq 'PreviewRepair') {
        $lines += 'Review the repair plan now?'
        if ([Windows.Forms.MessageBox]::Show(($lines -join [Environment]::NewLine),'Installation diagnostics',
                'YesNo','Question','Button2') -eq 'Yes') { Show-RepairDialog $Manager }
    } else {
        if ($Report.NextAction) { $lines += "Next action: $($Report.NextAction)" }
        [void][Windows.Forms.MessageBox]::Show(($lines -join [Environment]::NewLine),'Installation diagnostics')
    }
}
