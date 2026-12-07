# Run against an extracted distribution in a disposable, elevated Windows VM.
param(
    [Parameter(Mandatory)]
    [string] $Executable
)

$ErrorActionPreference = 'Stop'
$serviceName = 'GoodbyeDPI'
$application = (Resolve-Path -LiteralPath $Executable).Path
function Wait-ServiceState([System.ServiceProcess.ServiceControllerStatus] $Expected) {
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    do {
        $status = (Get-Service -Name $serviceName).Status
        if ($status -eq $Expected) { return }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Expected service state $Expected but found $status."
}

if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
    throw 'A GoodbyeDPI service already exists. Use a fresh test VM.'
}

$filterCheck = Start-Process -FilePath $application -ArgumentList '--debug-exit --port 65534' -WorkingDirectory (Split-Path -Parent $application) -WindowStyle Hidden -PassThru
if (!$filterCheck.WaitForExit(20000)) {
    Stop-Process -Id $filterCheck.Id -Force
    throw 'The packaged executable did not exit after checking the driver.'
}
if ($filterCheck.ExitCode -ne 0) {
    throw "The packaged filter check failed with exit code $($filterCheck.ExitCode)."
}
Write-Output 'The packaged executable opened and closed the driver successfully.'

New-Service -Name $serviceName -StartupType Manual -BinaryPathName ('"{0}" --port 65534' -f $application) | Out-Null
try {
    foreach ($cycle in 1..2) {
        Start-Service -Name $serviceName
        Wait-ServiceState Running
        Stop-Service -Name $serviceName
        Wait-ServiceState Stopped
        Write-Output "Service start and stop cycle $cycle passed."
    }
}
finally {
    try {
        if ((Get-Service -Name $serviceName).Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            Stop-Service -Name $serviceName
            Wait-ServiceState Stopped
        }
    }
    finally {
        & sc.exe delete $serviceName
        if ($LASTEXITCODE -ne 0) {
            throw "Unable to remove the test service (sc.exe exit $LASTEXITCODE)."
        }
    }
}
