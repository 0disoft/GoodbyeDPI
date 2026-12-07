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

function Read-Service { Get-CimInstance -ClassName Win32_Service -Filter "Name = 'GoodbyeDPI'" }
function Get-InstalledFile([string] $Leaf) {
    $image = (Read-Service).PathName
    if ($image -notmatch '^"([^"]+)"') { throw "Unexpected service image path $image" }
    Join-Path (Split-Path -Parent $Matches[1]) $Leaf
}

function Invoke-Control([string] $Option, [int] $Expected = 0) {
    $launch = New-Object Diagnostics.ProcessStartInfo
    $launch.FileName = $control
    $launch.Arguments = $Option
    $launch.UseShellExecute = $false
    $launch.CreateNoWindow = $true
    $launch.RedirectStandardOutput = $true
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $launch
    try {
        if (!$process.Start()) { throw "Could not launch Control $Option." }
        $output = $process.StandardOutput.ReadToEndAsync()
        if (!$process.WaitForExit(45000)) { $process.Kill(); throw "Control $Option timed out." }
        if ($process.ExitCode -ne $Expected) { throw "Control $Option exited $($process.ExitCode), expected $Expected." }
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
param([string] $Control,[string] $Config,[string] $Output)
$ErrorActionPreference = 'Stop'
$read = Start-Process -FilePath $Control -ArgumentList '--status' -RedirectStandardOutput "$Output\status.txt" -PassThru -Wait
if ($read.ExitCode -ne 0) { exit 20 }
$stop = Start-Process -FilePath $Control -ArgumentList '--stop' -RedirectStandardError "$Output\stop.txt" -PassThru -Wait
if ($stop.ExitCode -ne 5) { exit 21 }
try { $handle = [IO.File]::Open($Config, 'Open', 'Write'); $handle.Dispose(); exit 22 }
catch [System.UnauthorizedAccessException] {}
exit 0
'@ | Set-Content -LiteralPath $test -Encoding ASCII
        $app = Get-InstalledFile 'goodbyedpi-control.exe'
        $config = Get-InstalledFile 'settings\profiles.ini'
        $launch = New-Object Diagnostics.ProcessStartInfo
        $launch.FileName = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
        $launch.Arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Control "{1}" -Config "{2}" -Output "{3}"' -f $test,$app,$config,$standard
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
        if ((Get-Content (Join-Path $standard 'status.txt') -Raw) -notmatch "Profile: $ExpectedProfile") {
            throw 'The standard user could not read engine diagnostics.'
        }
        Write-Output 'Standard user could read status. Service stop and profile writes were denied.'
    } finally {
        Remove-LocalUser -Name $account
    }
}

if (Read-Service) { throw 'Use a fresh test VM.' }
$oldHash = (Get-FileHash -LiteralPath (Join-Path $PreviousPackage 'goodbyedpi.exe')).Hash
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
    $oldImage = (Read-Service).PathName
    $invalid = $false
    try { & $manager Update -PackageDirectory $CurrentPackage -SettingsDirectory $after -Profile missing }
    catch {
        if ($_.Exception.Message -notmatch 'failed --check-config') { throw }
        $invalid = $true
    }
    if (!$invalid -or (Read-Service).PathName -ne $oldImage -or (Read-Service).State -ne 'Running') {
        throw 'Failed validation changed the running installation.'
    }
    & $manager Update -PackageDirectory $CurrentPackage -SettingsDirectory $after -Profile after
    $status = Invoke-Control '--status'
    if ($status -notmatch 'Service: running' -or $status -notmatch 'Engine: ready' -or
        $status -notmatch 'Profile: after' -or $status -notmatch 'Packets received: \d+') {
        throw "Incomplete status after update: $status"
    }
    if ((Get-Content (Get-InstalledFile 'settings\hosts.txt') -Raw).Trim() -ne 'after.example.test') {
        throw 'The updated settings were not loaded.'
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
    & $manager Rollback
    if ((Read-Service).State -ne 'Stopped' -or (Read-Service).PathName -ne $oldImage -or
        (Get-FileHash (Get-InstalledFile 'goodbyedpi.exe')).Hash -ne $oldHash -or
        (Get-Content (Get-InstalledFile 'settings\hosts.txt') -Raw).Trim() -ne 'before.example.test') {
        throw 'Rollback did not restore the baseline binary, settings and stopped state.'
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
    Write-Output 'Installation, update, failed validation, rollback and uninstall passed.'
} finally {
    if (Read-Service) { & $manager Uninstall }
}
