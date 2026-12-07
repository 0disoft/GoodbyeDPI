#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Install', 'Update', 'Rollback', 'Uninstall')]
    [string] $Action,
    [string] $PackageDirectory = $PSScriptRoot,
    [string] $SettingsDirectory,
    [ValidatePattern('^[a-zA-Z0-9_-]{1,63}$')]
    [string] $Profile
)

$ErrorActionPreference = 'Stop'
$serviceName = 'GoodbyeDPI'
$registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
$windows = $registry.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion')
try { $programFiles = $windows.GetValue('ProgramFilesDir') } finally { $windows.Dispose() }
if (!$programFiles -or !(Test-Path -LiteralPath $programFiles -PathType Container)) {
    throw 'Cannot locate the machine Program Files directory.'
}
$root = Join-Path $programFiles 'GoodbyeDPI'
$revisions = Join-Path $root 'revisions'

function Assert-Directory([string] $Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected an ordinary directory at $Path."
    }
}

function Protect-Root {
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach ($grant in @(@('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'),
                         @('S-1-5-32-545', 'ReadAndExecute'))) {
        $identity = [Security.Principal.SecurityIdentifier]::new($grant[0])
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $identity, $grant[1], 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $root -AclObject $acl
}

function Assert-ProtectedRoot([string] $Path) {
    $acl = Get-Acl -LiteralPath $Path
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    $trusted = @('S-1-5-18', 'S-1-5-32-544') # SYSTEM and Administrators
    if ($descriptor.Owner.Value -notin $trusted -or $null -eq $descriptor.DiscretionaryAcl) {
        throw "The installation directory must be owned and protected by administrators: $Path."
    }

    # Generic read and execute may occur in inherited access rules.
    $readOnly = [Security.AccessControl.FileSystemRights]::ReadAndExecute -bor
                [Security.AccessControl.FileSystemRights]::Synchronize -bor 0xa0000000
    foreach ($entry in $descriptor.DiscretionaryAcl) {
        if ($entry -isnot [Security.AccessControl.QualifiedAce] -or
            ($entry.AceQualifier -eq 'AccessAllowed' -and $entry.SecurityIdentifier.Value -notin $trusted -and
             ($entry.AccessMask -band (-bnot $readOnly)))) {
            throw "The installation directory grants unsafe access: $Path."
        }
    }
}

function Get-ManagedService {
    Get-CimInstance -ClassName Win32_Service -Filter "Name = '$serviceName'"
}

function Get-Paths([string] $Revision) {
    if ($Revision -notmatch '^[a-f0-9]{32}$') { throw 'Invalid revision identifier.' }
    $directory = Join-Path $revisions $Revision
    return @{
        Id = $Revision
        Directory = $directory
        Engine = Join-Path $directory 'goodbyedpi.exe'
        Settings = Join-Path $directory 'settings'
        Config = Join-Path $directory 'settings\profiles.ini'
        Parent = Join-Path $directory 'previous.txt'
        Profile = Join-Path $directory 'profile.txt'
    }
}

function Get-ImagePath($Paths, [string] $Name) {
    return ('"{0}" --config "{1}" --profile {2}' -f $Paths.Engine, $Paths.Config, $Name)
}

function Get-ActiveRevision($Service) {
    if (!$Service) { throw 'The managed GoodbyeDPI service is not installed.' }
    $match = [regex]::Match($Service.PathName, '^"([^"]+)" --config "([^"]+)" --profile ([a-zA-Z0-9_-]{1,63})$')
    if (!$match.Success) { throw 'The existing GoodbyeDPI service is managed separately.' }
    $id = Split-Path -Leaf (Split-Path -Parent $match.Groups[1].Value)
    $paths = Get-Paths $id
    if ($Service.PathName -ne (Get-ImagePath $paths $match.Groups[3].Value)) {
        throw 'The existing GoodbyeDPI service is managed separately.'
    }
    Assert-Directory $paths.Directory
    Assert-Directory $paths.Settings
    return $paths
}

function Copy-RegularFile($Source, [string] $Destination) {
    if ($Source.PSIsContainer -or ($Source.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected an ordinary file at $($Source.FullName)."
    }
    [IO.File]::Copy($Source.FullName, $Destination, $false)
}

function Test-Profile($Paths, [string] $Name) {
    Assert-Directory $Paths.Directory
    Assert-Directory $Paths.Settings
    foreach ($line in Get-Content -LiteralPath $Paths.Config) {
        if ($line -match '^\s*(include|exclude)\s*=\s*(.+?)\s*$') {
            $leaf = $Matches[2]
            if ($leaf -notmatch '^[a-zA-Z0-9_][a-zA-Z0-9_. -]*\.txt$' -or
                !(Test-Path -LiteralPath (Join-Path $Paths.Settings $leaf) -PathType Leaf)) {
                throw "A managed domain list must be a local .txt file in settings. Found '$leaf'."
            }
        }
    }
    $launch = New-Object Diagnostics.ProcessStartInfo
    $launch.FileName = $Paths.Engine
    $launch.Arguments = '--check-config --config "{0}" --profile {1}' -f $Paths.Config, $Name
    $launch.WorkingDirectory = $Paths.Directory
    $launch.UseShellExecute = $false
    $launch.CreateNoWindow = $true
    $launch.RedirectStandardOutput = $true
    $launch.RedirectStandardError = $true
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $launch
    try {
        if (!$process.Start()) { throw "Unable to validate profile '$Name'." }
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(45000)) {
            $process.Kill()
            throw "Profile '$Name' timed out during --check-config."
        }
        $output.GetAwaiter().GetResult() | Out-Null
        $detail = $errors.GetAwaiter().GetResult().Trim()
        if ($process.ExitCode -ne 0) {
            throw "Profile '$Name' failed --check-config (exit $($process.ExitCode)). $detail"
        }
    } finally {
        $process.Dispose()
    }
}

function Wait-ServiceState([string[]] $States) {
    $controller = Get-Service -Name $serviceName
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        do {
            $controller.Refresh()
            $state = [string] $controller.Status
            if ($state -in $States) { return $state }
            Start-Sleep -Milliseconds 250
        } while ($timer.Elapsed.TotalSeconds -lt 20)
        throw "Service $serviceName did not reach $($States -join ' or ') within 20 seconds (last state: $state)."
    } finally {
        $controller.Dispose()
    }
}

function Stop-ManagedService {
    $state = (Get-Service -Name $serviceName).Status
    if ($state -eq 'StartPending') { $state = Wait-ServiceState @('Running', 'Stopped', 'StopPending') }
    if ($state -eq 'Stopped') { return }
    if ($state -ne 'StopPending') { Stop-Service -Name $serviceName -NoWait }
    $null = Wait-ServiceState 'Stopped'
}

function Start-ManagedService {
    $state = (Get-Service -Name $serviceName).Status
    if ($state -eq 'StopPending') { $state = Wait-ServiceState @('Stopped', 'Running') }
    if ($state -eq 'Running') { return }
    if ($state -eq 'Stopped') {
        $controller = Get-Service -Name $serviceName
        try { $controller.Start() } finally { $controller.Dispose() }
    }
    $null = Wait-ServiceState 'Running'
}

function Clear-Diagnostics {
    try {
        $key = $registry.OpenSubKey('SOFTWARE\0disoft\GoodbyeDPI', $true)
        if ($key) {
            try {
                $key.DeleteValue('ServiceStatusV1', $false)
                $key.DeleteValue('ServiceStatusV2', $false)
            } finally {
                $key.Dispose()
            }
        }
    } catch {
        Write-Warning "Could not clear service diagnostics: $_"
    }
}

function Set-ImagePath([string] $ImagePath) {
    $result = Invoke-CimMethod -InputObject (Get-ManagedService) -MethodName Change -Arguments @{PathName = $ImagePath}
    if ($result.ReturnValue -ne 0) { throw "Unable to change service path (error $($result.ReturnValue))." }
}

function Remove-ManagedService {
    & sc.exe delete $serviceName | Out-Null
    if ($LASTEXITCODE) { throw 'Could not remove the managed service.' }
    Clear-Diagnostics
}

function Switch-Revision($Service, $Paths, [string] $Name) {
    Test-Profile $Paths $Name
    $image = Get-ImagePath $Paths $Name
    $running = (!$Service -or $Service.State -eq 'Running')
    if ($Service -and $Service.State -notin 'Running','Stopped') {
        throw "Wait for the service to finish transitioning from $($Service.State)."
    }
    $installAttempted = $false
    try {
        if ($Service) {
            Stop-ManagedService
            Clear-Diagnostics
            Set-ImagePath $image
        } else {
            Clear-Diagnostics
            $installAttempted = $true
            New-Service -Name $serviceName -BinaryPathName $image -StartupType Manual | Out-Null
        }
        if ($running) { Start-ManagedService }
    } catch {
        $failure = $_
        try {
            if ($Service -or $installAttempted) {
                # A failed SCM call may already have changed the service.
                $current = Get-ManagedService
                if (!$current) {
                    if ($Service) { throw 'The previous service registration could not be found.' }
                } elseif ($current.PathName -ne $image -and (!$Service -or $current.PathName -ne $Service.PathName)) {
                    throw 'The service image path changed outside this operation.'
                } elseif (!$Service) {
                    Stop-ManagedService
                    Remove-ManagedService
                } else {
                    if ($current.PathName -ne $Service.PathName) {
                        Stop-ManagedService
                        Set-ImagePath $Service.PathName
                        Clear-Diagnostics
                    }
                    if ($running) { Start-ManagedService }
                }
            }
        } catch {
            throw "Activation failed: $failure Recovery also failed: $_"
        }
        throw $failure
    }
    Write-Output "Active revision: $($Paths.Id)  Profile: $Name"
}

function New-Revision($Previous, [string] $Name) {
    $paths = Get-Paths ([Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $paths.Directory,$paths.Settings | Out-Null
    $required = @('goodbyedpi.exe','WinDivert.dll','WinDivert64.sys','LICENSE',
        'WinDivert-LICENSE.txt','THIRD_PARTY_NOTICES.txt','WinDivert-2.2.0-source.tar.gz')
    $optional = @('goodbyedpi-control.exe','WinDivert32.sys','README.md','start.cmd','manage.ps1')
    foreach ($file in $required + $optional) {
        $source = Get-Item -LiteralPath (Join-Path $PackageDirectory $file) -ErrorAction SilentlyContinue
        if ($source) { Copy-RegularFile $source (Join-Path $paths.Directory $file) }
        elseif ($file -in $required) { throw "The extracted package is missing $file." }
    }
    if ($SettingsDirectory) { $source = $SettingsDirectory }
    elseif ($Previous) { $source = $Previous.Settings }
    else { $source = $null }
    if ($source) {
        Assert-Directory $source
        foreach ($item in Get-ChildItem -LiteralPath $source -Force) {
            if ($item.Name -ne 'profiles.ini' -and $item.Name -notmatch '^[a-zA-Z0-9_][a-zA-Z0-9_. -]*\.txt$') {
                throw "Unsupported file in settings: $($item.Name)."
            }
            Copy-RegularFile $item (Join-Path $paths.Settings $item.Name)
        }
    } else {
        @('version = 1', '', '[profile default]', 'arg = -9') | Set-Content -LiteralPath $paths.Config -Encoding ASCII
    }
    Set-Content -LiteralPath $paths.Profile -Value $Name -Encoding ASCII
    if ($Previous) { Set-Content -LiteralPath $paths.Parent -Value $Previous.Id -Encoding ASCII }
    return $paths
}

if (!(Test-Path -LiteralPath $root)) {
    if ($Action -ne 'Install') { throw 'The managed GoodbyeDPI service is not installed.' }
    New-Item -ItemType Directory -Path $root | Out-Null
    Protect-Root
}
Assert-Directory $root
Assert-ProtectedRoot $root
if (!(Test-Path -LiteralPath $revisions)) { New-Item -ItemType Directory -Path $revisions | Out-Null }
Assert-Directory $revisions
$lock = [IO.File]::Open((Join-Path $root 'manage.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
try {
    $service = Get-ManagedService
    if ($Action -eq 'Install') {
        if ($service) { throw 'GoodbyeDPI already has a service. Use Update for a managed installation.' }
        if (!$Profile) { $Profile = 'default' }
        Switch-Revision $null (New-Revision $null $Profile) $Profile
    } else {
        $active = Get-ActiveRevision $service
        switch ($Action) {
            'Update' {
                if (!$Profile) { $Profile = (Get-Content -LiteralPath $active.Profile -Raw).Trim() }
                if ($Profile -notmatch '^[a-zA-Z0-9_-]{1,63}$') { throw 'Invalid stored profile name.' }
                Switch-Revision $service (New-Revision $active $Profile) $Profile
            }
            'Rollback' {
                if (!(Test-Path -LiteralPath $active.Parent)) { throw 'There is no previous revision to restore.' }
                $previous = Get-Paths (Get-Content -LiteralPath $active.Parent -Raw).Trim()
                $name = (Get-Content -LiteralPath $previous.Profile -Raw).Trim()
                if ($name -notmatch '^[a-zA-Z0-9_-]{1,63}$') { throw 'Invalid stored profile name.' }
                Switch-Revision $service $previous $name
            }
            'Uninstall' {
                Stop-ManagedService
                Remove-ManagedService
                Write-Output "Revisions and profiles remain in $root."
            }
        }
    }
} finally {
    $lock.Dispose()
    $registry.Dispose()
}
