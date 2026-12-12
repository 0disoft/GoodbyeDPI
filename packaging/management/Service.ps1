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
        Catalog = Join-Path $directory 'profiles.txt'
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
    $paths.Name = $match.Groups[3].Value
    return $paths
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
                $key.DeleteValue('TlsObservationV1', $false)
                $key.DeleteValue('ServiceCompatibilityV1', $false)
                $key.DeleteValue('ManagedStatusV3', $false)
                $key.DeleteValue('PolicyActivationReportV2', $false)
                $key.DeleteValue('PolicyActivationResultV2', $false)
                $key.DeleteValue('ManagedStatusV2', $false)
                $key.DeleteValue('PolicyActivationResultV1', $false)
                $key.DeleteValue('PolicyActivationReportV1', $false)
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
    & ([IO.Path]::Combine([Environment]::SystemDirectory, 'sc.exe')) delete $serviceName | Out-Null
    if ($LASTEXITCODE) { throw 'Could not remove the managed service.' }
    Clear-Diagnostics
}
