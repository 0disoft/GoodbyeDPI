#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Install', 'PreviewUpdate', 'Update', 'PreviewProfile', 'SwitchProfile', 'PreviewPolicy', 'ActivatePolicy', 'ConfirmPolicy','ExtendPolicy', 'Recover', 'PreviewRollback', 'Rollback', 'Uninstall')]
    [string] $Action,
    [string] $PackageDirectory,
    [string] $SettingsDirectory,
    [ValidatePattern('^[a-zA-Z0-9_-]{1,63}$')]
    [string] $Profile,
    [ValidatePattern('^[a-f0-9]{32}$')]
    [string] $ExpectedRevision,
    [ValidatePattern('^[1-9][0-9]{0,19}$')]
    [string] $ExpectedGeneration,
    [ValidatePattern('^[1-9][0-9]{0,18}$')]
    [string] $ExpectedExpiryMs,
    [ValidatePattern('^[a-f0-9]{64}$')]
    [string] $ExpectedReview,
    [switch] $ReviewInDialog,
    [switch] $Restart,
    [switch] $WaitForConvergence,
    [ValidateRange(10,86400)]
    [int] $TemporarySeconds,
    [switch] $AllowUnsigned,
    [ValidatePattern('^[a-fA-F0-9]{40}$')]
    [string] $ExpectedPublisher,
    [switch] $Json
)

$ErrorActionPreference = 'Stop'
# Windows PowerShell can populate $PSScriptRoot after parameter binding with -File.
if (!$PSBoundParameters.ContainsKey('PackageDirectory')) { $PackageDirectory = $PSScriptRoot }
$serviceName = 'GoodbyeDPI'
$legacyFiles = @('goodbyedpi.exe','WinDivert.dll','WinDivert64.sys','LICENSE',
    'WinDivert-LICENSE.txt','THIRD_PARTY_NOTICES.txt','WinDivert-2.2.0-source.tar.gz')
$packageFiles = $legacyFiles + @('goodbyedpi-control.exe','README.md','start.cmd','manage.ps1')
$manifestName = 'package-manifest.json'
$sealName = 'package-integrity.psd1'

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

function Assert-RegularFile($Source) {
    if ($Source.PSIsContainer -or ($Source.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected an ordinary file at $($Source.FullName)."
    }
}

function Copy-RegularFile($Source, [string] $Destination) {
    Assert-RegularFile $Source
    [IO.File]::Copy($Source.FullName, $Destination, $false)
}

function Get-PeArchitecture([string] $Path) {
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($Path))
    try {
        if ($reader.BaseStream.Length -ge 64 -and $reader.ReadUInt16() -eq 0x5a4d) {
            $reader.BaseStream.Position = 60
            $pe = $reader.ReadInt32()
            if ($pe -ge 64 -and $pe -le $reader.BaseStream.Length - 6) {
                $reader.BaseStream.Position = $pe
                if ($reader.ReadUInt32() -eq 0x4550) {
                    switch ($reader.ReadUInt16()) {
                        0x14c { return 'x86' }
                        0x8664 { return 'x64' }
                    }
                }
            }
        }
        throw "Unexpected PE architecture in $Path."
    } finally {
        $reader.Dispose()
    }
}

function Test-ReleasePayload($Paths, [switch] $RequireManifest) {
    $file = Get-Item -LiteralPath $Paths.Engine
    Assert-RegularFile $file
    $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($file.FullName)
    $manifest = Get-Item -LiteralPath (Join-Path $Paths.Directory $manifestName) -ErrorAction SilentlyContinue
    if (!$manifest) {
        if ($RequireManifest -or [version]::new($version.FileMajorPart, $version.FileMinorPart) -ge [version]'0.9') {
            throw "The extracted package is missing $manifestName."
        }
        return
    }
    Assert-RegularFile $manifest
    $payload = Get-Content -LiteralPath $manifest.FullName -Raw | ConvertFrom-Json
    if ($payload.schema_version -ne 1 -or $payload.version -cnotmatch '^v\d+\.\d+\.\d+$' -or
        $payload.source_commit -cnotmatch '^[0-9a-f]{40}$' -or $payload.architecture -cnotin 'x64','x86' -or
        $payload.files -isnot [pscustomobject]) {
        throw "Invalid $manifestName."
    }
    $expected = $packageFiles
    if ($payload.architecture -eq 'x86') { $expected += 'WinDivert32.sys' }
    $entries = @($payload.files.PSObject.Properties)
    if ($entries.Count -ne $expected.Count -or @($entries | Where-Object { $_.Name -cnotin $expected }).Count) {
        throw "Unexpected file list in $manifestName."
    }

    $architectures = @{
        'goodbyedpi.exe' = $payload.architecture
        'goodbyedpi-control.exe' = $payload.architecture
        'WinDivert.dll' = $payload.architecture
        'WinDivert64.sys' = 'x64'
        'WinDivert32.sys' = 'x86'
    }
    $expectedVersion = $payload.version.Substring(1) + '.0'
    foreach ($name in $expected) {
        $item = Get-Item -LiteralPath (Join-Path $Paths.Directory $name)
        Assert-RegularFile $item
        $digest = $payload.files.PSObject.Properties[$name].Value
        if ($digest -cnotmatch '^[0-9a-f]{64}$' -or
            (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash -ne $digest) {
            throw "Package file checksum mismatch: $name."
        }
        if ($architectures.ContainsKey($name) -and (Get-PeArchitecture $item.FullName) -cne $architectures[$name]) {
            throw "Package file architecture mismatch: $name."
        }
        if ($name -in 'goodbyedpi.exe','goodbyedpi-control.exe') {
            $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($item.FullName)
            if ($info.FileVersion -cne $expectedVersion -or $info.ProductVersion -cne $expectedVersion) {
                throw "Package file version mismatch: $name."
            }
        }
    }
    if ($payload.architecture -eq 'x64' -and (Test-Path -LiteralPath (Join-Path $Paths.Directory 'WinDivert32.sys'))) {
        throw 'Unexpected WinDivert32.sys in an x64 package.'
    }
}

function Get-ReleasePublisher($Paths) {
    $publisher = $null
    $unsigned = $false
    foreach ($name in 'goodbyedpi.exe','goodbyedpi-control.exe','manage.ps1',$sealName) {
        $file = Get-Item -LiteralPath (Join-Path $Paths.Directory $name) -ErrorAction SilentlyContinue
        if (!$file) { $unsigned = $true; continue }
        Assert-RegularFile $file
        $signature = Get-AuthenticodeSignature -LiteralPath $file.FullName
        if ($signature.Status -eq 'NotSigned' -and $name -ne $sealName) {
            $unsigned = $true
            continue
        }
        $thumbprint = $signature.SignerCertificate.Thumbprint
        if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
            !$signature.TimeStamperCertificate -or $thumbprint -notmatch '^[a-fA-F0-9]{40}$') {
            throw "$name requires a valid embedded, timestamped Authenticode signature. Status: $($signature.Status)."
        }
        if ($publisher -and $publisher -ne $thumbprint) { throw 'The package files have different publishers.' }
        $publisher = $thumbprint
    }
    if ($publisher) {
        if ($unsigned) { throw 'The package is missing required publisher signatures.' }
        $seal = Join-Path $Paths.Directory $sealName
        $manifest = Join-Path $Paths.Directory $manifestName
        $digest = (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant()
        if ((Get-Content -LiteralPath $seal -TotalCount 1) -cne "# SHA256: $digest") {
            throw 'The signed package integrity file does not match the manifest.'
        }
    }
    return $publisher
}

function Test-PackagePublisher($Paths, [string] $ActivePublisher) {
    $publisher = Get-ReleasePublisher $Paths
    if (!$publisher) {
        if ($ActivePublisher) { throw 'A signed installation requires a signed update.' }
        if (!$AllowUnsigned) { throw 'Unsigned development package. Use -AllowUnsigned to install or review it.' }
        return
    }
    $required = if ($ExpectedPublisher) { $ExpectedPublisher } else { $ActivePublisher }
    if ($required -and $publisher -ne $required) {
        throw "Publisher mismatch. The package signer is $publisher, expected $required."
    }
}

function Supports-ManagedProfiles($Paths) {
    $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($Paths.Engine)
    return [version]::new($info.FileMajorPart, $info.FileMinorPart) -ge [version]'0.8'
}

function Invoke-ProfileCommand($Paths, [string] $Arguments, [string] $Context, [int] $TimeoutMs = 45000) {
    $launch = New-Object Diagnostics.ProcessStartInfo
    $launch.FileName = $Paths.Engine
    $launch.Arguments = $Arguments
    $launch.WorkingDirectory = $Paths.Directory
    $launch.UseShellExecute = $false
    $launch.CreateNoWindow = $true
    $launch.RedirectStandardOutput = $true
    $launch.RedirectStandardError = $true
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $launch
    try {
        if (!$process.Start()) { throw "Could not run $Context." }
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit($TimeoutMs)) {
            $process.Kill()
            throw [TimeoutException]::new("$Context timed out.")
        }
        $result = $output.GetAwaiter().GetResult()
        $detail = $errors.GetAwaiter().GetResult().Trim()
        if ($process.ExitCode -ne 0) {
            throw "$Context (exit $($process.ExitCode)). $detail"
        }
        return $result
    } finally {
        $process.Dispose()
    }
}

function Test-Profile($Paths, [string] $Name) {
    Assert-Directory $Paths.Directory
    Assert-Directory $Paths.Settings
    $arguments = '--check-config --config "{0}" --profile {1}' -f $Paths.Config, $Name
    if (Supports-ManagedProfiles $Paths) {
        $arguments += ' --managed'
    } else {
        # Older engine revisions depend on the installer for the local-list rule.
        foreach ($line in Get-Content -LiteralPath $Paths.Config) {
            if ($line -match '^\s*(include|exclude)\s*=\s*(.+?)\s*$') {
                $leaf = $Matches[2]
                if ($leaf -notmatch '^[a-zA-Z0-9_][a-zA-Z0-9_. -]*\.txt$' -or
                    !(Test-Path -LiteralPath (Join-Path $Paths.Settings $leaf) -PathType Leaf)) {
                    throw "A managed domain list must be a local .txt file in settings. Found '$leaf'."
                }
            }
        }
    }
    Invoke-ProfileCommand $Paths $arguments "Profile '$Name' failed --check-config" | Out-Null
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

function Write-ChangeJournal($Change, [string] $Phase) {
    $Change.Phase = $Phase
    $temporary = "$journal.$([Guid]::NewGuid().ToString('N')).tmp"
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes(($Change | ConvertTo-Json -Compress))
        $file = [IO.File]::Open($temporary, 'CreateNew', 'Write', 'None')
        try {
            $file.Write($bytes, 0, $bytes.Length)
            $file.Flush($true)
        } finally {
            $file.Dispose()
        }
        if (Test-Path -LiteralPath $journal) {
            Assert-RegularFile (Get-Item -LiteralPath $journal -Force)
            [IO.File]::Replace($temporary, $journal, [System.Management.Automation.Language.NullString]::Value)
        } else {
            [IO.File]::Move($temporary, $journal)
        }
    } finally {
        if (Test-Path -LiteralPath $temporary) { [IO.File]::Delete($temporary) }
    }
}

function Get-ChangeImages($Change) {
    if ($Change.Schema -ne 1 -or $Change.Phase -cnotin 'prepared','stopped','configured','started','committed' -or
        $Change.WasRunning -isnot [bool] -or $Change.CandidateRevision -cnotmatch '^[a-f0-9]{32}$' -or
        $Change.CandidateProfile -cnotmatch '^[a-zA-Z0-9_-]{1,63}$' -or
        ($null -eq $Change.PreviousRevision -and ($null -ne $Change.PreviousProfile -or !$Change.WasRunning)) -or
        ($null -ne $Change.PreviousRevision -and ($Change.PreviousRevision -cnotmatch '^[a-f0-9]{32}$' -or
         $Change.PreviousProfile -cnotmatch '^[a-zA-Z0-9_-]{1,63}$' -or
         $Change.PreviousRevision -ceq $Change.CandidateRevision))) {
        throw 'The service change journal is invalid. Inspect it before changing the service.'
    }
    $oldImage = $null
    if ($Change.PreviousRevision) {
        $oldImage = Get-ImagePath (Get-Paths $Change.PreviousRevision) $Change.PreviousProfile
    }
    return @{
        Previous = $oldImage
        Candidate = Get-ImagePath (Get-Paths $Change.CandidateRevision) $Change.CandidateProfile
    }
}

function Resolve-ServiceChange {
    if (!(Test-Path -LiteralPath $journal)) { return 'none' }
    Assert-RegularFile (Get-Item -LiteralPath $journal -Force)
    $change = Get-Content -LiteralPath $journal -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($change.Schema -eq 2) { return Resolve-DeploymentChange $change }
    $images = Get-ChangeImages $change
    $current = Get-ManagedService
    if ($change.Phase -ceq 'committed') {
        if (!$current -or $current.PathName -ne $images.Candidate) {
            throw 'The committed service image path changed outside this operation. Inspect the service change journal.'
        }
        [IO.File]::Delete($journal)
        return 'committed'
    }
    if (($current -and $current.PathName -ne $images.Candidate -and $current.PathName -ne $images.Previous) -or
        (!$current -and $images.Previous)) {
        throw 'The service image path changed outside this operation. Inspect the service change journal.'
    }
    if ($images.Previous) {
        $previous = Get-Paths $change.PreviousRevision
        Assert-Directory $previous.Directory
        Assert-Directory $previous.Settings
        Assert-RegularFile (Get-Item -LiteralPath $previous.Engine)
        Assert-RegularFile (Get-Item -LiteralPath $previous.Config)
        if ($current.PathName -ne $images.Previous) {
            Stop-ManagedService
            Set-ImagePath $images.Previous
            Clear-Diagnostics
        }
        if ($change.WasRunning) { Start-ManagedService }
        else { Stop-ManagedService }
    } elseif ($current) {
        Stop-ManagedService
        Remove-ManagedService
    }
    [IO.File]::Delete($journal)
    return 'restored'
}

function Throw-ManagementError([string] $Code, [string] $Message) {
    $failure = [InvalidOperationException]::new($Message)
    $failure.Data['GoodbyeDPICode'] = $Code
    throw $failure
}

function Restore-FailedChange($Failure) {
    try {
        $recovery = Resolve-ServiceChange
        if ($operation) { $operation.Recovery = $recovery }
    } catch {
        if ($operation) { $operation.Recovery = 'failed' }
        $code = $Failure.Exception.Data['GoodbyeDPICode']
        if (!$code) { $code = 'operation_failed' }
        Throw-ManagementError $code "Activation failed: $Failure Recovery also failed: $_"
    }
    throw $Failure
}

function Switch-Revision($Service, $Paths, [string] $Name) {
    $previous = $null
    if ($Service) {
        $current = Get-ManagedService
        if (!$current -or $current.PathName -ne $Service.PathName -or $current.State -ne $Service.State) {
            Throw-ManagementError 'service_changed' 'The active revision or service state changed during validation. Review the change again.'
        }
        $previous = Get-ActiveRevision $current
        $Service = $current
    }
    $image = Get-ImagePath $Paths $Name
    $running = (!$Service -or $Service.State -eq 'Running')
    if ($Service -and $Service.State -notin 'Running','Stopped') {
        throw "Wait for the service to finish transitioning from $($Service.State)."
    }
    $change = [pscustomobject]@{
        Schema = 1
        PreviousRevision = $previous.Id
        PreviousProfile = $previous.Name
        CandidateRevision = $Paths.Id
        CandidateProfile = $Name
        WasRunning = $running
        Phase = 'prepared'
    }
    Write-ChangeJournal $change 'prepared'
    try {
        if ($Service) {
            Stop-ManagedService
            Write-ChangeJournal $change 'stopped'
            Clear-Diagnostics
            Set-ImagePath $image
        } else {
            Clear-Diagnostics
            New-Service -Name $serviceName -BinaryPathName $image -StartupType Manual | Out-Null
        }
        Write-ChangeJournal $change 'configured'
        if ($running) { Start-ManagedService }
        Write-ChangeJournal $change 'started'
        Write-ChangeJournal $change 'committed'
    } catch {
        Restore-FailedChange $_
    }
    [IO.File]::Delete($journal)
    if ($operation) {
        $operation.Result = if ($running) { 'applied' } else { 'configured' }
    } else {
        Write-Output "Active revision: $($Paths.Id)  Profile: $Name"
    }
}

function Remove-UnactivatedRevision($Paths) {
    Assert-Directory $Paths.Directory
    $parent = (Resolve-Path -LiteralPath $revisions).ProviderPath
    $directory = (Resolve-Path -LiteralPath $Paths.Directory).ProviderPath
    if ($Paths.Id -cnotmatch '^[a-f0-9]{32}$' -or $directory -ine (Join-Path $parent $Paths.Id)) {
        throw 'Refusing to remove a path outside the revision directory.'
    }
    Remove-Item -LiteralPath $directory -Recurse -Force
}

function Get-SettingsFiles([string] $Directory) {
    Assert-Directory $Directory
    foreach ($item in Get-ChildItem -LiteralPath $Directory -Force) {
        if ($item.Name -ne 'profiles.ini' -and $item.Name -notmatch '^[a-zA-Z0-9_][a-zA-Z0-9_. -]*\.txt$') {
            throw "Unsupported file in settings: $($item.Name)."
        }
        Assert-RegularFile $item
        $item
    }
}

function New-Revision($Previous, [string] $Name, [string] $SourceDirectory = $PackageDirectory,
                      [switch] $RequireManifest, [switch] $ExternalPackage, [string] $ActivePublisher) {
    Assert-Directory $SourceDirectory
    $paths = Get-Paths ([Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $paths.Directory | Out-Null
    try {
        New-Item -ItemType Directory -Path $paths.Settings | Out-Null
        foreach ($file in $packageFiles + @('WinDivert32.sys', $manifestName, $sealName)) {
            $source = Get-Item -LiteralPath (Join-Path $SourceDirectory $file) -ErrorAction SilentlyContinue
            if ($source) { Copy-RegularFile $source (Join-Path $paths.Directory $file) }
            elseif ($file -in $legacyFiles) { throw "The extracted package is missing $file." }
        }
        Test-ReleasePayload $paths -RequireManifest:$RequireManifest
        if ($ExternalPackage) { Test-PackagePublisher $paths $ActivePublisher }
        if ($SettingsDirectory) { $source = $SettingsDirectory }
        elseif ($Previous) { $source = $Previous.Settings }
        else { $source = $null }
        if ($source) {
            foreach ($item in Get-SettingsFiles $source) {
                Copy-RegularFile $item (Join-Path $paths.Settings $item.Name)
            }
        } else {
            $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($paths.Engine)
            if ([version]::new($version.FileMajorPart, $version.FileMinorPart) -ge [version]'0.14') {
                $defaults = Invoke-ProfileCommand $paths '--print-builtin-profiles' 'built-in profile export'
                [IO.File]::WriteAllText($paths.Config, $defaults, [Text.Encoding]::ASCII)
            } else {
                @('version = 1', '', '[profile default]', 'arg = -9') | Set-Content -LiteralPath $paths.Config -Encoding ASCII
            }
        }
        Test-Profile $paths $Name
        Set-Content -LiteralPath $paths.Profile -Value $Name -Encoding ASCII
        if ($Previous) { Set-Content -LiteralPath $paths.Parent -Value $Previous.Id -Encoding ASCII }
        if (Supports-ManagedProfiles $paths) {
            $arguments = '--list-profiles --managed --config "{0}"' -f $paths.Config
            $names = Invoke-ProfileCommand $paths $arguments 'Could not list installed profiles'
            [IO.File]::WriteAllText($paths.Catalog, $names, [Text.Encoding]::ASCII)
        }
        return $paths
    } catch {
        Remove-StagedFiles $paths '' $_
        throw
    }
}

function Get-ReviewHashes($Paths) {
    $files = [ordered]@{}
    foreach ($name in $packageFiles + @('WinDivert32.sys', $manifestName, $sealName)) {
        $item = Get-Item -LiteralPath (Join-Path $Paths.Directory $name) -ErrorAction SilentlyContinue
        if ($item) {
            Assert-RegularFile $item
            $files[$name] = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    }
    $settings = [ordered]@{}
    foreach ($item in Get-ChildItem -LiteralPath $Paths.Settings -Force | Sort-Object -Property Name -CaseSensitive) {
        Assert-RegularFile $item
        $settings[$item.Name] = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    return [ordered]@{ Files = $files; Settings = $settings }
}

function Get-ReviewDigest($Value) {
    $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Value -Compress -Depth 12))
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($algorithm.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
    } finally {
        $algorithm.Dispose()
    }
}

function Read-EffectiveProfile($Paths, [string] $Name) {
    $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($Paths.Engine)
    if ([version]::new($version.FileMajorPart, $version.FileMinorPart) -lt [version]'0.10') { return }
    $arguments = '--preview-config-json --config "{0}" --profile {1} --managed' -f $Paths.Config, $Name
    $effective = Invoke-ProfileCommand $Paths $arguments "Could not preview profile '$Name'" | ConvertFrom-Json
    if ($effective.schema_version -ne 1 -or !$effective.settings -or !$effective.domain_policy) {
        throw "Unsupported effective configuration report for profile '$Name'."
    }
    return $effective
}

function Add-EffectiveFields($Object, [string] $Prefix, $Fields) {
    foreach ($property in $Object.PSObject.Properties) {
        $name = "$Prefix.$($property.Name)"
        if ($property.Value -is [pscustomobject]) { Add-EffectiveFields $property.Value $name $Fields }
        else { $Fields[$name] = $property.Value }
    }
}

function Get-ReviewDifferences($Before, $After) {
    foreach ($name in @($Before.Keys) + @($After.Keys) | Sort-Object -CaseSensitive -Unique) {
        $had = $Before.Contains($name)
        $has = $After.Contains($name)
        $old = $Before[$name]
        $new = $After[$name]
        if ($had -ne $has -or (ConvertTo-Json -InputObject $old -Compress) -cne (ConvertTo-Json -InputObject $new -Compress)) {
            [pscustomobject]@{ Name = $name; Current = $old; Candidate = $new }
        }
    }
}

function Get-ChangeReview($Service, $Active, $Candidate, [string] $Name, [string] $Kind) {
    if ($Service.State -notin 'Running','Stopped') { throw "Wait for the service to finish transitioning from $($Service.State)." }
    $old = Get-ReviewHashes $Active
    $new = if ($Active.Id -ceq $Candidate.Id) { $old } else { Get-ReviewHashes $Candidate }
    $candidateDigest = Get-ReviewDigest $new
    $token = Get-ReviewDigest ([ordered]@{
        Schema = 1
        Action = $Kind
        ActiveRevision = $Active.Id
        CurrentProfile = $Active.Name
        CandidateProfile = $Name
        ServiceState = $Service.State
        Before = Get-ReviewDigest $old
        After = $candidateDigest
    })
    $before = $null
    try { $before = Read-EffectiveProfile $Active $Active.Name } catch {
        # Updating can replace an invalid current configuration.
        Write-Verbose "Current effective configuration is unavailable: $_"
    }
    $after = Read-EffectiveProfile $Candidate $Name
    $effectiveChanges = @()
    if ($before -and $after) {
        $beforeFields = [ordered]@{}
        $afterFields = [ordered]@{}
        Add-EffectiveFields $before.settings 'settings' $beforeFields
        Add-EffectiveFields $before.domain_policy 'domain_policy' $beforeFields
        Add-EffectiveFields $after.settings 'settings' $afterFields
        Add-EffectiveFields $after.domain_policy 'domain_policy' $afterFields
        $effectiveChanges = @(Get-ReviewDifferences $beforeFields $afterFields)
    }
    $oldVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($Active.Engine)
    $newVersion = [Diagnostics.FileVersionInfo]::GetVersionInfo($Candidate.Engine)
    return [pscustomobject]@{
        SchemaVersion = 1
        Action = $Kind
        ActiveRevision = $Active.Id
        CandidateFingerprint = $candidateDigest
        ReviewToken = $token
        CurrentVersion = 'v{0}.{1}.{2}' -f $oldVersion.FileMajorPart, $oldVersion.FileMinorPart, $oldVersion.FileBuildPart
        CandidateVersion = 'v{0}.{1}.{2}' -f $newVersion.FileMajorPart, $newVersion.FileMinorPart, $newVersion.FileBuildPart
        CurrentArchitecture = Get-PeArchitecture $Active.Engine
        CandidateArchitecture = Get-PeArchitecture $Candidate.Engine
        CurrentProfile = $Active.Name
        CandidateProfile = $Name
        ServiceState = $Service.State
        RestartRequired = $Service.State -eq 'Running' -and ($Kind -eq 'Update' -or $Name -cne $Active.Name)
        CandidateFiles = $new.Files
        SettingsFileChanges = @(Get-ReviewDifferences $old.Settings $new.Settings)
        EffectiveChangesAvailable = [bool]($before -and $after)
        EffectiveChanges = $effectiveChanges
    }
}

function Confirm-ServiceChange($Review) {
    Add-Type -AssemblyName System.Windows.Forms
    $effect = if ($Review.RestartRequired) { 'The service will restart to apply this change.' }
              else { 'The service will remain stopped.' }
    $lines = @(
        "Current: $($Review.CurrentVersion) / $($Review.CurrentProfile)"
        "Candidate: $($Review.CandidateVersion) / $($Review.CandidateProfile)"
        "Current revision: $($Review.ActiveRevision)"
        "Candidate fingerprint: $($Review.CandidateFingerprint)"
        "Settings files changed: $($Review.SettingsFileChanges.Count)"
        $effect
    )
    if ($Review.EffectiveChangesAvailable) {
        $lines += ''
        $lines += "Effective settings changed: $($Review.EffectiveChanges.Count)"
        foreach ($field in $Review.EffectiveChanges | Select-Object -First 8) {
            $before = ConvertTo-Json -InputObject $field.Current -Compress
            $after = ConvertTo-Json -InputObject $field.Candidate -Compress
            $lines += "$($field.Name): $before -> $after"
        }
        if ($Review.EffectiveChanges.Count -gt 8) { $lines += 'See PreviewProfile for the full list.' }
    } else {
        $lines += 'Effective settings comparison unavailable.'
    }
    return [Windows.Forms.MessageBox]::Show(($lines -join [Environment]::NewLine), 'Review GoodbyeDPI service change',
        'OKCancel', 'Question', 'Button2') -eq 'OK'
}

function Get-ActivationValue([string] $Name = 'ActiveDeploymentV2') {
    $key = $registry.OpenSubKey('SOFTWARE\0disoft\GoodbyeDPI\Deployment')
    if ($key) {
        try { $key.GetValue($Name) } finally { $key.Dispose() }
    }
}

function Set-ActivationValue([string] $Name, [string] $Value) {
    $leaf = 'SOFTWARE\0disoft\GoodbyeDPI\Deployment'
    $registry.CreateSubKey($leaf).Dispose()
    $key = $registry.OpenSubKey($leaf, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
        [Security.AccessControl.RegistryRights]::FullControl)
    try {
        $acl = New-Object Security.AccessControl.RegistrySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        foreach ($grant in @(@('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'),
                             @('S-1-5-32-545', 'ReadKey'))) {
            $id = [Security.Principal.SecurityIdentifier]::new($grant[0])
            $acl.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new($id, $grant[1], 'Allow'))
        }
        $key.SetAccessControl($acl)
        if ($Value) { $key.SetValue($Name, $Value, [Microsoft.Win32.RegistryValueKind]::String) }
        else { $key.DeleteValue($Name, $false) }
        $key.Flush()
    } finally { $key.Dispose() }
}

function Get-PolicyFormat($Build) {
    if ([Diagnostics.FileVersionInfo]::GetVersionInfo($Build.Engine).FileMajorPart -ge 2) { return 3 }
    return 2
}

function Set-DeploymentRecord([string] $Value) {
    # During a cross-version switch the journal covers both writes.
    if ($Value -clike '3|*') {
        Set-ActivationValue 'ActiveDeploymentV3' $Value
        Set-ActivationValue 'ActiveDeploymentV2' $null
    } else {
        Set-ActivationValue 'ActiveDeploymentV2' $Value
        Set-ActivationValue 'ActiveDeploymentV3' $null
    }
}

function Convert-Activation($Deployment) {
    if ($null -eq $Deployment) { return }
    if ($Deployment.BuildId -cnotmatch '^[0-9a-f]{32}$') { throw 'Invalid deployment build ID.' }
    if ($Deployment.Format -eq 1 -and $Deployment.Profile -cmatch '^[a-zA-Z0-9_-]{1,63}$') { return }
    if ($Deployment.Format -notin 2,3 -or $Deployment.PolicyId -cnotmatch '^[0-9a-f]{32}$' -or
        $Deployment.Generation -cnotmatch '^[0-9a-f]{16}$' -or $Deployment.Generation -ceq '0000000000000000') {
        throw 'Invalid deployment policy ID or generation.'
    }
    "$($Deployment.Format)|$($Deployment.Generation)|$($Deployment.BuildId)|$($Deployment.PolicyId)"
}

function Get-DeploymentImage($Deployment) {
    if ($null -eq $Deployment) { return }
    $activation = Convert-Activation $Deployment
    $paths = Get-Paths $Deployment.BuildId
    if ($activation) { '"{0}" --managed-service-v{1}' -f $paths.Engine,$Deployment.Format }
    else { Get-ImagePath $paths $Deployment.Profile }
}

function Get-Deployment($Service) {
    if (!$Service) { return }
    if ($Service.PathName -cnotlike '* --managed-service-v[23]') {
        $old = Get-ActiveRevision $Service
        return [pscustomobject]@{ Format = 1; BuildId = $old.Id; Profile = $old.Name }
    }
    $format = [int]$Service.PathName.Substring($Service.PathName.Length - 1)
    $value = Get-ActivationValue "ActiveDeploymentV$format"
    if ($value -cnotmatch '^[23]\|([a-f0-9]{16})\|([a-f0-9]{32})\|([a-f0-9]{32})$') {
        throw 'The service is missing a valid managed activation.'
    }
    $active = [pscustomobject]@{ Format = $format; Generation = $Matches[1]; BuildId = $Matches[2]; PolicyId = $Matches[3] }
    if ($value -cne (Convert-Activation $active) -or $Service.PathName -cne (Get-DeploymentImage $active)) { throw 'The managed service and activation disagree.' }
    $active
}

function New-PolicyGeneration {
    $previous = Get-ActivationValue 'LastGenerationV2'
    if ($previous -and $previous -cnotmatch '^[a-f0-9]{16}$') { throw 'The policy generation counter is invalid.' }
    $number = if ($previous) { [Convert]::ToUInt64($previous, 16) } else { [uint64]0 }
    if ($number -eq [uint64]::MaxValue) { throw 'The policy generation counter is exhausted.' }
    $next = ([uint64]($number + 1)).ToString('x16')
    Set-ActivationValue 'LastGenerationV2' $next
    $next
}

function Get-PolicyDirectory([string] $Id) {
    if ($Id -cnotmatch '^[a-f0-9]{32}$') { throw 'Invalid policy ID.' }
    Join-Path $policies $Id
}

function Remove-PolicyStage([string] $Id) {
    $path = Get-PolicyDirectory $Id
    Assert-Directory $path
    if ((Resolve-Path -LiteralPath $path).ProviderPath -ine (Join-Path ((Resolve-Path -LiteralPath $policies).ProviderPath) $Id)) {
        throw 'Refusing to remove a path outside the policy directory.'
    }
    Remove-Item -LiteralPath $path -Recurse -Force
}

function Remove-StagedFiles($Build, [string] $PolicyId, [Management.Automation.ErrorRecord] $Failure) {
    $cleanupFailures = @()
    if ($PolicyId) {
        try { Remove-PolicyStage $PolicyId } catch { $cleanupFailures += $_ }
    }
    if ($Build) {
        try { Remove-UnactivatedRevision $Build } catch { $cleanupFailures += $_ }
    }
    if (!$cleanupFailures.Count) { return }
    if (!$Failure -and $cleanupFailures.Count -eq 1) { throw $cleanupFailures[0] }

    $detail = ($cleanupFailures | ForEach-Object { $_.Exception.Message }) -join [Environment]::NewLine
    $code = if ($Failure) { $Failure.Exception.Data['GoodbyeDPICode'] }
    if (!$code) { $code = 'operation_failed' }
    if ($Failure) { Throw-ManagementError $code "$($Failure.Exception.Message) Cleanup also failed: $detail" }
    Throw-ManagementError $code "Staging cleanup failed: $detail"
}

function Assert-PolicyDirectory([string] $Directory) {
    Assert-Directory $Directory
    $files = @(Get-ChildItem -LiteralPath $Directory -Force)
    foreach ($file in $files) {
        if ($file.Name -notin 'policy.ini','profiles.ini' -and $file.Name -notmatch '^[a-zA-Z0-9_][a-zA-Z0-9_. -]*\.txt$') {
            throw "Unsupported policy file: $($file.Name)."
        }
        Assert-RegularFile $file
    }
    $files
}

function Convert-PolicyFile([string] $Path) {
    # Preserve every byte outside the header, including the optional UTF-8 BOM.
    $encoding = [Text.Encoding]::GetEncoding(28591)
    $text = $encoding.GetString([IO.File]::ReadAllBytes($Path))
    $header = [regex]'(?m)^(\xEF\xBB\xBF)?[ \t]*version[ \t]*=[ \t]*2[ \t]*\r?$'
    if (!$header.IsMatch($text)) { return }
    $replacement = '$1' + 'version = 3' + [Environment]::NewLine + 'activation = next-evaluation'
    [IO.File]::WriteAllBytes($Path, $encoding.GetBytes($header.Replace($text, $replacement, 1)))
}

function New-PolicyRevision($Active, [string] $Name, [string] $Source, [int] $Format) {
    $id = [Guid]::NewGuid().ToString('N')
    $directory = Get-PolicyDirectory $id
    New-Item -ItemType Directory -Path $directory | Out-Null
    try {
        if (!$Source -and $Active -and $Active.Format -eq 1) {
            $old = Get-Paths $Active.BuildId
            $Source = $old.Settings
            if (!$Name) { $Name = $Active.Profile }
        }
        if ($Source) {
            foreach ($file in Assert-PolicyDirectory $Source) {
                Copy-RegularFile $file (Join-Path $directory $file.Name)
            }
        }
        $policyFile = Join-Path $directory 'policy.ini'
        if (Test-Path -LiteralPath $policyFile) {
            if ($Name) { throw 'A native policy file supplies its own rules. Omit -Profile.' }
            if ($Format -eq 3) { Convert-PolicyFile $policyFile }
        } else {
            if (!$Name) { $Name = 'default' }
            $header = @("version = $Format")
            if ($Format -eq 3) { $header += 'activation = next-evaluation' }
            if (Test-Path -LiteralPath (Join-Path $directory 'profiles.ini')) {
                ($header + "imported-profile = $Name") | Set-Content -LiteralPath $policyFile -Encoding ASCII
            } elseif ($Source -or $Name -cnotin 'default','keep-http3') {
                throw 'Supply policy.ini or a legacy profiles.ini, or choose a built-in preset.'
            } else {
                ($header + @("preset = $Name", 'unmatched = inherit')) | Set-Content -LiteralPath $policyFile -Encoding ASCII
            }
        }
        $id
    } catch {
        Remove-StagedFiles $null $id $_
        throw
    }
}

function New-BuildRevision([string] $Source, [string] $ActivePublisher) {
    Assert-Directory $Source
    $paths = Get-Paths ([Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $paths.Directory | Out-Null
    try {
        foreach ($file in $packageFiles + @('WinDivert32.sys', $manifestName, $sealName)) {
            $item = Get-Item -LiteralPath (Join-Path $Source $file) -ErrorAction SilentlyContinue
            if ($item) { Copy-RegularFile $item (Join-Path $paths.Directory $file) }
            elseif ($file -in $packageFiles) { throw "The extracted package is missing $file." }
        }
        Test-ReleasePayload $paths -RequireManifest
        Test-PackagePublisher $paths $ActivePublisher
        if ([Diagnostics.FileVersionInfo]::GetVersionInfo($paths.Engine).FileMajorPart -lt 1) {
            throw 'Use Rollback to restore a previously activated legacy build.'
        }
        $paths
    } catch {
        Remove-StagedFiles $paths '' $_
        throw
    }
}

function Read-PolicyPreview($Build, [string] $PolicyId) {
    $directory = Get-PolicyDirectory $PolicyId
    Assert-PolicyDirectory $directory | Out-Null
    $file = Join-Path $directory 'policy.ini'
    $raw = Invoke-ProfileCommand $Build ('--preview-policy-json "{0}"' -f $file) 'managed policy validation'
    $preview = $raw | ConvertFrom-Json
    if ($preview.schema_version -ne (Get-PolicyFormat $Build) -or !$preview.base_settings -or $null -eq $preview.rules) {
        throw 'The staged engine did not return a valid policy preview.'
    }
    $preview
}

function Assert-Deployment($Deployment) {
    if ($null -eq $Deployment) { return }
    $null = Convert-Activation $Deployment
    $paths = Get-Paths $Deployment.BuildId
    Assert-Directory $paths.Directory
    Test-ReleasePayload $paths -RequireManifest:($Deployment.Format -in 2,3)
    if ($Deployment.Format -in 2,3) { Read-PolicyPreview $paths $Deployment.PolicyId | Out-Null }
    else { Test-Profile $paths $Deployment.Profile }
}

function Get-DeploymentStatus($Deployment, [int] $TimeoutMs = 10000) {
    $paths = Get-Paths $Deployment.BuildId
    $control = $paths.Clone()
    $control.Engine = Join-Path $paths.Directory 'goodbyedpi-control.exe'
    Assert-Directory $control.Directory
    Assert-RegularFile (Get-Item -LiteralPath $control.Engine -Force)
    Invoke-ProfileCommand $control '--status --json' 'policy readiness check' $TimeoutMs | ConvertFrom-Json
}

function Wait-DeploymentReady($Deployment, [uint32] $SameProcess = 0, [switch] $RequireConvergence) {
    if ($Deployment.Format -notin 2,3) { return }
    $expected = [Convert]::ToUInt64($Deployment.Generation, 16).ToString()
    $timeoutMs = 10000
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (($remaining = $timeoutMs - $timer.ElapsedMilliseconds) -gt 0) {
        try { $status = Get-DeploymentStatus $Deployment $remaining }
        catch [TimeoutException] { Throw-ManagementError 'activation_timeout' $_.Exception.Message }
        if ($timer.ElapsedMilliseconds -ge $timeoutMs) { break }
        if ($SameProcess -and $status.service_pid -ne $SameProcess) {
            Throw-ManagementError 'service_changed' 'The service process changed during live policy activation.'
        }
        if ($status.engine.process_identity_verified -and $status.configured_deployment.policy_id -ceq $Deployment.PolicyId -and
            $status.policy_activation.generation -ceq $expected) {
            $result = $status.policy_activation.result
            $message = switch -CaseSensitive ($result) {
                'policy_load_failed' { 'Live policy activation failed (policy_load_failed). Check the staged policy and domain lists, then review the change again.' }
                'restart_required' { 'Live policy activation requires a restart (restart_required). Review and apply the change with -Restart.' }
                'policy_slots_full' { 'All policy slots are in use (policy_slots_full). Wait for old connections to close or review and apply the change with -Restart.' }
                'out_of_memory' { 'The service could not allocate the staged policy (out_of_memory). Free memory and retry after reviewing the change.' }
            }
            if ($message) { Throw-ManagementError $result $message }
        }
        if ($status.schema_version -eq $Deployment.Format -and $status.service_state -ceq 'running' -and
            $status.engine.phase -ceq 'ready' -and $status.engine.process_identity_verified -and
            $status.engine.policy_generation -ceq $expected -and $status.configured_deployment.policy_id -ceq $Deployment.PolicyId -and
            $status.configured_deployment.build_id -ceq $Deployment.BuildId -and
            $status.configured_deployment.generation -ceq $expected -and
            (!$RequireConvergence -or ($status.policy.converged -eq $true -and $status.policy.active_generation -ceq $expected))) {
            return
        }
        $remaining = $timeoutMs - $timer.ElapsedMilliseconds
        if ($remaining -gt 0) { Start-Sleep -Milliseconds ([Math]::Min(100, [int]$remaining)) }
    }
    Throw-ManagementError 'activation_timeout' 'The service did not acknowledge the expected policy generation.'
}

function Write-DeploymentHistory($Deployment, $Previous) {
    $null = Convert-Activation $Deployment
    $journal = Join-Path $history ($Deployment.Generation + '.json')
    $record = [pscustomobject]@{ Schema = 2; Previous = $Previous; Candidate = $Deployment; Phase = 'committed' }
    Write-ChangeJournal $record 'committed'
}

function Restore-LiveDeployment($Change, $Service, [string] $Value) {
    if (!$Service -or $Change.Previous.Format -notin 2,3 -or $Change.Candidate.Format -notin 2,3 -or
        $Change.Previous.BuildId -cne $Change.Candidate.BuildId -or !$Change.WasRunning) {
        throw 'The live policy journal does not match the service.'
    }
    if ($Value -ceq (Convert-Activation $Change.Previous) -and !$Change.Restore) {
        Start-ManagedService
        Wait-DeploymentReady $Change.Previous
        return
    }
    if (!$Change.Restore) {
        $Change.Restore = [pscustomobject]@{
            Format = $Change.Previous.Format; BuildId = $Change.Previous.BuildId; PolicyId = $Change.Previous.PolicyId
            Generation = (New-PolicyGeneration)
        }
        Write-ChangeJournal $Change $Change.Phase
    }
    $restored = Convert-Activation $Change.Restore
    if (!$restored -or $Change.Restore.BuildId -cne $Change.Previous.BuildId -or
        $Change.Restore.PolicyId -cne $Change.Previous.PolicyId -or $Change.Restore.Generation -cle $Change.Candidate.Generation) {
        throw 'Invalid compensating policy activation.'
    }
    if ($Value -cne $restored) { Set-ActivationValue "ActiveDeploymentV$($Change.Restore.Format)" $restored }
    Start-ManagedService
    Wait-DeploymentReady $Change.Restore
    Copy-DeploymentHistory $Change.Previous $Change.Restore
}

function Copy-DeploymentHistory($Original, $Restored) {
    $oldHistory = Join-Path $history ($Original.Generation + '.json')
    $previous = $null
    if (Test-Path -LiteralPath $oldHistory) {
        Assert-RegularFile (Get-Item -LiteralPath $oldHistory -Force)
        $entry = Get-Content -LiteralPath $oldHistory -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($entry.Schema -ne 2 -or (Convert-Activation $entry.Candidate) -cne (Convert-Activation $Original)) {
            throw 'The previous policy history does not match the live journal.'
        }
        $previous = $entry.Previous
    }
    Write-DeploymentHistory $Restored $previous
}

function Get-TemporaryPolicy($Active) {
    if ($Active.Format -ne 3) { return }
    $record = Get-ActivationValue 'TemporaryPolicyV3'
    $prefix = (Convert-Activation $Active) + '|'
    if (!$record -or !$record.StartsWith($prefix, [StringComparison]::Ordinal)) { return }
    $suffix = $record.Substring($prefix.Length)
    if ($suffix -cnotmatch '^([a-f0-9]{16})\|(3\|([a-f0-9]{16})\|([a-f0-9]{32})\|[a-f0-9]{32})$' -or
        $Matches[3] -cle $Active.Generation -or $Matches[4] -cne $Active.BuildId) {
        throw 'Invalid temporary policy record.'
    }
    [pscustomobject]@{ Deadline = [DateTime]::FromFileTimeUtc([Convert]::ToInt64($Matches[1],16)); Restore = $Matches[2] }
}

function Resolve-DeploymentChange($Change) {
    if ($Change.Phase -cnotin 'prepared','stopped','configured','started','committed' -or
        $Change.WasRunning -isnot [bool] -or !$Change.Candidate -or
        (!$Change.Previous -and !$Change.WasRunning)) { throw 'Invalid deployment journal.' }
    $previousImage = Get-DeploymentImage $Change.Previous
    $candidateImage = Get-DeploymentImage $Change.Candidate
    $previousValue = Convert-Activation $Change.Previous
    $candidateValue = Convert-Activation $Change.Candidate
    if ($operation -and $Action -eq 'Recover' -and $candidateValue) {
        $operation.RequestedGeneration = [Convert]::ToUInt64($Change.Candidate.Generation, 16).ToString()
    }
    $current = Get-ManagedService
    $v2 = Get-ActivationValue 'ActiveDeploymentV2'
    $v3 = Get-ActivationValue 'ActiveDeploymentV3'
    $value = if ($v3) { $v3 } else { $v2 }
    if ($v2 -and $v3) {
        if ($Change.Hot -or $Change.Phase -ceq 'committed' -or
            $v2 -cnotin $previousValue,$candidateValue -or $v3 -cnotin $previousValue,$candidateValue) {
            throw 'Conflicting managed activation records.'
        }
        $value = $candidateValue
    }
    if ($current -and $current.PathName -cne $previousImage -and $current.PathName -cne $candidateImage) {
        throw 'The service image changed outside this operation. Inspect the deployment journal.'
    }
    $restoreValue = if ($Change.Hot -and $Change.Restore) { Convert-Activation $Change.Restore }
    if ($value -cne $previousValue -and $value -cne $candidateValue -and (!$restoreValue -or $value -cne $restoreValue)) {
        throw 'The activation changed outside this operation. Inspect the deployment journal.'
    }
    if ($Change.Phase -ceq 'committed') {
        if ($Change.ExpiresUtc -and $restoreValue -and $value -ceq $restoreValue -and
            $current -and $current.PathName -ceq $previousImage) {
            [IO.File]::Delete($journal)
            return 'restored'
        }
        if (!$current -or $current.PathName -cne $candidateImage -or $value -cne $candidateValue) {
            throw 'The committed deployment does not match the service. Inspect the deployment journal.'
        }
        [IO.File]::Delete($journal)
        return 'committed'
    }
    if ($Change.Hot) {
        Restore-LiveDeployment $Change $current $value
    } elseif ($previousImage) {
        if (!$current) { throw 'The managed service was removed outside this operation.' }
        if ($current.PathName -cne $previousImage -or $value -cne $previousValue) {
            Stop-ManagedService
            Set-DeploymentRecord $previousValue
            if ($current.PathName -cne $previousImage) { Set-ImagePath $previousImage }
            Clear-Diagnostics
        }
        if ($Change.WasRunning) {
            Start-ManagedService
            Wait-DeploymentReady $Change.Previous
        } else { Stop-ManagedService }
    } else {
        if ($current) { Stop-ManagedService; Remove-ManagedService }
        Set-DeploymentRecord $null
    }
    [IO.File]::Delete($journal)
    'restored'
}

function Switch-Deployment($Service, $Candidate, [switch] $Live) {
    $value = Convert-Activation $Candidate
    if ($operation) {
        if ($value) { $operation.RequestedGeneration = [Convert]::ToUInt64($Candidate.Generation, 16).ToString() }
        $operation.LiveActivation = [bool]$Live
    }
    $current = Get-ManagedService
    if ([bool]$Service -ne [bool]$current -or
        ($Service -and ($Service.PathName -cne $current.PathName -or $Service.State -cne $current.State -or
                       $Service.ProcessId -ne $current.ProcessId))) {
        Throw-ManagementError 'service_changed' 'The service changed during validation. Review the change again.'
    }
    if ($Service -and $Service.State -cnotin 'Running','Stopped') { throw 'Wait for the service transition to finish.' }
    $previous = Get-Deployment $current
    $image = Get-DeploymentImage $Candidate
    $running = !$Service -or $Service.State -ceq 'Running'
    if ($Live -and (!$current -or !$current.ProcessId -or $current.State -cne 'Running' -or
                    $previous.Format -notin 2,3 -or $Candidate.Format -notin 2,3 -or $current.PathName -cne $image)) {
        Throw-ManagementError 'service_changed' 'The service is no longer eligible for live policy activation. Review the change again.'
    }
    $change = [pscustomobject]@{
        Schema = 2; Previous = $previous; Candidate = $Candidate; WasRunning = $running
        Hot = [bool]$Live; Restore = $null; Phase = 'prepared'
    }
    if ($TemporarySeconds) {
        $change.Restore = [pscustomobject]@{
            Format = 3; BuildId = $previous.BuildId; PolicyId = $previous.PolicyId
            Generation = New-PolicyGeneration
        }
        Copy-DeploymentHistory $previous $change.Restore
        $deadline = [DateTime]::UtcNow.AddSeconds($TemporarySeconds)
        $change | Add-Member -NotePropertyName ExpiresUtc -NotePropertyValue $deadline.ToString('o')
        $trial = '{0}|{1:x16}|{2}' -f $value,$deadline.ToFileTimeUtc(),(Convert-Activation $change.Restore)
        Set-ActivationValue 'TemporaryPolicyV3' $trial
    }
    Write-ChangeJournal $change 'prepared'
    try {
        if ($Live) {
            Set-ActivationValue "ActiveDeploymentV$($Candidate.Format)" $value
            Write-ChangeJournal $change 'configured'
            Wait-DeploymentReady $Candidate $current.ProcessId -RequireConvergence:($WaitForConvergence -or $TemporarySeconds)
            if ($TemporarySeconds -and [DateTime]::UtcNow -ge $deadline) {
                Throw-ManagementError 'trial_expired' 'The temporary policy expired before activation finished.'
            }
        } else {
            if ($current) { Stop-ManagedService }
            Write-ChangeJournal $change 'stopped'
            Clear-Diagnostics
            Set-DeploymentRecord $value
            if (!$current) { New-Service -Name $serviceName -BinaryPathName $image -StartupType Manual | Out-Null }
            elseif ($current.PathName -cne $image) { Set-ImagePath $image }
            Write-ChangeJournal $change 'configured'
            if ($running) {
                Start-ManagedService
                Wait-DeploymentReady $Candidate -RequireConvergence:$WaitForConvergence
            }
        }
        Write-ChangeJournal $change 'started'
        if ($Candidate.Format -in 2,3) {
            Write-DeploymentHistory $Candidate $previous
        }
        Write-ChangeJournal $change 'committed'
    } catch {
        Restore-FailedChange $_
    }
    [IO.File]::Delete($journal)
    if ($operation) {
        $operation.Result = if ($running) { 'applied' } else { 'configured' }
    } elseif ($value) {
        $application = if ($Live) { ' (live)' } else { '' }
        Write-Output "Active policy: $($Candidate.PolicyId)  Generation: $($Candidate.Generation)$application"
    }
    else { Write-Output "Restored legacy build: $($Candidate.BuildId)  Profile: $($Candidate.Profile)" }
}

function Test-LivePolicyChange($Service, $Active, $Build, $CandidatePolicy, $CurrentPolicy) {
    if ($Restart -or !$Service -or $Service.State -cne 'Running' -or !$Active -or $Active.Format -notin 2,3 -or
        $Active.BuildId -cne $Build.Id -or !$CandidatePolicy.reload_contract) {
        return $false
    }
    if (!$CurrentPolicy) { $CurrentPolicy = Read-PolicyPreview $Build $Active.PolicyId }
    $before = $CurrentPolicy.reload_contract
    $after = $CandidatePolicy.reload_contract
    $left = $before.comparison_key
    $right = $after.comparison_key
    if ($left -isnot [array] -or $right -isnot [array] -or !$left.Count -or $left.Count -ne $right.Count) {
        return $false
    }
    for ($i = 0; $i -lt $left.Count; ++$i) {
        if ($left[$i] -isnot [string] -or $right[$i] -isnot [string] -or $left[$i] -cne $right[$i]) {
            return $false
        }
    }
    return $true
}

function Get-PolicyHashes([string] $PolicyId) {
    $settings = [ordered]@{}
    foreach ($file in Assert-PolicyDirectory (Get-PolicyDirectory $PolicyId) | Sort-Object -Property Name -CaseSensitive) {
        $settings[$file.Name] = (Get-FileHash -LiteralPath $file.FullName).Hash
    }
    $settings
}

function Get-PolicyFields($Policy) {
    $fields = [ordered]@{
        'Preset' = $Policy.reload_contract.preset
        'Imported profile' = $Policy.imported_profile
        'Unmatched traffic' = $Policy.unmatched
    }
    Add-EffectiveFields $Policy.base_settings 'settings' $fields
    foreach ($rule in $Policy.rules) {
        $fields["Rule $($rule.id)"] = $rule
    }
    $fields
}

function Get-PolicyReview($Service, $Active, $Build, [string] $PolicyId, [switch] $IncludeChanges) {
    $view = Read-PolicyPreview $Build $PolicyId
    $migration = $Action -in 'Update','PreviewUpdate' -and $Active.Format -eq 2 -and
        $view.schema_version -eq 3 -and !$SettingsDirectory
    if ($migration) {
        $oldView = Read-PolicyPreview (Get-Paths $Active.BuildId) $Active.PolicyId
        foreach ($field in 'imported_profile','unmatched','base_settings','rules') {
            # Windows PowerShell 5.1 emits no JSON for a standalone null profile.
            $beforeField = Get-ReviewDigest ([ordered]@{ Value = $oldView.$field })
            $afterField = Get-ReviewDigest ([ordered]@{ Value = $view.$field })
            if ($beforeField -cne $afterField) {
                throw "Policy migration changed $field. Review and supply explicit settings."
            }
        }
    }
    if ($Active -and $Active.Format -eq 1 -and !$SettingsDirectory -and !$Profile -and
        $view.imported_profile -ceq $Active.Profile) {
        $previous = Read-EffectiveProfile (Get-Paths $Active.BuildId) $Active.Profile
        if ($previous) {
            $staged = $Build.Clone()
            $staged.Config = Join-Path (Get-PolicyDirectory $PolicyId) 'profiles.ini'
            $effective = Read-EffectiveProfile $staged $Active.Profile
            $before = [ordered]@{}
            $after = [ordered]@{}
            foreach ($section in 'settings','domain_policy','filters') {
                Add-EffectiveFields $previous.$section $section $before
                Add-EffectiveFields $effective.$section $section $after
            }
            $differences = @(Get-ReviewDifferences $before $after | Where-Object { $before.Contains($_.Name) -and $after.Contains($_.Name) })
            if ($differences.Count) {
                throw ('The imported profile changes effective fields: ' + ($differences.Name -join ', ') +
                       '. Review and supply explicit settings before upgrading.')
            }
        }
    }
    $buildHashes = [ordered]@{}
    foreach ($file in $packageFiles + @('WinDivert32.sys', $manifestName, $sealName)) {
        $path = Join-Path $Build.Directory $file
        if (Test-Path -LiteralPath $path) { $buildHashes[$file] = (Get-FileHash -LiteralPath $path).Hash }
    }
    $settings = Get-PolicyHashes $PolicyId
    $current = $null
    $currentFiles = [ordered]@{}
    if ($IncludeChanges -and $Active.Format -in 2,3) {
        try {
            $current = Read-PolicyPreview (Get-Paths $Active.BuildId) $Active.PolicyId
            $currentFiles = Get-PolicyHashes $Active.PolicyId
        } catch {
            $current = $null
            Write-Verbose "Current policy comparison is unavailable: $_"
        }
    }
    $generation = if ($Active.Format -in 2,3) { [Convert]::ToUInt64($Active.Generation, 16).ToString() }
    $live = (!$IncludeChanges -or $current) -and (Test-LivePolicyChange $Service $Active $Build $view $current)
    $reviewInput = [ordered]@{
        Schema = 2; Active = $Active; State = $Service.State; Live = $live; Build = $buildHashes; Policy = $settings
    }
    if ($TemporarySeconds) { $reviewInput.TemporarySeconds = $TemporarySeconds }
    if ($IncludeChanges) {
        $reviewInput.ProcessId = $Service.ProcessId
        $reviewInput.CurrentFiles = $currentFiles
    }
    $review = [pscustomobject]@{
        SchemaVersion = 2; ReviewToken = (Get-ReviewDigest $reviewInput); ActiveGeneration = $generation; CurrentBuild = $Active.BuildId
        ServiceState = $Service.State; RestartRequired = $Service.State -ceq 'Running' -and !$live
        LiveActivation = $live; Policy = $view
        TemporarySeconds = $TemporarySeconds
        ActivationState = 'prepared'
        PolicyMigration = [bool]$migration
        ActivationChange = $(if ($migration) { 'After restart, live changes affect the next evaluation on existing connections.' })
        CandidateFiles = $buildHashes; PolicyFiles = $settings
    }
    if ($IncludeChanges) {
        $changes = @(Get-ReviewDifferences (Get-PolicyFields $current) (Get-PolicyFields $view))
        $review | Add-Member -NotePropertyMembers @{
            PolicyChangesAvailable = [bool]$current
            PolicyChanges = $changes
            SettingsFileChanges = @(Get-ReviewDifferences $currentFiles $settings | ForEach-Object Name)
        }
    }
    $review
}

function Get-RollbackTarget($Active) {
    $path = Join-Path $history ($Active.Generation + '.json')
    if (!(Test-Path -LiteralPath $path)) {
        Throw-ManagementError 'no_rollback' 'There is no previous deployment to restore.'
    }
    Assert-RegularFile (Get-Item -LiteralPath $path -Force)
    $entry = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($entry.Schema -ne 2 -or !(Convert-Activation $entry.Candidate) -or
        (Convert-Activation $entry.Candidate) -cne (Convert-Activation $Active) -or !$entry.Previous) {
        Throw-ManagementError 'no_rollback' 'There is no valid previous deployment to restore.'
    }
    Assert-Deployment $entry.Previous
    $entry.Previous
}

function Get-RollbackReview($Service, $Active, $Candidate) {
    $build = Get-Paths $Candidate.BuildId
    $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($build.Engine)
    $target = [pscustomobject]@{
        Build = $Candidate.BuildId; Version = $version.ProductVersion
        Policy = $Candidate.PolicyId; Profile = $Candidate.Profile
    }
    if ($Candidate.Format -in 2,3) {
        $review = Get-PolicyReview $Service $Active $build $Candidate.PolicyId -IncludeChanges
        $fingerprint = $review.ReviewToken
    } else {
        $fingerprint = Get-ReviewDigest (Get-ReviewHashes $build)
        $review = [pscustomobject]@{
            SchemaVersion = 2; ReviewToken = $null; ActiveGeneration = [Convert]::ToUInt64($Active.Generation, 16).ToString()
            CurrentBuild = $Active.BuildId; ServiceState = $Service.State
            RestartRequired = $Service.State -ceq 'Running'; LiveActivation = $false
        }
    }
    $review | Add-Member -NotePropertyMembers @{ Action = 'Rollback'; Target = $target }
    $review.ReviewToken = Get-ReviewDigest ([ordered]@{
        Schema = 2; Action = 'Rollback'; Active = $Active; Target = $Candidate
        State = $Service.State; ProcessId = $Service.ProcessId; Fingerprint = $fingerprint
    })
    $review
}

function Invoke-DeploymentAction($Service, [string] $Mode = $Action) {
    $active = Get-Deployment $Service
    if ($Mode -eq 'Install' -and $Service) { throw 'GoodbyeDPI already has a service. Use Update.' }
    if ($Mode -ne 'Install' -and !$Service) { throw 'The managed GoodbyeDPI service is not installed.' }
    if ($ExpectedRevision -and ($active.Format -ne 1 -or $ExpectedRevision -cne $active.BuildId)) {
        Throw-ManagementError 'stale_revision' 'The legacy revision changed. Review the change again.'
    }
    if ($ExpectedGeneration -and ($active.Format -notin 2,3 -or $ExpectedGeneration -cne [Convert]::ToUInt64($active.Generation, 16).ToString())) {
        Throw-ManagementError 'stale_generation' 'The policy generation changed. Review the change again.'
    }
    if ($Mode -in 'PreviewPolicy','ActivatePolicy','PreviewRollback','Rollback' -and
        $Service.State -cnotin 'Running','Stopped') {
        Throw-ManagementError 'service_changed' 'Wait for the service transition to finish, then review the change again.'
    }
    $trial = Get-TemporaryPolicy $active
    if ($trial -and $Mode -notin 'ConfirmPolicy','ExtendPolicy','PreviewRollback','Rollback','Uninstall') {
        Throw-ManagementError 'trial_pending' 'Confirm or roll back the temporary policy before replacing it.'
    }
    if ($WaitForConvergence -or $TemporarySeconds) {
        if ($active.Format -ne 3 -or $Service.State -cne 'Running' -or
            [version][Diagnostics.FileVersionInfo]::GetVersionInfo((Get-Paths $active.BuildId).Engine).ProductVersion -lt [version]'2.1') {
            Throw-ManagementError 'unsupported_activation' 'This option requires a running managed v2.1 or newer service.'
        }
    }
    switch ($Mode) {
        { $_ -in 'ConfirmPolicy','ExtendPolicy' } {
            if (!$trial -or [DateTime]::UtcNow -ge $trial.Deadline) {
                Throw-ManagementError 'no_trial' 'This generation has no unexpired temporary policy.'
            }
            if ($Mode -eq 'ExtendPolicy') {
                $expiry = [DateTimeOffset]::new($trial.Deadline).ToUnixTimeMilliseconds()
                if ($ExpectedExpiryMs -cne $expiry.ToString()) {
                    Throw-ManagementError 'stale_expiry' 'The trial deadline changed. Refresh the service status.'
                }
                $deadline = $trial.Deadline.AddSeconds($TemporarySeconds)
                if ($deadline -gt [DateTime]::UtcNow.AddDays(1)) {
                    Throw-ManagementError 'trial_limit' 'A trial cannot have more than 24 hours remaining.'
                }
                $record = '{0}|{1:x16}|{2}' -f (Convert-Activation $active),$deadline.ToFileTimeUtc(),$trial.Restore
                Set-ActivationValue 'TemporaryPolicyV3' $record
                if ($operation) {
                    $operation.RequestedGeneration = $ExpectedGeneration
                    $operation.Result = 'extended'
                } else { Write-Output "Temporary policy extended until $($deadline.ToString('u'))." }
                return
            }
            Set-ActivationValue 'TemporaryPolicyV3' $null
            if ($operation) {
                $operation.RequestedGeneration = $ExpectedGeneration
                $operation.Result = 'confirmed'
            } else { Write-Output 'Temporary policy confirmed.' }
            return
        }
        'Uninstall' {
            # Undoing an initial deployment has the same recovery steps as uninstalling it.
            $change = [pscustomobject]@{
                Schema = 2; Previous = $null; Candidate = $active; WasRunning = $true
                Hot = $false; Restore = $null; Phase = 'prepared'
            }
            Write-ChangeJournal $change 'prepared'
            Resolve-DeploymentChange $change | Out-Null
            if ($trial) { Set-ActivationValue 'TemporaryPolicyV3' $null }
            return
        }
        { $_ -in 'PreviewRollback','Rollback' } {
            if ($active.Format -notin 2,3) { throw 'Rollback review requires a managed policy deployment.' }
            $candidate = Get-RollbackTarget $active
            if ($WaitForConvergence -and ($candidate.Format -ne 3 -or $candidate.BuildId -cne $active.BuildId)) {
                Throw-ManagementError 'unsupported_activation' 'Convergence requires a policy rollback on the current build.'
            }
            $review = Get-RollbackReview $Service $active $candidate
            if ($Mode -eq 'PreviewRollback') { $review; return }
            if ($ExpectedReview -and $ExpectedReview -cne $review.ReviewToken) {
                Throw-ManagementError 'stale_review' 'The reviewed rollback no longer matches. Review the change again.'
            }
            if ($candidate.Format -in 2,3) { $candidate.Generation = New-PolicyGeneration }
            Switch-Deployment $Service $candidate -Live:$review.LiveActivation
            return
        }
        { $_ -in 'Install','PreviewUpdate','Update','PreviewPolicy','ActivatePolicy' } {
            $policyOnly = $Mode -in 'PreviewPolicy','ActivatePolicy'
            if ($policyOnly -and ($active.Format -notin 2,3 -or !$SettingsDirectory -or $Profile)) {
                throw 'Policy changes require a managed policy deployment and -SettingsDirectory.'
            }
            if ($Mode -ne 'Install' -and !$SettingsDirectory -and $active.Format -in 2,3 -and $Profile) {
                throw 'Use a policy file to change the managed configuration.'
            }
            $build = $null
            $newPolicy = $null
            $usesStage = $false
            $stageFailure = $null
            try {
                if ($policyOnly) { $build = Get-Paths $active.BuildId; Test-ReleasePayload $build -RequireManifest }
                else {
                    $publisher = if ($active) { Get-ReleasePublisher (Get-Paths $active.BuildId) }
                    $build = New-BuildRevision $PackageDirectory $publisher
                }
                $format = Get-PolicyFormat $build
                if ($active.Format -eq 3 -and $format -eq 2) {
                    throw 'Use Rollback to restore the previous v2 policy and its matching build.'
                }
                if ($active.Format -eq $format -and !$SettingsDirectory) { $policyId = $active.PolicyId }
                else {
                    $source = $SettingsDirectory
                    if (!$source -and $active.Format -eq 2 -and $format -eq 3) {
                        $source = Get-PolicyDirectory $active.PolicyId
                    }
                    $newPolicy = New-PolicyRevision $active $Profile $source $format
                    $policyId = $newPolicy
                }
                $review = Get-PolicyReview $Service $active $build $policyId -IncludeChanges:$policyOnly
                if ($TemporarySeconds -and !$review.LiveActivation) {
                    Throw-ManagementError 'restart_required' 'Temporary changes require compatible live policies.'
                }
                if ($Mode -in 'PreviewUpdate','PreviewPolicy') { $review; return }
                if ($ExpectedReview -and $ExpectedReview -cne $review.ReviewToken) {
                    Throw-ManagementError 'stale_review' 'The reviewed change no longer matches the service or candidate files. Review the change again.'
                }
                $candidate = [pscustomobject]@{ Format = $format; BuildId = $build.Id; PolicyId = $policyId; Generation = (New-PolicyGeneration) }
                $usesStage = $true
                Switch-Deployment $Service $candidate -Live:$review.LiveActivation
                return
            } catch {
                $stageFailure = $_
                throw
            } finally {
                if (!$usesStage) {
                    $stagedBuild = if (!$policyOnly) { $build }
                    Remove-StagedFiles $stagedBuild $newPolicy $stageFailure
                }
            }
        }
        default { throw 'Use PreviewPolicy or ActivatePolicy for a managed policy deployment.' }
    }
}

function Write-ManagementResult($Result) {
    if ($Json) { ConvertTo-Json -InputObject $Result -Depth 12 }
    else { $Result }
}

function Confirm-PolicyChange($Review) {
    Add-Type -AssemblyName System.Windows.Forms
    $effect = if ($Review.LiveActivation) { 'Apply without restarting the service.' }
              elseif ($Review.RestartRequired) { 'The service will restart to apply this change.' }
              else { 'The service will remain stopped.' }
    $lines = @("Current generation: $($Review.ActiveGeneration)", "Current build: $($Review.CurrentBuild)", $effect)
    if ($Review.TemporarySeconds) {
        $lines += "Revert automatically after $($Review.TemporarySeconds) seconds unless you choose Keep temporary policy."
    }
    $title = 'Review GoodbyeDPI policy'
    if ($Review.Target) {
        $title = 'Review GoodbyeDPI rollback'
        $lines += @('', "Target build: $($Review.Target.Build)", "Version: $($Review.Target.Version)")
        if ($Review.Target.Policy) { $lines += "Target policy: $($Review.Target.Policy)" }
        else { $lines += "Target profile: $($Review.Target.Profile)" }
    }
    if ($Review.PolicyChangesAvailable) {
        $lines += @('', "Policy changes: $($Review.PolicyChanges.Count)")
        foreach ($change in $Review.PolicyChanges | Select-Object -First 8) {
            $before = if ($null -eq $change.Current) { '(none)' } else { $change.Current }
            $after = if ($null -eq $change.Candidate) { '(none)' } else { $change.Candidate }
            if ($change.Current -is [pscustomobject]) { $before = "$($before.protocol) / $($before.mode) (priority $($before.priority), $($before.include_count) included, $($before.exclude_count) excluded)" }
            if ($change.Candidate -is [pscustomobject]) { $after = "$($after.protocol) / $($after.mode) (priority $($after.priority), $($after.include_count) included, $($after.exclude_count) excluded)" }
            $lines += "$($change.Name): $before -> $after"
        }
        if ($Review.PolicyChanges.Count -gt 8) { $lines += 'See the preview command for the remaining changes.' }
    } else {
        $lines += @('', 'Effective policy comparison is unavailable.')
    }
    if ($Review.SettingsFileChanges.Count) {
        $files = $Review.SettingsFileChanges | Select-Object -First 5
        $lines += @('', "Changed settings files ($($Review.SettingsFileChanges.Count)): $($files -join ', ')")
    }
    [Windows.Forms.MessageBox]::Show(($lines -join [Environment]::NewLine), $title,
        'OKCancel', 'Question', 'Button2') -eq 'OK'
}

function Show-PolicyResult($Receipt, [string] $Message) {
    Add-Type -AssemblyName System.Windows.Forms
    $lines = @("Result: $($Receipt.Result) ($($Receipt.Code))")
    if ($Message) { $lines += $Message }
    foreach ($field in 'RequestedGeneration','ConfiguredGeneration','AppliedGeneration') {
        $value = if ($Receipt.$field) { $Receipt.$field } else { 'Unavailable' }
        $lines += "$($field -creplace 'Generation$', ' generation'): $value"
    }
    if ($Receipt.ExpiresAtUnixMs) {
        $expires = [DateTimeOffset]::FromUnixTimeMilliseconds($Receipt.ExpiresAtUnixMs).LocalDateTime
        $lines += "Trial expires: $($expires.ToString('G'))"
    }
    if ($Receipt.Recovery -ne 'none') { $lines += "Recovery: $($Receipt.Recovery)" }
    $icon = if ($Receipt.Result -eq 'failed') { 'Error' } else { 'Information' }
    [Windows.Forms.MessageBox]::Show(($lines -join [Environment]::NewLine), 'GoodbyeDPI policy result',
        'OK', $icon) | Out-Null
}

function Write-OperationResult([string] $Result, [string] $Code, [string] $Message) {
    $configured = $null
    $applied = $null
    $converged = $false
    $expires = $null
    if ($lock) {
        try {
            $service = Get-ManagedService
            $deployment = Get-Deployment $service
            if ($deployment.Format -in 2,3) {
                $configured = [Convert]::ToUInt64($deployment.Generation, 16).ToString()
                if ($service.State -ceq 'Running') {
                    $status = Get-DeploymentStatus $deployment
                    if ($status.schema_version -eq $Deployment.Format -and $status.service_state -ceq 'running' -and
                        $status.service_pid -eq $service.ProcessId -and $status.engine.phase -ceq 'ready' -and
                        $status.engine.process_identity_verified -and
                        $status.configured_deployment.generation -ceq $configured -and
                        $status.configured_deployment.build_id -ceq $deployment.BuildId -and
                        $status.configured_deployment.policy_id -ceq $deployment.PolicyId) {
                        $applied = $status.engine.policy_generation
                        $converged = $status.policy.converged -eq $true -and $applied -ceq $configured
                        $expires = $status.policy.expires_at_unix_ms
                    }
                }
            }
        } catch {
            # An unavailable status query must not replace the operation's outcome.
        }
    }
    $receipt = [pscustomobject]@{
        SchemaVersion = 1; Action = $Action; Result = $Result; Code = $Code
        RequestedGeneration = $operation.RequestedGeneration
        ConfiguredGeneration = $configured; AppliedGeneration = $applied
        LiveActivation = $operation.LiveActivation; Recovery = $operation.Recovery
        Converged = $converged; ExpiresAtUnixMs = $expires
    }
    if ($policyDialog) { Show-PolicyResult $receipt $Message }
    else { Write-ManagementResult $receipt }
}

$modulePath = $env:PSModulePath
$registry = $null
$lock = $null
$policyDialog = $ReviewInDialog -and $Action -in 'ActivatePolicy','Rollback','ConfirmPolicy','ExtendPolicy'
$operation = if (($Json -or $policyDialog) -and $Action -in 'ActivatePolicy','ConfirmPolicy','ExtendPolicy','Install','Update','Rollback','Recover') {
    [pscustomobject]@{ Result = $null; RequestedGeneration = $null; LiveActivation = $null; Recovery = 'none' }
}
try {
    # The controller can launch management across an elevation boundary.
    $env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
    if (($Action -in 'ConfirmPolicy','ExtendPolicy' -and !$ExpectedGeneration) -or
        ($Action -eq 'ExtendPolicy' -and (!$TemporarySeconds -or !$ExpectedExpiryMs)) -or
        ($ExpectedExpiryMs -and $Action -ne 'ExtendPolicy') -or
        ($TemporarySeconds -and ($Action -notin 'PreviewPolicy','ActivatePolicy','ExtendPolicy' -or $Restart)) -or
        ($WaitForConvergence -and $Action -notin 'ActivatePolicy','Rollback') -or
        ($ExpectedReview -and $Action -notin 'Update','SwitchProfile','ActivatePolicy','Rollback') -or
        ($ReviewInDialog -and ($Action -notin 'SwitchProfile','ActivatePolicy','Rollback','ConfirmPolicy','ExtendPolicy' -or $ExpectedReview -or ($policyDialog -and $Json))) -or
        ($Json -and !$operation -and $Action -notin 'PreviewUpdate','PreviewProfile','PreviewPolicy','PreviewRollback') -or
        ($ExpectedGeneration -and ($ExpectedRevision -or $Action -notin 'PreviewUpdate','Update','PreviewPolicy','ActivatePolicy','PreviewRollback','Rollback','ConfirmPolicy','ExtendPolicy')) -or
        ($Restart -and $Action -notin 'PreviewPolicy','ActivatePolicy','PreviewRollback','Rollback')) {
        Throw-ManagementError 'invalid_options' 'Invalid review options for this action.'
    }
    if (($AllowUnsigned -and $ExpectedPublisher) -or
        (($AllowUnsigned -or $ExpectedPublisher) -and $Action -notin 'Install','Update','PreviewUpdate')) {
        Throw-ManagementError 'invalid_options' 'Invalid publisher options for this action.'
    }
    $registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    $windows = $registry.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion')
    try { $programFiles = $windows.GetValue('ProgramFilesDir') } finally { $windows.Dispose() }
    if (!$programFiles -or !(Test-Path -LiteralPath $programFiles -PathType Container)) {
        throw 'Cannot locate the machine Program Files directory.'
    }
    $root = Join-Path $programFiles 'GoodbyeDPI'
    $revisions = Join-Path $root 'revisions'
    $policies = Join-Path $root 'policies'
    $history = Join-Path $root 'deployments'
    $journal = Join-Path $root 'service-change.json'
    if (!(Test-Path -LiteralPath $root)) {
        if ($Action -eq 'Recover') {
            if ($operation) { Write-OperationResult 'no_change' 'ok' }
            else { Write-ManagementResult ([pscustomobject]@{ Recovery = 'none' }) }
            return
        }
        if ($Action -ne 'Install') { throw 'The managed GoodbyeDPI service is not installed.' }
        New-Item -ItemType Directory -Path $root | Out-Null
        Protect-Root
    }
    Assert-Directory $root
    Assert-ProtectedRoot $root
    if (!(Test-Path -LiteralPath $revisions)) { New-Item -ItemType Directory -Path $revisions | Out-Null }
    Assert-Directory $revisions
    $lock = [IO.File]::Open((Join-Path $root 'manage.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    $preview = $Action -in 'PreviewUpdate','PreviewProfile','PreviewPolicy','PreviewRollback'
    if (($preview -or $policyDialog) -and (Test-Path -LiteralPath $journal)) {
        throw 'A service change is pending recovery. Run Recover before reviewing another change.'
    }
    if (!$preview -and !$policyDialog) {
        try {
            $recovery = Resolve-ServiceChange
        } catch {
            if ($operation) {
                $operation.Recovery = 'failed'
                Throw-ManagementError 'recovery_failed' $_.Exception.Message
            }
            throw
        }
        if ($operation) { $operation.Recovery = $recovery }
        if ($Action -eq 'Recover') {
            if ($operation) {
                $result = if ($recovery -eq 'none') { 'no_change' } else { 'recovered' }
                Write-OperationResult $result 'ok'
            } else {
                Write-ManagementResult ([pscustomobject]@{ Recovery = $recovery })
            }
            return
        }
        if (!$operation -and $recovery -ne 'none') { Write-Warning "Previous service change recovery: $recovery." }
    }
    if ($policyDialog -and $Action -in 'ConfirmPolicy','ExtendPolicy') {
        $lock.Dispose()
        $lock = $null
        Add-Type -AssemblyName System.Windows.Forms
        $question = if ($Action -eq 'ExtendPolicy') {
            "Extend the trial for generation $ExpectedGeneration by $TemporarySeconds seconds?"
        } else { "Keep policy generation $ExpectedGeneration permanently?" }
        if ([Windows.Forms.MessageBox]::Show($question,
            'GoodbyeDPI', 'OKCancel', 'Question', 'Button2') -ne 'OK') { return }
        Assert-ProtectedRoot $root
        $lock = [IO.File]::Open((Join-Path $root 'manage.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
        if (Test-Path -LiteralPath $journal) { throw 'A service change is pending recovery.' }
    }
    $service = Get-ManagedService
    $deploymentAction = ($service -and $service.PathName -clike '* --managed-service-v[23]') -or
        $Action -in 'PreviewPolicy','ActivatePolicy','PreviewRollback','ConfirmPolicy','ExtendPolicy' -or $policyDialog -or
        ($Action -eq 'Rollback' -and ($ExpectedGeneration -or $ExpectedReview))
    if (!$deploymentAction -and $Action -in 'Install','PreviewUpdate','Update') {
        $file = Join-Path $PackageDirectory 'goodbyedpi.exe'
        if (Test-Path -LiteralPath $file -PathType Leaf) {
            $deploymentAction = [Diagnostics.FileVersionInfo]::GetVersionInfo($file).FileMajorPart -ge 1
        }
    }
    if ($deploymentAction) {
        foreach ($directory in $policies,$history) {
            if (!(Test-Path -LiteralPath $directory)) { New-Item -ItemType Directory -Path $directory | Out-Null }
            Assert-Directory $directory
        }
        if ($policyDialog -and $Action -notin 'ConfirmPolicy','ExtendPolicy') {
            $previewAction = if ($Action -eq 'Rollback') { 'PreviewRollback' } else { 'PreviewPolicy' }
            $review = Invoke-DeploymentAction $service $previewAction
            $lock.Dispose()
            $lock = $null
            if (!(Confirm-PolicyChange $review)) { return }
            Assert-Directory $root
            Assert-ProtectedRoot $root
            $lock = [IO.File]::Open((Join-Path $root 'manage.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
            if (Test-Path -LiteralPath $journal) {
                Throw-ManagementError 'stale_review' 'A service change is pending recovery. Recover it and review the change again.'
            }
            $ExpectedGeneration = $review.ActiveGeneration
            $ExpectedReview = $review.ReviewToken
            $service = Get-ManagedService
        }
        if ($preview) { Write-ManagementResult (Invoke-DeploymentAction $service) }
        else { Invoke-DeploymentAction $service }
        if ($operation) { Write-OperationResult $operation.Result 'ok' }
        return
    }
    if ($ExpectedGeneration) { throw 'A managed policy deployment is required for -ExpectedGeneration.' }
    if ($Action -eq 'Install') {
        if ($service) { throw 'GoodbyeDPI already has a service. Use Update for a managed installation.' }
        if (!$Profile) { $Profile = 'default' }
        Switch-Revision $null (New-Revision $null $Profile -ExternalPackage) $Profile
    } else {
        $active = Get-ActiveRevision $service
        switch ($Action) {
            { $_ -in 'Update','PreviewUpdate','SwitchProfile','PreviewProfile' } {
                $switchProfile = $Action -in 'SwitchProfile','PreviewProfile'
                if ($ExpectedRevision -and $ExpectedRevision -cne $active.Id) {
                    Throw-ManagementError 'stale_revision' 'The active revision changed. Review the service change again.'
                }
                if ($switchProfile) {
                    if (!$Profile -or $SettingsDirectory -or $PSBoundParameters.ContainsKey('PackageDirectory')) {
                        throw "$Action requires -Profile and uses the installed settings and files."
                    }
                    if ($Profile -cne $active.Name -and (!(Supports-ManagedProfiles $active) -or
                        $Profile -cnotin (Get-Content -LiteralPath $active.Catalog))) {
                        throw "Profile '$Profile' is not available in the active revision."
                    }
                } elseif (!$Profile) {
                    $Profile = (Get-Content -LiteralPath $active.Profile -Raw).Trim()
                    if ($Profile -notmatch '^[a-zA-Z0-9_-]{1,63}$') { throw 'Invalid stored profile name.' }
                }
                $noChange = $switchProfile -and $Profile -ceq $active.Name
                if ($noChange -and !$preview -and !$ExpectedReview) {
                    Write-Output "Profile '$Profile' is already active."
                    break
                }
                $source = if ($switchProfile) { $active.Directory } else { $PackageDirectory }
                $kind = if ($switchProfile) { 'SwitchProfile' } else { 'Update' }
                $reviewToken = $ExpectedReview
                if ($Action -eq 'PreviewProfile' -or $ReviewInDialog) {
                    Test-ReleasePayload $active
                    Get-SettingsFiles $active.Settings | Out-Null
                    Test-Profile $active $Profile
                    $review = Get-ChangeReview $service $active $active $Profile $kind
                    if ($preview) { Write-ManagementResult $review; break }
                    if (!(Confirm-ServiceChange $review)) { break }
                    $reviewToken = $review.ReviewToken
                }
                $publisher = if (!$switchProfile) { Get-ReleasePublisher $active }
                $candidate = New-Revision $active $Profile $source -RequireManifest:(!$switchProfile) `
                    -ExternalPackage:(!$switchProfile) -ActivePublisher $publisher
                $activating = $false
                $stageFailure = $null
                try {
                    if ($preview -or $reviewToken) {
                        $review = Get-ChangeReview $service $active $candidate $Profile $kind
                        if ($preview) { Write-ManagementResult $review; break }
                        if ($review.ReviewToken -cne $reviewToken) {
                            Throw-ManagementError 'stale_review' 'The reviewed change no longer matches the service or candidate files. Review the service change again.'
                        }
                    }
                    if ($noChange) { Write-Output "Profile '$Profile' is already active."; break }
                    $activating = $true
                    Switch-Revision $service $candidate $Profile
                } catch {
                    $stageFailure = $_
                    throw
                } finally {
                    if (!$activating) { Remove-StagedFiles $candidate '' $stageFailure }
                }
            }
            'Rollback' {
                if (!(Test-Path -LiteralPath $active.Parent)) { throw 'There is no previous revision to restore.' }
                $previous = Get-Paths (Get-Content -LiteralPath $active.Parent -Raw).Trim()
                $name = (Get-Content -LiteralPath $previous.Profile -Raw).Trim()
                if ($name -notmatch '^[a-zA-Z0-9_-]{1,63}$') { throw 'Invalid stored profile name.' }
                Test-ReleasePayload $previous | Out-Null
                Test-Profile $previous $name
                Switch-Revision $service $previous $name
            }
            'Uninstall' {
                Stop-ManagedService
                Remove-ManagedService
                Write-Output "Revisions and profiles remain in $root."
            }
        }
    }
    if ($operation) { Write-OperationResult $operation.Result 'ok' }
} catch {
    if ($operation) {
        $code = $_.Exception.Data['GoodbyeDPICode']
        if (!$code) { $code = 'operation_failed' }
        Write-OperationResult 'failed' $code $_.Exception.Message
        if ($policyDialog) { exit 2 }
    }
    throw
} finally {
    if ($lock) { $lock.Dispose() }
    if ($registry) { $registry.Dispose() }
    $env:PSModulePath = $modulePath
}
