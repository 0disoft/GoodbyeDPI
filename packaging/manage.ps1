#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Install', 'PreviewUpdate', 'Update', 'PreviewProfile', 'SwitchProfile', 'Recover', 'Rollback', 'Uninstall')]
    [string] $Action,
    [string] $PackageDirectory,
    [string] $SettingsDirectory,
    [ValidatePattern('^[a-zA-Z0-9_-]{1,63}$')]
    [string] $Profile,
    [ValidatePattern('^[a-f0-9]{32}$')]
    [string] $ExpectedRevision,
    [ValidatePattern('^[a-f0-9]{64}$')]
    [string] $ExpectedReview,
    [switch] $ReviewInDialog,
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

function Invoke-ProfileCommand($Paths, [string] $Arguments, [string] $Context) {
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
        if (!$process.WaitForExit(45000)) {
            $process.Kill()
            throw "$Context timed out."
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

function Switch-Revision($Service, $Paths, [string] $Name) {
    $previous = $null
    if ($Service) {
        $current = Get-ManagedService
        if (!$current -or $current.PathName -ne $Service.PathName -or $current.State -ne $Service.State) {
            throw 'The active revision or service state changed during validation. Review the change again.'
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
        $failure = $_
        try {
            Resolve-ServiceChange | Out-Null
        } catch {
            throw "Activation failed: $failure Recovery also failed: $_"
        }
        throw $failure
    }
    [IO.File]::Delete($journal)
    Write-Output "Active revision: $($Paths.Id)  Profile: $Name"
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
        Remove-UnactivatedRevision $paths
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

function Write-ManagementResult($Result) {
    if ($Json) { ConvertTo-Json -InputObject $Result -Depth 12 }
    else { $Result }
}

$modulePath = $env:PSModulePath
$registry = $null
$lock = $null
try {
    # The controller can launch management across an elevation boundary.
    $env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
    if (($ExpectedReview -and $Action -notin 'Update','SwitchProfile') -or
        ($ReviewInDialog -and ($Action -ne 'SwitchProfile' -or $ExpectedReview)) -or
        ($Json -and $Action -notin 'PreviewUpdate','PreviewProfile','Recover')) {
        throw 'Invalid review options for this action.'
    }
    if (($AllowUnsigned -and $ExpectedPublisher) -or
        (($AllowUnsigned -or $ExpectedPublisher) -and $Action -notin 'Install','Update','PreviewUpdate')) {
        throw 'Invalid publisher options for this action.'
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
    $journal = Join-Path $root 'service-change.json'
    if (!(Test-Path -LiteralPath $root)) {
        if ($Action -eq 'Recover') { Write-ManagementResult ([pscustomobject]@{ Recovery = 'none' }); return }
        if ($Action -ne 'Install') { throw 'The managed GoodbyeDPI service is not installed.' }
        New-Item -ItemType Directory -Path $root | Out-Null
        Protect-Root
    }
    Assert-Directory $root
    Assert-ProtectedRoot $root
    if (!(Test-Path -LiteralPath $revisions)) { New-Item -ItemType Directory -Path $revisions | Out-Null }
    Assert-Directory $revisions
    $lock = [IO.File]::Open((Join-Path $root 'manage.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    $preview = $Action -in 'PreviewUpdate','PreviewProfile'
    if ($preview -and (Test-Path -LiteralPath $journal)) {
        throw 'A service change is pending recovery. Run Recover before reviewing another change.'
    }
    if (!$preview) {
        $recovery = Resolve-ServiceChange
        if ($Action -eq 'Recover') {
            Write-ManagementResult ([pscustomobject]@{ Recovery = $recovery })
            return
        }
        if ($recovery -ne 'none') { Write-Warning "Previous service change recovery: $recovery." }
    }
    $service = Get-ManagedService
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
                    throw 'The active revision changed. Review the service change again.'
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
                try {
                    if ($preview -or $reviewToken) {
                        $review = Get-ChangeReview $service $active $candidate $Profile $kind
                        if ($preview) { Write-ManagementResult $review; break }
                        if ($review.ReviewToken -cne $reviewToken) {
                            throw 'The reviewed change no longer matches the service or candidate files. Review the service change again.'
                        }
                    }
                    if ($noChange) { Write-Output "Profile '$Profile' is already active."; break }
                    $activating = $true
                    Switch-Revision $service $candidate $Profile
                } finally {
                    if (!$activating) { Remove-UnactivatedRevision $candidate }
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
} finally {
    if ($lock) { $lock.Dispose() }
    if ($registry) { $registry.Dispose() }
    $env:PSModulePath = $modulePath
}
