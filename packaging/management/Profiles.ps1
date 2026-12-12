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
    $started = $false
    try {
        if (!$process.Start()) { throw "Could not run $Context." }
        $started = $true
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        $timer = [Diagnostics.Stopwatch]::StartNew()
        while (($left = $TimeoutMs - $timer.ElapsedMilliseconds) -gt 0 -and !$process.WaitForExit([Math]::Min(150, [int]$left))) {
            # Return to PowerShell between waits so a pipeline stop reaches finally.
        }
        if (!$process.HasExited) {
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
        try {
            if ($started -and !$process.HasExited) { $process.Kill() }
        } catch [InvalidOperationException] { }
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
