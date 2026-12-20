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

function Add-EffectiveFields($Object, [string] $Prefix, $Fields) {
    foreach ($property in $Object.PSObject.Properties) {
        $name = "$Prefix.$($property.Name)"
        if ($property.Value -is [pscustomobject]) { Add-EffectiveFields $property.Value $name $Fields }
        else { $Fields[$name] = $property.Value }
    }
}

function Get-ReviewDifferences($Before, $After) {
    $removed = @($Before.Keys | Where-Object { !$After.Contains($_) })
    foreach ($name in @($After.Keys) + $removed | Sort-Object -CaseSensitive) {
        $had = $Before.Contains($name)
        $has = $After.Contains($name)
        $old = $Before[$name]
        $new = $After[$name]
        if ($had -ne $has -or (ConvertTo-Json -InputObject $old -Compress) -cne (ConvertTo-Json -InputObject $new -Compress)) {
            [pscustomobject]@{ Name = $name; Current = $old; Candidate = $new }
        }
    }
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
    # Round-trip arbitrary bytes, including the optional UTF-8 BOM.
    $encoding = [Text.Encoding]::GetEncoding(28591)
    $text = $encoding.GetString([IO.File]::ReadAllBytes($Path))
    $header = [regex]'(?m)^(\xEF\xBB\xBF)?[ \t\r]*version[ \t\r]*=[ \t\r]*2[ \t\r]*$'
    if (!$header.IsMatch($text)) { return }
    # At the parser limit, make room for activation in the staged copy only.
    $lines = $text.Length - $text.Replace("`n", '').Length + [int](!$text.EndsWith("`n"))
    if ($lines -eq 4096) {
        $blank = [regex]'(?m)^(\A\xEF\xBB\xBF)?[ \t\r]*(?:\n|\z)'
        $comment = [regex]'(?m)^(\A\xEF\xBB\xBF)?[ \t\r]*[;#][^\n]*(?:\n|\z)'
        $space = $blank.Match($text)
        if (!$space.Length) { $space = $comment.Match($text) }
        if ($space.Success) {
            $bom = $space.Groups[1].Length
            $text = $text.Remove($space.Index + $bom, $space.Length - $bom)
        }
    }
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
        $changes = @()
        $fileChanges = @()
        if ($current) {
            $changes = @(Get-ReviewDifferences (Get-PolicyFields $current) (Get-PolicyFields $view))
            $fileChanges = @(Get-ReviewDifferences $currentFiles $settings | ForEach-Object Name)
        }
        $review | Add-Member -NotePropertyMembers @{
            PolicyChangesAvailable = [bool]$current
            PolicyChanges = $changes
            SettingsFileChanges = $fileChanges
        }
    }
    $review
}
