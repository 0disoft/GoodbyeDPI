function Read-SettingsDocument([string] $Path) {
    $file = Get-Item -LiteralPath $Path -Force
    Assert-RegularFile $file
    if (!$file.Length -or $file.Length -gt 16MB) { throw 'Settings documents must be between 1 byte and 16 MiB.' }
    $json = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8
    try { $document = ConvertFrom-Json -InputObject $json -ErrorAction Stop }
    catch { throw 'Invalid settings JSON document.' }
    if ($document -isnot [pscustomobject] -or $document.SchemaVersion -ne 1) { throw 'Unsupported settings document.' }
    $document
}

function Write-NewSettingsFile([string] $Path, [byte[]] $Bytes, [switch] $Publish) {
    $output = if ($Publish) {
        [IO.Path]::Combine([IO.Path]::GetDirectoryName($Path), [IO.Path]::GetRandomFileName())
    } else { $Path }
    $stream = [IO.File]::Open($output,'CreateNew','Write','None')
    try {
        try {
            $stream.Write($Bytes,0,$Bytes.Length)
            if ($Publish) { $stream.Flush($true) }
        } finally { $stream.Dispose() }
        if ($Publish) { [IO.File]::Move($output,$Path) }
    } finally {
        if ($Publish -and [IO.File]::Exists($output)) { [IO.File]::Delete($output) }
    }
}

function New-PolicyBundle($Active, [string] $PolicyId) {
    $build = Get-Paths $Active.BuildId
    Test-ReleasePayload $build -RequireManifest
    $source = Get-PolicyDirectory $PolicyId
    $null = Assert-PolicyDirectory $source
    $controller = $build.Clone()
    $controller.Engine = Join-Path $build.Directory 'goodbyedpi-control.exe'
    $id = [guid]::NewGuid().ToString('N')
    $stage = Get-PolicyDirectory $id
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        # Export only referenced, normalized data. Omit comments, unrelated files and machine identities.
        $null = Invoke-ProfileCommand $controller ('--copy-policy "{0}\policy.ini" "{1}"' -f $source,$stage) 'Export native policy'
        $length = 0L
        $entries = foreach ($file in Assert-PolicyDirectory $stage | Sort-Object Name) {
            $length += $file.Length
            if ($length -gt 12MB) { throw 'Bundle exceeds the size limit.' }
            $content = [IO.File]::ReadAllBytes($file.FullName)
            [ordered]@{
                Name = $file.Name
                SHA256 = [BitConverter]::ToString($sha.ComputeHash($content)).Replace('-','').ToLowerInvariant()
                Content = [Convert]::ToBase64String($content)
            }
        }
        [ordered]@{ SchemaVersion = 1; PolicyVersion = 3; Files = @($entries) }
    } finally {
        $sha.Dispose()
        if (Test-Path -LiteralPath $stage) { Remove-PolicyStage $id }
    }
}

function Export-PolicyBundle($Active, [string] $Path) {
    $total = 0
    if ($BackupGeneration) {
        $seen = @{}
        $encoded = 0L
        $items = foreach ($number in $BackupGeneration) {
            if ($seen[$number]) { throw 'Choose distinct generations.' }
            $seen[$number] = $true
            $source = if ($number -ceq [Convert]::ToUInt64($Active.Generation,16).ToString()) { $Active }
                      else { Get-RestoreTarget $Active ([uint64]$number) }
            if ($source.Format -ne 3) { throw 'Only native v3 generations can be backed up.' }
            $item = New-PolicyBundle $Active $source.PolicyId
            foreach ($entry in $item.Files) { $encoded += $entry.Content.Length }
            if ($encoded -gt 16MB) { throw 'Bundle exceeds 16 MiB.' }
            $total += $item.Files.Count
            $item.Generation = $number
            $item
        }
        $bundle = [ordered]@{ SchemaVersion = 1; Type = 'PolicySet'; Policies = @($items) }
    } else {
        $bundle = New-PolicyBundle $Active $Active.PolicyId
        $total = $bundle.Files.Count
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes(($bundle | ConvertTo-Json -Depth 7 -Compress))
    if ($bytes.Length -gt 16MB) { throw 'Bundle exceeds 16 MiB.' }
    Write-NewSettingsFile ($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)) $bytes -Publish
    [pscustomobject]@{ SchemaVersion = 1; Result = 'exported'; Files = $total; Bytes = $bytes.Length }
}

function Get-BackupGenerations($Document) {
    if ($Document.Type -cne 'PolicySet' -or $Document.Policies -isnot [array] -or
        $Document.Policies.Count -notin 1..32 -or $Document.PSObject.Properties['Files']) { throw 'Invalid backup set.' }
    $seen = @{}
    foreach ($item in $Document.Policies) {
        $number = $item.Generation
        if ($number -isnot [string] -or $number -cnotmatch '\A[1-9][0-9]{0,19}\z' -or $seen[$number] -or
            $item.SchemaVersion -ne 1 -or $item.PolicyVersion -ne 3 -or $item.Files -isnot [array]) {
            throw 'Invalid or duplicate backup generation.'
        }
        $seen[$number] = $true
        $number
    }
}

function Expand-PolicyBundle([string] $Path, [string] $Stage, [string] $Selected) {
    $document = Read-SettingsDocument $Path
    if ($document.PSObject.Properties['Policies']) {
        $numbers = @(Get-BackupGenerations $document)
        if (!$Selected -or $Selected -cnotin $numbers) { throw 'Select one backup generation with -Generation.' }
        $document = $document.Policies | Where-Object { $_.Generation -ceq $Selected }
    } elseif ($Selected) { throw 'Single bundles do not accept -Generation.' }
    if ($document.PolicyVersion -ne 3 -or $document.Files -isnot [array] -or
        !$document.Files.Count -or $document.Files.Count -gt 513) { throw 'Invalid native policy bundle.' }
    $seen = @{}
    foreach ($entry in $document.Files) {
        if ($entry.Name -isnot [string] -or $entry.Name -cnotmatch '\A(?:policy\.ini|rule-(?:0[1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-6])-(?:include|exclude)\.txt)\z' -or
            $seen[$entry.Name] -or $entry.SHA256 -isnot [string] -or $entry.SHA256 -cnotmatch '\A[a-f0-9]{64}\z' -or
            $entry.Content -isnot [string]) { throw 'Invalid or duplicate bundle entry.' }
        $seen[$entry.Name] = $true
        $bytes = [Convert]::FromBase64String($entry.Content)
        $destination = Join-Path $Stage $entry.Name
        Write-NewSettingsFile $destination $bytes
        if ((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -ine $entry.SHA256) {
            throw "Bundle checksum mismatch: $($entry.Name)"
        }
    }
    if (!$seen['policy.ini']) { throw 'Missing policy.ini.' }
}

function Invoke-BundleAction($Service) {
    $active = Get-Deployment $Service
    if ($active.Format -ne 3) { throw 'A managed v3 installation is required.' }
    if ($Action -eq 'ExportBundle') { Export-PolicyBundle $active $BundlePath; return }
    $id = [guid]::NewGuid().ToString('N')
    $SettingsDirectory = Get-PolicyDirectory $id
    New-Item -ItemType Directory -Path $SettingsDirectory | Out-Null
    try {
        Expand-PolicyBundle $BundlePath $SettingsDirectory $Generation
        $preview = Invoke-DeploymentAction $Service PreviewPolicy
        if ($preview.Policy.imported_profile) { throw 'Only native policies can be imported.' }
        if ($Generation) {
            $token = Get-ReviewDigest ([ordered]@{ SourceGeneration = $Generation; Review = $preview.ReviewToken })
            if ($Action -eq 'ImportBundle' -and $ExpectedReview -cne $token) {
                Throw-ManagementError 'stale_review' 'Selected backup or current deployment changed.'
            }
            $ExpectedReview = $preview.ReviewToken
            $preview | Add-Member -NotePropertyName BackupGeneration -NotePropertyValue $Generation
            if ($Action -eq 'PreviewImport') { $preview.ReviewToken = $token }
        }
        if ($Action -eq 'PreviewImport') { $preview; return }
        if ($ExpectedReview -cne $preview.ReviewToken) {
            Throw-ManagementError 'stale_review' 'Bundle or active policy changed. Review the import again.'
        }
        Invoke-DeploymentAction $Service ActivatePolicy
    } finally { Remove-PolicyStage $id }
}

function Write-RecipeFiles($Recipe, [string] $Name, [string] $Directory) {
    if (!$Recipe.Policies) { throw 'Missing policy definitions.' }
    $variant = $Recipe.Policies.PSObject.Properties[$Name].Value
    if (!$variant -or $variant.Rules -isnot [array] -or $variant.Rules.Count -gt 256) {
        throw 'Select a named policy with a rules array of at most 256 entries.'
    }
    $lines = @('version = 3','activation = next-evaluation')
    foreach ($field in 'preset','unmatched','observe-tls') {
        $value = $variant.PSObject.Properties[$field]
        if (!$value -and $Recipe.Defaults) { $value = $Recipe.Defaults.PSObject.Properties[$field] }
        if (!$value) { continue }
        $text = $value.Value
        if ($text -is [bool]) { $text = $text.ToString().ToLowerInvariant() }
        if ($text -isnot [string] -or $text -cnotmatch '\A[a-z0-9-]+\z') { throw "Invalid $field." }
        $lines += "$field = $text"
    }
    $written = @{}
    $priority = 0
    foreach ($ruleName in $variant.Rules) {
        if ($ruleName -isnot [string] -or $ruleName -cnotmatch '\A[a-zA-Z0-9_-]{1,63}\z') { throw 'Invalid rule name.' }
        $rule = $Recipe.Rules.PSObject.Properties[$ruleName].Value
        if (!$rule -or $rule.Protocol -isnot [string] -or $rule.Mode -isnot [string] -or
            $rule.Protocol -cnotmatch '\A[a-z]+\z' -or $rule.Mode -cnotmatch '\A[a-z-]+\z') { throw "Invalid rule: $ruleName" }
        ++$priority
        $lines += @("[policy $ruleName]","priority = $priority","protocol = $($rule.Protocol)","mode = $($rule.Mode)")
        foreach ($kind in 'include','exclude') {
            foreach ($ref in @($rule.$kind)) {
                if ($null -eq $ref) { continue }
                if ($ref -isnot [string] -or $ref -cnotmatch '\A[a-zA-Z0-9_-]{1,63}\z') { throw 'Invalid list reference.' }
                if (!$written[$ref]) {
                    $names = $Recipe.Lists.PSObject.Properties[$ref].Value
                    if ($names -isnot [array] -or !$names.Count) { throw "Unknown or empty domain list: $ref" }
                    foreach ($domain in $names) {
                        if ($domain -isnot [string] -or $domain -cnotmatch '\A[a-zA-Z0-9.-]+\z') { throw "Invalid entry in $ref." }
                    }
                    $written[$ref] = "list-$ref.txt"
                    Write-NewSettingsFile (Join-Path $Directory $written[$ref]) ([Text.Encoding]::ASCII.GetBytes(($names -join [Environment]::NewLine)))
                }
                $lines += "$kind = $($written[$ref])"
            }
        }
    }
    Write-NewSettingsFile (Join-Path $Directory 'policy.ini') ([Text.Encoding]::ASCII.GetBytes(($lines -join [Environment]::NewLine)))
}

function Build-RecipePolicy([string] $Document, [string] $Name, [string] $Output, [string] $Package) {
    $recipe = Read-SettingsDocument $Document
    $destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
    if (Test-Path -LiteralPath $destination) { throw 'Choose a new output directory.' }
    # A trailing backslash would escape the closing quote in the controller command line.
    $destination = $destination.TrimEnd([char[]]'\/')
    $stage = Join-Path (Split-Path -Parent $destination) ('gdpi-build-' + [guid]::NewGuid().ToString('N'))
    $controller = @{ Engine = Join-Path $Package 'goodbyedpi-control.exe'; Directory = $Package }
    Assert-RegularFile (Get-Item -LiteralPath $controller.Engine)
    New-Item -ItemType Directory -Path $stage | Out-Null
    try {
        Write-RecipeFiles $recipe $Name $stage
        $null = Invoke-ProfileCommand $controller ('--copy-policy "{0}\policy.ini" "{1}"' -f $stage,$destination) 'Validate policy recipe'
        [pscustomobject]@{ SchemaVersion = 1; Result = 'built'; Policy = $Name; Directory = $destination }
    } finally {
        foreach ($file in Assert-PolicyDirectory $stage) { [IO.File]::Delete($file.FullName) }
        [IO.Directory]::Delete($stage)
    }
}
