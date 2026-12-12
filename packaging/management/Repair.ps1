function Get-RepairPlan($Service) {
    $record = Get-ActivationValue 'ActiveDeploymentV3'
    if ($record -cnotmatch '^3\|([a-f0-9]{16})\|[a-f0-9]{32}\|[a-f0-9]{32}$' -or (Get-ActivationValue 'ActiveDeploymentV2')) {
        throw 'Repair requires a unique v3 activation record.'
    }
    $path = Join-Path $history ($Matches[1] + '.json')
    Assert-RegularFile (Get-Item -LiteralPath $path)
    $snapshot = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    $active = $snapshot.Candidate
    if ($snapshot.Schema -ne 2 -or $snapshot.Phase -cne 'committed' -or (Convert-Activation $active) -cne $record) {
        throw 'Deployment history disagrees with the active policy. Inspect the installation manually.'
    }
    if ($Service -and ($Service.PathName -cne (Get-DeploymentImage $active) -or $Service.State -notin 'Running','Stopped')) {
        throw 'Unexpected service registration or transition. Repair will not replace another service.'
    }
    if (Get-TemporaryPolicy $active) { Throw-ManagementError 'trial_pending' 'Finish the temporary policy before repair.' }
    $build = Get-Paths $active.BuildId
    Assert-Directory $build.Directory
    $manifest = Get-Item -LiteralPath (Join-Path $build.Directory $manifestName)
    Assert-RegularFile $manifest
    $payload = Get-Content -LiteralPath $manifest.FullName -Raw | ConvertFrom-Json
    $names = $packageFiles
    if ($payload.architecture -ceq 'x86') { $names += 'WinDivert32.sys' }
    if ($payload.schema_version -ne 1 -or $payload.version -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+$' -or
        $payload.architecture -cnotin 'x64','x86' -or @($payload.files.PSObject.Properties).Count -ne $names.Count) {
        throw 'Invalid local manifest.'
    }
    $damaged = [ordered]@{}
    foreach ($name in $names) {
        $digest = $payload.files.PSObject.Properties[$name].Value
        if ($digest -cnotmatch '^[0-9a-f]{64}$') { throw 'Invalid local file digest.' }
        $item = Get-Item -LiteralPath (Join-Path $build.Directory $name) -Force -ErrorAction SilentlyContinue
        if (!$item) { $damaged[$name] = 'missing'; continue }
        Assert-RegularFile $item
        $actual = (Get-FileHash -LiteralPath $item.FullName).Hash
        if ($actual -ine $digest) { $damaged[$name] = $actual }
    }
    $plan = [ordered]@{
        SchemaVersion = 1; Version = $payload.version; Architecture = $payload.architecture
        Deployment = $active; PolicyFiles = Get-PolicyHashes $active.PolicyId
        ManifestHash = (Get-FileHash -LiteralPath $manifest.FullName).Hash
        ServiceState = $Service.State; RegisterService = !$Service; Files = $damaged
    }
    $plan.ReviewToken = Get-ReviewDigest $plan
    [pscustomobject]$plan
}

function Invoke-InstallationRepair($Service) {
    $plan = Get-RepairPlan $Service
    if ($Action -eq 'PreviewRepair') { return $plan }
    if ($ExpectedReview -cne $plan.ReviewToken) { Throw-ManagementError 'stale_review' 'Review the installation again.' }
    $build = Get-Paths $plan.Deployment.BuildId
    # Stage into a protected revision before trusting files from a user-selected directory.
    $AllowUnsigned = $true
    $source = New-BuildRevision $PackageDirectory $null
    try {
        if ((Get-FileHash -LiteralPath (Join-Path $source.Directory $manifestName)).Hash -cne $plan.ManifestHash) {
            throw 'Select the exact original package. A different manifest requires an update.'
        }
        $seal = Join-Path $build.Directory $sealName
        if ((Test-Path -LiteralPath $seal) -and !(Test-Path -LiteralPath (Join-Path $source.Directory $sealName))) {
            throw 'A signed installation requires the original signed package.'
        }
        $null = Read-PolicyPreview $source $plan.Deployment.PolicyId
        if ((Get-RepairPlan (Get-ManagedService)).ReviewToken -cne $ExpectedReview) {
            Throw-ManagementError 'stale_review' 'The repair plan changed during validation.'
        }
        # Each atomic replacement restores a manifest member. A retry skips already restored files.
        foreach ($name in $plan.Files.Keys) {
            $from = Join-Path $source.Directory $name
            $to = Join-Path $build.Directory $name
            if ($plan.Files[$name] -eq 'missing') { [IO.File]::Move($from,$to) }
            else {
                $backup = Join-Path $source.Directory ($name + '.old')
                [IO.File]::Replace($from,$to,$backup)
            }
        }
        Assert-Deployment $plan.Deployment
        $null = Get-ReleasePublisher $build
        if ($plan.RegisterService) {
            New-Service -Name $serviceName -BinaryPathName (Get-DeploymentImage $plan.Deployment) -StartupType Manual | Out-Null
        }
        [pscustomobject]@{ Result = 'repaired'; Files = @($plan.Files.Keys); Registered = $plan.RegisterService }
    } finally { Remove-UnactivatedRevision $source }
}
