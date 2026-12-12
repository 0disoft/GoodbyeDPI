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

function Remove-UnactivatedRevision($Paths) {
    Assert-Directory $Paths.Directory
    $parent = (Resolve-Path -LiteralPath $revisions).ProviderPath
    $directory = (Resolve-Path -LiteralPath $Paths.Directory).ProviderPath
    if ($Paths.Id -cnotmatch '^[a-f0-9]{32}$' -or $directory -ine (Join-Path $parent $Paths.Id)) {
        throw 'Refusing to remove a path outside the revision directory.'
    }
    Remove-Item -LiteralPath $directory -Recurse -Force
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
