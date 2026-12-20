# Windows profile identities are local to this machine. Never match display names.
function Get-ConnectedNetworks {
    $profiles = Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetConnectionProfile -OperationTimeoutSec 5
    foreach ($item in $profiles) {
        if ([int]$item.IPv4Connectivity -lt 2 -and [int]$item.IPv6Connectivity -lt 2) { continue }
        [pscustomobject]@{ Id = ([guid]$item.InstanceID).ToString('N'); Name = $item.Name }
    }
}

function Get-NetworkBindings {
    foreach ($file in Get-ChildItem -LiteralPath $root -Filter 'network-*.json' -Force) {
        Assert-RegularFile $file
        $json = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8
        $entry = $json | ConvertFrom-Json
        if ($entry.Schema -ne 1 -or $entry.NetworkId -cnotmatch '^[a-f0-9]{32}$' -or
            $file.Name -cne "network-$($entry.NetworkId).json" -or $entry.PolicyId -cnotmatch '^[a-f0-9]{32}$' -or
            $entry.Digest -cnotmatch '^[a-f0-9]{64}$' -or $entry.Automatic -isnot [bool]) {
            throw 'Invalid network binding.'
        }
        foreach ($key in 'Alias','PolicyLabel') {
            $value = $entry.$key
            if ($value -is [datetime] -and $PSEdition -eq 'Core') {
                # ConvertFrom-Json inferred a date. Recover the exact label, including its original offset.
                $document = [System.Text.Json.JsonDocument]::Parse($json)
                try {
                    $value = $document.RootElement.GetProperty($key).GetString()
                    $entry.$key = $value
                } finally { $document.Dispose() }
            }
            if ($null -ne $value -and ($value -isnot [string] -or $value -notmatch '\A[^\p{Cc}]{0,64}\z')) {
                throw 'Invalid network binding label.'
            }
        }
        $entry
    }
}

function Get-NetworkReview($Service, $Active, $Binding) {
    $build = Get-Paths $Active.BuildId
    Test-ReleasePayload $build -RequireManifest
    $review = Get-PolicyReview $Service $Active $build $Binding.PolicyId -IncludeChanges
    if ($Binding.Digest -cne (Get-ReviewDigest $review.PolicyFiles)) {
        throw 'Bound policy content changed. Review and bind it again.'
    }
    $review.ReviewToken = Get-ReviewDigest ([ordered]@{ Binding = $Binding; Review = $review.ReviewToken })
    $review
}

function Invoke-NetworkOperation([string] $Mode, [string] $Id, [bool] $Auto, [string] $Token,
                                 [string] $Alias, [string] $Label, [string] $Arrival) {
    Assert-Directory $root
    Assert-ProtectedRoot $root
    $held = [IO.File]::Open((Join-Path $root 'manage.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    try {
        if (Test-Path -LiteralPath $journal) { throw 'Recover the pending deployment before managing networks.' }
        $bindings = @(Get-NetworkBindings)
        if ($Mode -eq 'Networks') {
            return [pscustomobject]@{ SchemaVersion = 1; Connected = @(Get-ConnectedNetworks); Bindings = $bindings }
        }
        if ($Id) { $Id = $Id.ToLowerInvariant() }
        if ($Mode -eq 'UnbindNetwork') {
            if ($Id -cnotmatch '^[a-f0-9]{32}$') { throw 'Specify the local network ID.' }
            [IO.File]::Delete((Join-Path $root "network-$Id.json"))
            return [pscustomobject]@{ NetworkId = $Id; Result = 'unbound' }
        }
        $networks = @(Get-ConnectedNetworks)
        if (!$Id -and $networks.Count -eq 1) { $Id = $networks[0].Id }
        if (!$Id -or @($networks | Where-Object { $_.Id -ceq $Id }).Count -ne 1 -or (($Auto -or $Arrival) -and $networks.Count -ne 1)) {
            throw 'Select one connected profile. Automatic switching requires a single connection.'
        }
        $service = Get-ManagedService
        $active = Get-Deployment $service
        if ($active.Format -ne 3) { throw 'A managed v3 policy is required.' }
        if ($Arrival -and (Convert-Activation $active) -cne $Arrival) {
            Throw-ManagementError 'stale_generation' 'Policy changed since connection. Review manually.'
        }
        if ($ExpectedGeneration -and $ExpectedGeneration -cne [Convert]::ToUInt64($active.Generation,16).ToString()) {
            Throw-ManagementError 'stale_generation' 'The active policy changed.'
        }
        if (Get-TemporaryPolicy $active) { Throw-ManagementError 'trial_pending' 'Finish the temporary policy first.' }
        Assert-Directory $policies
        Assert-Directory $history
        if ($Mode -eq 'BindNetwork') {
            $build = Get-Paths $active.BuildId
            Test-ReleasePayload $build -RequireManifest
            $policy = Read-PolicyPreview $build $active.PolicyId
            if ($policy.imported_profile) { throw 'Bind a native v3 policy.' }
            $entry = [pscustomobject]@{
                Alias = ([string]$Alias).Trim(); PolicyLabel = ([string]$Label).Trim()
                Schema = 1; NetworkId = $Id; PolicyId = $active.PolicyId; Automatic = $Auto
                Digest = Get-ReviewDigest (Get-PolicyHashes $active.PolicyId); Phase = 'committed'
            }
            $latest = @(Get-ConnectedNetworks)
            if (($Auto -and $latest.Count -ne 1) -or @($latest | Where-Object { $_.Id -ceq $Id }).Count -ne 1) {
                throw 'Network changed during binding.'
            }
            $journal = Join-Path $root "network-$Id.json"
            Write-ChangeJournal $entry 'committed'
            return $entry
        }
        $binding = $bindings | Where-Object { $_.NetworkId -ceq $Id }
        if (!$binding) { return [pscustomobject]@{ Result = 'unbound' } }
        if ($active.PolicyId -ceq $binding.PolicyId) { return [pscustomobject]@{ Result = 'current' } }
        if ($service.State -ne 'Running') { return [pscustomobject]@{ Result = 'stopped' } }
        $review = Get-NetworkReview $service $active $binding
        if ($Mode -eq 'CheckNetwork') {
            return [pscustomobject]@{
                Result = 'suggested'; NetworkId = $Id; Review = $review
                Automatic = $networks.Count -eq 1 -and $binding.Automatic -and $review.LiveActivation
            }
        }
        if ($Mode -ne 'ApplyNetwork' -or !$Token -or $Token -cne $review.ReviewToken) {
            Throw-ManagementError 'stale_review' 'Review the current network and policy again.'
        }
        if ($Auto -and (!$binding.Automatic -or !$review.LiveActivation)) {
            throw 'Automatic switching requires explicit authorization and a live-compatible policy.'
        }
        $latest = @(Get-ConnectedNetworks)
        if (($Auto -and $latest.Count -ne 1) -or @($latest | Where-Object { $_.Id -ceq $Id }).Count -ne 1) {
            throw 'Network changed during review.'
        }
        if ($Auto -and $TrayProcessId -and $owner.HasExited) { throw 'Tray session ended.' }
        $candidate = [pscustomobject]@{ Format = 3; BuildId = $active.BuildId; PolicyId = $binding.PolicyId
                                        Generation = New-PolicyGeneration }
        $operation = [pscustomobject]@{ Result = $null; RequestedGeneration = $null; LiveActivation = $null; Recovery = "none" }
        Switch-Deployment $service $candidate -Live:$review.LiveActivation
        [pscustomobject]@{ Result = $operation.Result; Generation = $operation.RequestedGeneration; NetworkId = $Id }
    } finally { $held.Dispose() }
}

function Update-NetworkObservation($State, $Connected, [long] $Now, [string] $Activation, [switch] $Changed) {
    # A second adapter appearing and disappearing does not end the first profile's visit.
    if ($State.Handled -and $State.Id) { $State.Hold = @($State.Id) }
    # Keep a manual change for profiles present on both sides of the change, even during overlap.
    if ($Activation -cne $State.Arrival) { $State.Hold = $State.ConnectedIds }
    $State.ConnectedIds = @($Connected | ForEach-Object { $_.Id })
    $State.Hold = @($State.ConnectedIds | Where-Object { $_ -in $State.Hold })
    $id = if ($Connected.Count -eq 1) { $Connected[0].Id }
    if (!$id) {
        $State.Arrival = $Activation
        $State.Id = $null
        $State.Handled = $false
        $State.Phase = if ($Connected.Count) { 'multiple' } else { 'disconnected' }
        return $false
    }
    if ($id -cne $State.Id) {
        $State.Id = $id
        $State.Arrival = $Activation
        $State.Since = $Now
        $State.Handled = $false
        $State.Phase = 'stabilizing'
        if ($id -in $State.Hold) {
            $State.Handled = $true
            $State.Phase = 'held'
        }
    } elseif ($Activation -cne $State.Arrival) {
        $State.Handled = $true
        $State.Phase = 'policy_changed'
    } elseif ($Changed -and !$State.Handled) {
        $State.Since = $Now
    }
    return [bool](!$State.Handled -and $Now - $State.Since -ge 5000)
}

function Invoke-NetworkVisit($State) {
    # Consume a visit before doing I/O. A rejected or expired trial never triggers a delayed switch.
    $State.Handled = $true
    $State.Phase = 'checking'
    try {
        if (!$State.Arrival) { $State.Phase = 'unavailable'; return }
        $proposal = Invoke-NetworkOperation CheckNetwork $State.Id $false '' -Arrival $State.Arrival
        if (!$proposal.Automatic) { $State.Phase = $proposal.Result; return }
        $State.Phase = 'applying'
        $receipt = Invoke-NetworkOperation ApplyNetwork $State.Id $true $proposal.Review.ReviewToken -Arrival $State.Arrival
        $State.Phase = $receipt.Result
        if ($receipt.Generation) { $State.Arrival = Get-ActivationValue 'ActiveDeploymentV3' }
    } catch {
        $State.Phase = switch ([string]$_.Exception.Data['GoodbyeDPICode']) {
            'trial_pending' { 'trial_pending' }
            'stale_generation' { 'policy_changed' }
            default { 'failed' }
        }
        $State.Reason = $_.Exception.Message
    }
}
