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
        $entry = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($entry.Schema -ne 1 -or $entry.NetworkId -cnotmatch '^[a-f0-9]{32}$' -or
            $file.Name -cne "network-$($entry.NetworkId).json" -or $entry.PolicyId -cnotmatch '^[a-f0-9]{32}$' -or
            $entry.Digest -cnotmatch '^[a-f0-9]{64}$' -or $entry.Automatic -isnot [bool]) {
            throw 'Invalid network binding.'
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

function Invoke-NetworkOperation([string] $Mode, [string] $Id, [bool] $Auto, [string] $Token) {
    Assert-Directory $root
    Assert-ProtectedRoot $root
    $held = [IO.File]::Open((Join-Path $root 'manage.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    try {
        if (Test-Path -LiteralPath $journal) { throw 'Recover the pending deployment before managing networks.' }
        $bindings = @(Get-NetworkBindings)
        if ($Mode -eq 'Networks') {
            return [pscustomobject]@{ SchemaVersion = 1; Connected = @(Get-ConnectedNetworks); Bindings = $bindings }
        }
        if ($Mode -eq 'UnbindNetwork') {
            if ($Id -cnotmatch '^[a-f0-9]{32}$') { throw 'Specify the local network ID.' }
            [IO.File]::Delete((Join-Path $root "network-$Id.json"))
            return [pscustomobject]@{ NetworkId = $Id; Result = 'unbound' }
        }
        $networks = @(Get-ConnectedNetworks)
        if ($networks.Count -ne 1 -or ($Id -and $networks[0].Id -cne $Id)) {
            throw 'Connect to exactly one network and wait for it to stabilize.'
        }
        $Id = $networks[0].Id
        $service = Get-ManagedService
        $active = Get-Deployment $service
        if ($active.Format -ne 3) { throw 'A managed v3 policy is required.' }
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
                Schema = 1; NetworkId = $Id; PolicyId = $active.PolicyId; Automatic = $Auto
                Digest = Get-ReviewDigest (Get-PolicyHashes $active.PolicyId); Phase = 'committed'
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
                Automatic = $binding.Automatic -and $review.LiveActivation
            }
        }
        if ($Mode -ne 'ApplyNetwork' -or !$Token -or $Token -cne $review.ReviewToken) {
            Throw-ManagementError 'stale_review' 'Review the current network and policy again.'
        }
        if ($Auto -and (!$binding.Automatic -or !$review.LiveActivation)) {
            throw 'Automatic switching requires explicit authorization and a live-compatible policy.'
        }
        $latest = @(Get-ConnectedNetworks)
        if ($latest.Count -ne 1 -or $latest[0].Id -cne $Id) { throw 'Network changed during review.' }
        $candidate = [pscustomobject]@{ Format = 3; BuildId = $active.BuildId; PolicyId = $binding.PolicyId
                                        Generation = New-PolicyGeneration }
        $operation = [pscustomobject]@{ Result = $null; RequestedGeneration = $null; LiveActivation = $null; Recovery = "none" }
        Switch-Deployment $service $candidate -Live:$review.LiveActivation
        [pscustomobject]@{ Result = $operation.Result; Generation = $operation.RequestedGeneration; NetworkId = $Id }
    } finally { $held.Dispose() }
}

function Update-NetworkObservation($State, $Connected, [long] $Now) {
    $id = if ($Connected.Count -eq 1) { $Connected[0].Id }
    if (!$id -or $id -cne $State.Id) {
        $State.Id = $id
        $State.Since = $Now
        $State.Handled = $false
    }
    return [bool]($id -and $Now - $State.Since -ge 5000 -and !$State.Handled)
}

function Show-NetworkMonitor {
    Add-Type -AssemblyName System.Windows.Forms
    $form = New-Object Windows.Forms.Form
    $timer = New-Object Windows.Forms.Timer
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $state = @{ Id = $null; Since = 0; Handled = $false; Ready = $false }
    try {
        $form.Text = 'GoodbyeDPI networks'
        $form.StartPosition = 'CenterScreen'
        $form.ClientSize = [Drawing.Size]::new(510,230)
        $form.FormBorderStyle = 'FixedDialog'
        $form.MaximizeBox = $false
        $caption = New-Object Windows.Forms.Label
        $caption.SetBounds(15,16,480,42)
        $caption.UseMnemonic = $false
        $detail = New-Object Windows.Forms.Label
        $detail.SetBounds(15,62,480,45)
        $detail.Text = 'Checking network...'
        $automaticBox = New-Object Windows.Forms.CheckBox
        $automaticBox.SetBounds(15,109,480,26)
        $automaticBox.Text = 'Allow automatic live switching for this binding (optional)'
        $hint = New-Object Windows.Forms.Label
        $hint.SetBounds(15,188,480,32)
        $hint.Text = 'Monitoring runs while this window is open. Closing it keeps your bindings.'
        $form.Controls.AddRange(@($caption,$detail,$automaticBox,$hint))
        $buttons = @()
        foreach ($label in 'Bind active policy','Review switch...','Unbind') {
            $button = New-Object Windows.Forms.Button
            $button.SetBounds((15 + 162 * $buttons.Count),143,152,32)
            $button.Text = $label
            $button.Enabled = $false
            $buttons += $button
            $form.Controls.Add($button)
        }
        $timer.Interval = 2000
        $timer.add_Tick({
            try {
                $connected = @()
                $connected = @(Get-ConnectedNetworks)
                $oldId = $state.Id
                $due = Update-NetworkObservation $state $connected $clock.ElapsedMilliseconds
                if ($oldId -cne $state.Id) { $automaticBox.Checked = $false }
                $state.Ready = $due -or $state.Handled
                foreach ($b in $buttons) { $b.Enabled = $state.Ready }
                $caption.Text = if ($state.Id) { "$($connected[0].Name)   /   $($state.Id)" }
                                else { 'No unique connected Windows network profile.' }
                if (!$state.Ready) { $detail.Text = 'Waiting for one stable connection...' }
                if ($due) {
                    $proposal = Invoke-NetworkOperation CheckNetwork $state.Id $false ''
                    if ($proposal.Automatic) {
                        $proposal = Invoke-NetworkOperation ApplyNetwork $state.Id $true $proposal.Review.ReviewToken
                    }
                    $detail.Text = "Network policy: $($proposal.Result)"
                    $state.Handled = $proposal.Result -ne 'stopped'
                }
            } catch {
                $detail.Text = $_.Exception.Message
                if (!$connected.Count) { $null = Update-NetworkObservation $state @() $clock.ElapsedMilliseconds }
                foreach ($b in $buttons) { $b.Enabled = $false }
                $buttons[2].Enabled = [bool]$state.Id
            }
        })
        $buttons[0].add_Click({
            try {
                $entry = Invoke-NetworkOperation BindNetwork $state.Id $automaticBox.Checked ''
                $detail.Text = "Bound the active policy. Automatic: $($entry.Automatic)"
            } catch { $detail.Text = $_.Exception.Message }
        })
        $buttons[1].add_Click({
            $timer.Stop()
            try {
                $proposal = Invoke-NetworkOperation CheckNetwork $state.Id $false ''
                if ($proposal.Review -and (Confirm-PolicyChange $proposal.Review)) {
                    $proposal = Invoke-NetworkOperation ApplyNetwork $state.Id $false $proposal.Review.ReviewToken
                }
                $detail.Text = "Network policy: $($proposal.Result)"
            } catch { $detail.Text = $_.Exception.Message }
            finally { $timer.Start() }
        })
        $buttons[2].add_Click({
            try {
                $null = Invoke-NetworkOperation UnbindNetwork $state.Id $false ''
                $automaticBox.Checked = $false
                $detail.Text = 'Network unbound.'
            } catch { $detail.Text = $_.Exception.Message }
        })
        $timer.Start()
        [void]$form.ShowDialog()
    } finally { $timer.Dispose(); $form.Dispose() }
}
