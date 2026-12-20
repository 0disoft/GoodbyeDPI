function Update-NetworkList($List, $Connected, $Bindings, $State) {
    $selected = if ($List.SelectedItems.Count) { $List.SelectedItems[0].Tag.Id }
    $rows = @{}
    foreach ($profile in $Connected) {
        $rows[$profile.Id] = @{ Id = $profile.Id; Name = $profile.Name; Online = $true }
    }
    foreach ($binding in $Bindings) {
        $key = $binding.NetworkId
        if (!$rows[$key]) { $rows[$key] = @{ Id = $key; Online = $false } }
        $rows[$key].Binding = $binding
    }
    $List.BeginUpdate()
    try {
        $List.Items.Clear()
        foreach ($row in $rows.Values | Sort-Object @{Expression = {$_.Online}; Descending = $true},Id) {
            $bound = $row.Binding
            $name = if ($bound.Alias) { $bound.Alias } elseif ($row.Name) { $row.Name } else { $row.Id.Substring(0,8) }
            $policy = if ($bound.PolicyLabel) { $bound.PolicyLabel } elseif ($bound) { $bound.PolicyId.Substring(0,8) } else { '-' }
            $mode = if (!$bound) { '-' } elseif ($bound.Automatic) { 'Automatic' } else { 'Review' }
            $online = if ($row.Online) { 'Connected' } else { 'Offline' }
            $item = $List.Items.Add([string]$name)
            $item.Tag = $row
            $item.ToolTipText = "Windows profile: $($row.Name) $($row.Id)   Policy: $($bound.PolicyId)"
            foreach ($value in $online,$policy,$mode,$State.Results[$row.Id]) { [void]$item.SubItems.Add([string]$value) }
            if ($row.Id -ceq $selected -or (!$selected -and $row.Id -ceq $State.Id)) { $item.Selected = $true }
        }
    } finally { $List.EndUpdate() }
}

function Show-NetworkMonitor {
    Add-Type -AssemblyName System.Windows.Forms
    $owner = $show = $watch = $null
    $form = New-Object Windows.Forms.Form
    $timer = New-Object Windows.Forms.Timer
    $events = @()
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $state = @{ Id = $null; Since = 0; Handled = $false; Next = 0; Results = @{}; Phase = 'starting' }
    try {
        if ($TrayProcessId) {
            $owner = [Diagnostics.Process]::GetProcessById($TrayProcessId)
            if ($owner.SessionId -ne [Diagnostics.Process]::GetCurrentProcess().SessionId -or $owner.HasExited) {
                throw 'Tray session ended.'
            }
            $show = [Threading.EventWaitHandle]::OpenExisting("Local\GoodbyeDPI.ShowNetworks.$TrayProcessId")
        }
        try { $watch = [IO.File]::Open((Join-Path $root 'network-watch.lock'),'OpenOrCreate','ReadWrite','None') }
        catch [IO.IOException] {
            [void][Windows.Forms.MessageBox]::Show('A network monitor is already running. Open Networks from its tray menu.','GoodbyeDPI')
            return
        }
        $form.Text = 'GoodbyeDPI networks'
        $form.StartPosition = 'CenterScreen'
        $form.ClientSize = [Drawing.Size]::new(734,404)
        $form.FormBorderStyle = 'FixedDialog'
        $form.MaximizeBox = $false
        $detail = New-Object Windows.Forms.Label
        $detail.SetBounds(14,12,706,38)
        $detail.UseMnemonic = $false
        $detail.Text = 'Checking network...'
        $list = New-Object Windows.Forms.ListView
        $list.SetBounds(14,53,706,162)
        $list.View = 'Details'
        $list.FullRowSelect = $true
        $list.HideSelection = $false
        $list.MultiSelect = $false
        $list.ShowItemToolTips = $true
        foreach ($column in @(@('Network',163),@('Status',95),@('Policy',145),@('Mode',100),@('Session result',172))) {
            [void]$list.Columns.Add($column[0],$column[1])
        }
        $labels = New-Object Windows.Forms.Label
        $labels.SetBounds(14,222,706,19)
        $labels.Text = 'Network alias                                      Policy label (for the active policy you bind)'
        $aliasBox = New-Object Windows.Forms.TextBox
        $aliasBox.SetBounds(14,242,198,25)
        $labelBox = New-Object Windows.Forms.TextBox
        $labelBox.SetBounds(224,242,220,25)
        $aliasBox.MaxLength = $labelBox.MaxLength = 64
        $automatic = New-Object Windows.Forms.CheckBox
        $automatic.SetBounds(458,241,265,26)
        $automatic.Text = 'Allow automatic live switching'
        $background = New-Object Windows.Forms.CheckBox
        $background.SetBounds(14,322,700,24)
        $background.Enabled = [bool]$owner
        $background.Text = if ($owner) { 'Keep monitoring when closed. Reopen from the tray menu. Exiting the tray stops monitoring.' }
                           else { 'Open Networks from the GoodbyeDPI tray menu to enable background monitoring.' }
        $hint = New-Object Windows.Forms.Label
        $hint.SetBounds(14,353,705,44)
        $hint.Text = 'Bind saves the active policy and the options above. Hover over a row for IDs. Automatic changes require one stable connection. Manual changes are kept until the next visit.'
        $form.Controls.AddRange(@($detail,$list,$labels,$aliasBox,$labelBox,$automatic,$background,$hint))
        $buttons = @()
        foreach ($caption in 'Bind active policy','Review switch...','Unbind','Refresh','Stop monitoring') {
            $button = New-Object Windows.Forms.Button
            $button.SetBounds((14 + 142 * $buttons.Count),278,134,32)
            $button.Text = $caption
            $buttons += $button
            $form.Controls.Add($button)
        }
        $selection = {
            $row = if ($list.SelectedItems.Count) { $list.SelectedItems[0].Tag }
            $buttons[0].Enabled = $row.Online -and ($state.Phase -notin 'stabilizing','failed','starting')
            $buttons[1].Enabled = $row.Online -and $row.Binding -and $state.Phase -ne 'stabilizing'
            $buttons[2].Enabled = [bool]$row.Binding
            $automatic.Enabled = $row.Online -and $state.Id -ceq $row.Id
            if ($row.Id -cne $state.Editing) {
                $state.Editing = $row.Id
                $aliasBox.Text = [string]$row.Binding.Alias
                $labelBox.Text = [string]$row.Binding.PolicyLabel
                $automatic.Checked = $automatic.Enabled -and [bool]$row.Binding.Automatic
            }
        }
        $list.add_SelectedIndexChanged({ if (!$state.Refreshing) { & $selection } })
        & $selection
        $perform = {
            param($sender,$eventArgs)
            if (!$list.SelectedItems.Count) { return }
            $row = $list.SelectedItems[0].Tag
            $timer.Stop()
            try {
                if ($sender -eq $buttons[0]) {
                    $null = Invoke-NetworkOperation BindNetwork $row.Id $automatic.Checked '' $aliasBox.Text $labelBox.Text
                    $result = 'bound'
                } elseif ($sender -eq $buttons[1]) {
                    $proposal = Invoke-NetworkOperation CheckNetwork $row.Id $false ''
                    $result = $proposal.Result
                    if ($proposal.Review) {
                        $result = 'declined'
                        if (Confirm-PolicyChange $proposal.Review) {
                            $result = (Invoke-NetworkOperation ApplyNetwork $row.Id $false $proposal.Review.ReviewToken).Result
                        }
                    }
                } else {
                    $null = Invoke-NetworkOperation UnbindNetwork $row.Id $false ''
                    $result = 'unbound'
                }
                if (!$state.Id) { $state.Hold = @($list.Items | Where-Object { $_.Tag.Online } | ForEach-Object { $_.Tag.Id }) }
                $state.Results[$row.Id] = $result
                $state.Editing = $null
                if ($row.Id -ceq $state.Id) {
                    $state.Handled = $true
                    $state.Phase = $result
                    $state.Arrival = Get-ActivationValue 'ActiveDeploymentV3'
                }
                $state.Next = 0
            } catch {
                $detail.Text = $_.Exception.Message
                $state.Results[$row.Id] = 'failed'
            } finally { $timer.Start() }
        }
        foreach ($button in $buttons[0..2]) { $button.add_Click($perform) }
        $buttons[3].add_Click({ $state.Next = 0 })
        $buttons[4].add_Click({ $background.Checked = $false; $form.Close() })
        $form.add_FormClosing({
            param($sender,$reason)
            if ($background.Checked -and $reason.CloseReason -eq 'UserClosing' -and !$owner.HasExited) {
                $reason.Cancel = $true
                $form.Hide()
            }
        })

        # Queue notifications without running PowerShell on foreign callback threads.
        foreach ($source in @(@([Net.NetworkInformation.NetworkChange],'NetworkAddressChanged'),
                              @([Net.NetworkInformation.NetworkChange],'NetworkAvailabilityChanged'),
                              @([Microsoft.Win32.SystemEvents],'PowerModeChanged'))) {
            $key = 'GoodbyeDPI.' + [guid]::NewGuid().ToString('N')
            try {
                Register-ObjectEvent -InputObject $source[0] -EventName $source[1] -SourceIdentifier $key | Out-Null
                $events += $key
            } catch { Write-Verbose "Network event unavailable: $_" }
        }
        $timer.Interval = 1000
        $timer.add_Tick({
            try {
                if ($owner -and $owner.HasExited) { $background.Checked = $false; $form.Close(); return }
                if ($show -and $show.WaitOne(0)) {
                    $form.Show()
                    $form.WindowState = 'Normal'
                    $form.Activate()
                    $state.Next = 0
                }
                $changed = $false
                foreach ($eventItem in Get-Event | Where-Object { $_.SourceIdentifier -in $events }) {
                    Remove-Event -EventIdentifier $eventItem.EventIdentifier
                    $changed = $true
                }
                $now = $clock.ElapsedMilliseconds
                if (!$changed -and $now -lt $state.Next) { return }
                $state.Refreshing = $true
                $connected = @(Get-ConnectedNetworks)
                $activation = Get-ActivationValue 'ActiveDeploymentV3'
                $prior = $state.Id
                $due = Update-NetworkObservation $state $connected $clock.ElapsedMilliseconds $activation -Changed:$changed
                if ($prior -cne $state.Id) {
                    $state.Editing = $null
                    $list.SelectedItems.Clear()
                }
                if ($due) {
                    # Leave notifications received during the query queued for a fresh observation next tick.
                    if (Get-Event | Where-Object { $_.SourceIdentifier -in $events }) { return }
                    $state.Reason = $null
                    Invoke-NetworkVisit $state
                    $state.Results[$state.Id] = $state.Phase
                    if (!$form.Visible -and $state.Phase -in 'suggested','failed') { $form.Show() }
                }
                $state.Next = if ($state.Phase -eq 'stabilizing') { $state.Since + 5000 } else { $now + 60000 }
                $detail.Text = switch ($state.Phase) {
                    'held' { 'Existing selection kept. Review manually to change policy.' }
                    'stabilizing' { 'Waiting for five stable seconds...' }
                    'multiple' { 'Multiple networks. Select a connected profile to review manually.' }
                    'disconnected' { 'No connected Windows profile. Saved bindings are available below.' }
                    'policy_changed' { 'Policy changed. Automatic switching paused until the next connection.' }
                    'trial_pending' { 'Temporary policy in progress. Review manually after it ends.' }
                    'failed' { $state.Reason }
                    'suggested' { 'A different policy is bound. Select Review switch to inspect the changes.' }
                    default { "Network policy: $($state.Phase)" }
                }
                Update-NetworkList $list $connected @(Get-NetworkBindings) $state
                & $selection
            } catch {
                $detail.Text = $_.Exception.Message
                $state.Next = $clock.ElapsedMilliseconds + 15000
                $state.Since = $clock.ElapsedMilliseconds
                if (!$form.Visible) { $form.Show() }
                foreach ($b in $buttons[0..2]) { $b.Enabled = $false }
            } finally { $state.Refreshing = $false }
        })
        $timer.Start()
        [Windows.Forms.Application]::Run($form)
    } finally {
        $timer.Dispose()
        foreach ($key in $events) {
            Unregister-Event -SourceIdentifier $key -ErrorAction SilentlyContinue
            Remove-Event -SourceIdentifier $key -ErrorAction SilentlyContinue
        }
        $form.Dispose()
        if ($show) { $show.Dispose() }
        if ($owner) { $owner.Dispose() }
        if ($watch) { $watch.Dispose() }
    }
}
