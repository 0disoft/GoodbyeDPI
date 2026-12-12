function Select-BackupGenerations([string[]] $Numbers, [switch] $Multiple) {
    $form = New-Object Windows.Forms.Form
    try {
        $form.Text = if ($Multiple) { 'Select policies to back up' } else { 'Select a policy to preview' }
        $form.StartPosition = 'CenterScreen'
        $form.ClientSize = [Drawing.Size]::new(410,355)
        $form.FormBorderStyle = 'FixedDialog'
        $form.MaximizeBox = $false
        $list = New-Object Windows.Forms.CheckedListBox
        $list.SetBounds(14,15,382,280)
        $list.CheckOnClick = $true
        foreach ($number in $Numbers) { [void]$list.Items.Add("Generation $number") }
        $ok = New-Object Windows.Forms.Button
        $ok.SetBounds(260,304,136,34)
        $ok.Text = if ($Multiple) { 'Save as...' } else { 'Preview changes' }
        $ok.Add_Click({
            $limit = if ($Multiple) { 32 } else { 1 }
            if (!$list.CheckedIndices.Count -or $list.CheckedIndices.Count -gt $limit) {
                [void][Windows.Forms.MessageBox]::Show("Select at least one generation and at most $limit.")
                return
            }
            $form.DialogResult = 'OK'
        })
        $form.Controls.AddRange(@($list,$ok))
        if ($form.ShowDialog() -eq 'OK') {
            foreach ($index in $list.CheckedIndices) { $Numbers[$index] }
        }
    } finally { $form.Dispose() }
}

function Show-Backups([string] $Manager) {
    Add-Type -AssemblyName System.Windows.Forms
    $choice = [Windows.Forms.MessageBox]::Show(
        "Yes - back up selected native policies and domain lists.$([Environment]::NewLine)No - preview and restore one policy from a file.",
        'Policy backups','YesNoCancel','Question','Button3')
    if ($choice -eq 'Cancel') { return }
    $save = $choice -eq 'Yes'
    $picker = if ($save) { New-Object Windows.Forms.SaveFileDialog } else { New-Object Windows.Forms.OpenFileDialog }
    try {
        $picker.Filter = 'Policy JSON (*.json)|*.json'
        if ($save) {
            $historyView = & $Manager History
            $choices = @($historyView.Snapshots | Where-Object Format -eq 3 | ForEach-Object Generation)
            $selected = @(Select-BackupGenerations $choices -Multiple)
            if (!$selected.Count) { return }
            $picker.Title = 'Choose a new file for the backup'
            $picker.OverwritePrompt = $false
        }
        if ($picker.ShowDialog() -ne 'OK') { return }
        $params = @{ BundlePath = $picker.FileName }
        if ($save) {
            $null = & $Manager ExportBundle @params -BackupGeneration $selected
            [void][Windows.Forms.MessageBox]::Show("Saved $($selected.Count) policies. Keep this file private.",'Backup complete')
            return
        }
        $doc = Read-SettingsDocument $picker.FileName
        if ($doc.PSObject.Properties['Policies']) {
            $number = Select-BackupGenerations @(Get-BackupGenerations $doc)
            if (!$number) { return }
            $params.Generation = $number
        }
        $plan = & $Manager PreviewImport @params
        if (!(Confirm-PolicyChange $plan)) { return }
        $receipt = & $Manager ImportBundle @params -ExpectedGeneration $plan.ActiveGeneration -ExpectedReview $plan.ReviewToken -Json | ConvertFrom-Json
        Show-PolicyResult $receipt ''
    } catch {
        [void][Windows.Forms.MessageBox]::Show($_.Exception.Message,'Policy backup or restore failed','OK','Error')
        throw
    } finally { $picker.Dispose() }
}
