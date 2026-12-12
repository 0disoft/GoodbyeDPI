function Show-RepairDialog([string] $Manager) {
    $plan = & $Manager PreviewRepair
    if (!$plan.Files.Count -and !$plan.RegisterService) {
        [void][Windows.Forms.MessageBox]::Show('Package hashes and service registration match the deployment.','Installation check')
        return
    }
    $details = @("Installed: $($plan.Version) ($($plan.Architecture))", "Service: $($plan.ServiceState)")
    if ($plan.RegisterService) { $details += 'Recreate missing service registration (manual, stopped).' }
    foreach ($name in $plan.Files.Keys) {
        $reason = if ($plan.Files[$name] -eq 'missing') { 'missing' } else { 'checksum mismatch' }
        $details += "$name - $reason"
    }
    $details += 'Select the original extracted package to restore these items. Close applications using affected files first.'
    if ([Windows.Forms.MessageBox]::Show(($details -join [Environment]::NewLine),'Repair plan','OKCancel') -ne 'OK') { return }
    $picker = New-Object Windows.Forms.FolderBrowserDialog
    try {
        $picker.Description = 'Choose the original extracted GoodbyeDPI package'
        if ($picker.ShowDialog() -ne 'OK') { return }
        $details += "Source: $($picker.SelectedPath)"
        if ([Windows.Forms.MessageBox]::Show(($details -join [Environment]::NewLine),'Apply repair?','YesNo','Question','Button2') -ne 'Yes') { return }
        $null = & $Manager Repair -PackageDirectory $picker.SelectedPath -ExpectedReview $plan.ReviewToken
        [void][Windows.Forms.MessageBox]::Show('Repair completed. Policy and deployment history preserved.','GoodbyeDPI')
    } finally { $picker.Dispose() }
}

function Invoke-OfficialUpdate([string] $Manager, [switch] $CheckOnly) {
    $active = Get-Deployment (Get-ManagedService)
    if ($active.Format -ne 3) { throw 'A managed v3 service is required.' }
    $build = Get-Paths $active.BuildId
    Assert-Directory $build.Directory
    Test-ReleasePayload $build -RequireManifest
    $installed = Get-Content -LiteralPath (Join-Path $build.Directory $manifestName) -Raw | ConvertFrom-Json
    $generation = [Convert]::ToUInt64($active.Generation,16).ToString()
    $work = Join-Path $root ('download-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $metadata = Join-Path $work 'latest.json'
        Save-OfficialFile 'https://api.github.com/repos/0disoft/GoodbyeDPI/releases/latest' $metadata 2MB
        $offer = Get-OfficialRelease $installed (Get-Content -LiteralPath $metadata -Raw -Encoding UTF8 | ConvertFrom-Json)
        if ($CheckOnly) { return $offer }
        $heading = "Installed: $($offer.Installed)   GitHub Latest: $($offer.Latest)   $($offer.Architecture)"
        if (!$offer.Available) {
            [void][Windows.Forms.MessageBox]::Show($heading + [Environment]::NewLine + 'No newer stable release.','GoodbyeDPI')
            return
        }
        $notes = $offer.Notes
        if ($notes.Length -gt 900) { $notes = $notes.Substring(0,900) + '...' }
        $question = @($heading,$offer.Page,'',$notes,'','Download and verify this package?') -join [Environment]::NewLine
        if ([Windows.Forms.MessageBox]::Show($question,'Download update?','YesNo','Question','Button2') -ne 'Yes') { return }
        $package = Receive-OfficialRelease $offer $work
        $publisher = $package.Publisher
        $options = @{ PackageDirectory = $package.Directory; ExpectedGeneration = $generation }
        if (!$publisher) {
            $publisher = 'UNSIGNED'
            if ([Windows.Forms.MessageBox]::Show('No Authenticode publisher. SHA-256 alone cannot authenticate the author. Allow unsigned package validation?',
                'Unsigned package','YesNo','Warning','Button2') -ne 'Yes') { return }
            $options.AllowUnsigned = $true
        }
        $review = & $Manager PreviewUpdate @options
        $summary = @($heading,"Authenticode: $publisher","Live verification: $($package.Evidence)","SHA-256: $($package.SHA256)",
                     "Source commit: $($package.SourceCommit)","Build provenance: $($package.Provenance)",
                     "Policy generation: $generation","Restart required: $($review.RestartRequired)",'Install this reviewed update?')
        if ([Windows.Forms.MessageBox]::Show(($summary -join [Environment]::NewLine),'Install update?','YesNo','Question','Button2') -ne 'Yes') { return }
        $receipt = & $Manager Update @options -ExpectedReview $review.ReviewToken -Json | ConvertFrom-Json
        [void][Windows.Forms.MessageBox]::Show("Update $($receipt.Result). Generation $($receipt.RequestedGeneration).",'GoodbyeDPI')
    } finally {
        Assert-Directory $work
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}

function Show-Maintenance([string] $Manager) {
    Add-Type -AssemblyName System.Windows.Forms
    $form = New-Object Windows.Forms.Form
    try {
        $form.Text = 'GoodbyeDPI maintenance'
        $form.ClientSize = [Drawing.Size]::new(425,145)
        $form.FormBorderStyle = 'FixedDialog'
        $form.StartPosition = 'CenterScreen'
        $form.MaximizeBox = $false
        $status = New-Object Windows.Forms.Label
        $status.SetBounds(16,15,394,52)
        $status.Text = 'Check the latest stable GitHub release or inspect local files and service registration. Downloads and changes require approval.'
        $update = New-Object Windows.Forms.Button
        $update.SetBounds(15,80,190,40)
        $update.Text = 'Check for updates...'
        $repair = New-Object Windows.Forms.Button
        $repair.SetBounds(220,80,190,40)
        $repair.Text = 'Diagnose and repair...'
        $form.Controls.AddRange(@($status,$update,$repair))
        $perform = {
            param($sender,$eventArgs)
            $update.Enabled = $repair.Enabled = $false
            $form.ControlBox = $false
            $status.Text = 'Checking installation. Please wait for the next prompt...'
            $form.Refresh()
            try {
                if ($sender -eq $update) { Invoke-OfficialUpdate $Manager }
                else { Show-RepairDialog $Manager }
            } catch {
                [void][Windows.Forms.MessageBox]::Show($_.Exception.Message,'Maintenance failed','OK','Error')
            } finally { $form.Close() }
        }
        $update.add_Click($perform)
        $repair.add_Click($perform)
        [void]$form.ShowDialog()
    } finally { $form.Dispose() }
}
