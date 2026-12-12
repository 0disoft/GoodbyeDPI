# Exercise the native dialogs in a disposable interactive Windows session.
param([Parameter(Mandatory)][string] $Control)
$ErrorActionPreference = 'Stop'
if (!('DashboardTest' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public class DashboardTest {
    [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr hwnd, int id);
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern IntPtr GetLastActivePopup(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern bool PostMessage(IntPtr hwnd, int msg, int id, IntPtr data);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int SendMessage(IntPtr hwnd, int msg, int id, string value);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string name, string title);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int SendMessage(IntPtr hwnd, int msg, int id, StringBuilder value);
    public delegate bool Callback(IntPtr hwnd, IntPtr context);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr hwnd, Callback callback, IntPtr context);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr hwnd, StringBuilder value, int count);
    [DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr hwnd);
    public static IntPtr FileName(IntPtr hwnd) {
        IntPtr edit=IntPtr.Zero;
        EnumChildWindows(hwnd, delegate(IntPtr child, IntPtr unused) {
            StringBuilder name=new StringBuilder(256);
            GetClassName(child,name,name.Capacity);
            if(name.ToString()=="Edit" && IsWindowVisible(child) && IsWindowEnabled(child)) {
                edit=child;
                return false;
            }
            return true;
        },IntPtr.Zero);
        return edit;
    }
    public static string Read(IntPtr hwnd) {
        StringBuilder value = new StringBuilder(90000);
        SendMessage(hwnd, 13, value.Capacity, value);
        return value.ToString();
    }
}
'@
}
function Wait-Condition([scriptblock]$Check) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (!(& $Check)) {
        if ($app.HasExited -or $timer.Elapsed.TotalSeconds -gt 15) { throw "Dashboard timeout: $Check" }
        Start-Sleep -Milliseconds 80
    }
}
function Send-Command($Window, $Id) {
    [uint32]$ownerId = 0
    [void][DashboardTest]::GetWindowThreadProcessId($Window,[ref]$ownerId)
    if ($ownerId -ne $app.Id -or ![DashboardTest]::PostMessage($Window,273,$Id,[IntPtr]::Zero)) {
        throw 'Unexpected control owner.'
    }
}
function Read-Field($Window, $Id) { [DashboardTest]::Read([DashboardTest]::GetDlgItem($Window,$Id)) }
function Write-Field($Window, $Id, $Value) {
    $target = [DashboardTest]::GetDlgItem($Window,$Id)
    $result = [DashboardTest]::SendMessage($target,12,0,[string]$Value)
    $actual = Read-Field $Window $Id
    if (!$result -or $actual -cne $Value) { throw "Cannot enter $Id. HWND=$target result=$result expected=$Value actual=$actual" }
}
function Choose-File([int]$Action, [string]$Path) {
    Send-Command $main $Action
    Wait-Condition {
        $child = [DashboardTest]::GetLastActivePopup($main)
        $child -ne $main -and [DashboardTest]::IsWindowVisible($child) -and ![DashboardTest]::IsWindowEnabled($main)
    }
    $picker = [DashboardTest]::GetLastActivePopup($main)
    Wait-Condition { [DashboardTest]::GetDlgItem($picker,1) -ne [IntPtr]::Zero }
    Wait-Condition { [DashboardTest]::FileName($picker) -ne [IntPtr]::Zero }
    $box = [DashboardTest]::FileName($picker)
    if (!$box -or ![DashboardTest]::SendMessage($box,12,0,$Path)) { throw 'Cannot set policy path.' }
    Send-Command $picker 1
    Wait-Condition { ![DashboardTest]::IsWindow($picker) -and [DashboardTest]::IsWindowEnabled($main) }
}
$info = [Diagnostics.ProcessStartInfo]::new((Resolve-Path -LiteralPath $Control).Path, '--dashboard')
$info.UseShellExecute = $false
$app = [Diagnostics.Process]::Start($info)
try {
    Wait-Condition { $app.Refresh(); $app.MainWindowHandle -ne [IntPtr]::Zero }
    $main = $app.MainWindowHandle
    Wait-Condition { (Read-Field $main 324) -like 'No rules*' }
    if ([version](Get-Item -LiteralPath $Control).VersionInfo.ProductVersion -ge [version]'2.9' -and
        ![DashboardTest]::IsWindowEnabled([DashboardTest]::GetDlgItem($main,336))) {
        throw 'Installation diagnostics should be available without an installed service.'
    }
    $folder = Split-Path -Parent (Resolve-Path -LiteralPath $Control).Path
    if ([version](Get-Item -LiteralPath $Control).VersionInfo.ProductVersion -ge [version]'2.9' -and
        (Test-Path -LiteralPath (Join-Path $folder 'package-manifest.json'))) {
        Send-Command $main 336
        Wait-Condition {
            $child = [DashboardTest]::GetLastActivePopup($main)
            $child -ne $main -and [DashboardTest]::IsWindowVisible($child) -and ![DashboardTest]::IsWindowEnabled($main)
        }
        $prompt = [DashboardTest]::GetLastActivePopup($main)
        if ([DashboardTest]::Read($prompt) -ne 'Installation diagnostics' -or
            ![DashboardTest]::IsWindowEnabled([DashboardTest]::GetDlgItem($prompt,7))) {
            throw 'Expected a cancellable diagnostic confirmation.'
        }
        Send-Command $prompt 7
        Wait-Condition { ![DashboardTest]::IsWindow($prompt) -and [DashboardTest]::IsWindowEnabled($main) }
    }
    function Visible-Control($Id) { [DashboardTest]::IsWindowVisible([DashboardTest]::GetDlgItem($main,$Id)) }
    Wait-Condition { (Visible-Control 347) -and !(Visible-Control 319) -and (Read-Field $main 348) -like '*Ready*' }
    Send-Command $main 344
    Wait-Condition { (Visible-Control 346) -and (Visible-Control 335) -and !(Visible-Control 347) }
    Send-Command $main 343
    Wait-Condition { (Visible-Control 319) -and !(Visible-Control 346) }
    foreach ($name in 'general','narrow') {
        Send-Command $main 319
        Wait-Condition {
        $child = [DashboardTest]::GetLastActivePopup($main)
        $child -ne $main -and [DashboardTest]::IsWindowVisible($child) -and ![DashboardTest]::IsWindowEnabled($main)
    }
        $dialog = [DashboardTest]::GetLastActivePopup($main)
        Wait-Condition { [DashboardTest]::GetDlgItem($dialog,328) -ne [IntPtr]::Zero -and [DashboardTest]::IsWindowEnabled($dialog) }
        Write-Field $dialog 328 $name
        Write-Field $dialog 331 'not a hostname'
        Send-Command $dialog 1
        try { Wait-Condition { (Read-Field $dialog 333) -like '*valid include*' } }
        catch { throw "Expected invalid domain diagnostic. Got $(Read-Field $dialog 333)" }
        $domain = if ($name -eq 'general') { 'example.test' } else { 'child.example.test' }
        Write-Field $dialog 331 $domain
        Send-Command $dialog 1
        Wait-Condition { ![DashboardTest]::IsWindow($dialog) -and [DashboardTest]::IsWindowEnabled($main) }
    }
    Wait-Condition { (Read-Field $main 324) -like '*narrow: fully shadowed*general*' }
    if ([version](Get-Item -LiteralPath $Control).VersionInfo.ProductVersion -ge [version]'2.11') {
        Send-Command $main 337
        Wait-Condition { [DashboardTest]::GetLastActivePopup($main) -ne $main }
        $trace = [DashboardTest]::GetLastActivePopup($main)
        Wait-Condition { [DashboardTest]::GetDlgItem($trace,339) -ne [IntPtr]::Zero }
        Write-Field $trace 339 'child.example.test'
        Send-Command $trace 1
        Wait-Condition { (Read-Field $trace 341) -like '*Decision: general*First matching rule*' }
        Write-Field $trace 339 'outside.test'
        Send-Command $trace 1
        Wait-Condition { (Read-Field $trace 341) -like '*Unmatched default*Outside include list*' }
        Send-Command $trace 2
        Wait-Condition { ![DashboardTest]::IsWindow($trace) }
    }
    Send-Command $main 342
    Wait-Condition { (Read-Field $main 347) -like '*unsaved changes*' -and (Visible-Control 347) }
    Send-Command $main 343
    Wait-Condition { (Visible-Control 319) -and (Read-Field $main 324) -like '*narrow: fully shadowed*' }
    Send-Command $main 322
    Wait-Condition { (Read-Field $main 324) -like '*general: overlaps narrow*' }
    if ([DashboardTest]::IsWindowEnabled([DashboardTest]::GetDlgItem($main,326))) { throw 'Unsaved draft may be applied.' }
    $copy = Join-Path $env:TEMP ('gdpi-draft-' + [guid]::NewGuid().ToString('N'))
    Choose-File 314 $copy
    $file = Join-Path $copy 'policy.ini'
    Wait-Condition { (Read-Field $main 325) -eq $copy -and (Test-Path -LiteralPath $file) }
    Send-Command $main 312
    Wait-Condition { (Read-Field $main 324) -like 'No rules*' }
    Choose-File 313 $file
    Wait-Condition { (Read-Field $main 324) -like '*general: overlaps narrow*' }
    $large = Join-Path $copy 'large.ini'
    $lines = @('version = 3','activation = next-evaluation','preset = default','unmatched = pass')
    $lines += foreach ($i in 1..256) {
        "[policy row-$i]", "priority = $i", 'protocol = http', 'mode = pass', 'include = rule-01-include.txt'
    }
    $lines | Set-Content -LiteralPath $large -Encoding ASCII
    Choose-File 313 $large
    Wait-Condition { (Read-Field $main 324) -like '*row-256: fully shadowed*row-1*' }
    if ([DashboardTest]::IsWindowEnabled([DashboardTest]::GetDlgItem($main,319))) { throw 'Enabled add at capacity.' }
    Send-Command $main 323
    Wait-Condition { (Read-Field $main 324) -like '*row-256: fully shadowed*row-2*' }
    Send-Command $main 322
    Wait-Condition { (Read-Field $main 324) -like '*row-256: fully shadowed*row-1*' }
    Send-Command $main 312
    Wait-Condition {
        $child = [DashboardTest]::GetLastActivePopup($main)
        $child -ne $main -and [DashboardTest]::IsWindowVisible($child) -and
            [DashboardTest]::GetDlgItem($child,6) -ne [IntPtr]::Zero -and ![DashboardTest]::IsWindowEnabled($main)
    }
    Send-Command ([DashboardTest]::GetLastActivePopup($main)) 6
    Wait-Condition { (Read-Field $main 324) -like 'No rules*' }
    Choose-File 313 $file
    Wait-Condition { (Read-Field $main 324) -like '*general: overlaps narrow*' }
    Send-Command $main 323
    Wait-Condition { (Read-Field $main 324) -like '*narrow: fully shadowed*general*' }
    Send-Command $main 2
    Wait-Condition {
        $child = [DashboardTest]::GetLastActivePopup($main)
        $child -ne $main -and [DashboardTest]::IsWindowVisible($child) -and ![DashboardTest]::IsWindowEnabled($main)
    }
    Send-Command ([DashboardTest]::GetLastActivePopup($main)) 6
    if (!$app.WaitForExit(5000) -or $app.ExitCode) { throw 'Dashboard did not exit normally.' }
    'Dashboard rule validation, insertion, shadowing, reordering, save, reopen and discard passed.'
} finally {
    if (!$app.HasExited) { $app.Kill() }
    $app.Dispose()
}
