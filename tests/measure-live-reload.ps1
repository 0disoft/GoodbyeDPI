# Run in a disposable elevated VM. The fixture replaces only the receive filter so
# the production service, reload worker and packet loop can process local TCP traffic.
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string] $PackageDirectory,
    [Parameter(Mandatory)][string] $LoadTestEngine,
    [ValidateRange(1,256)][int] $RuleCount = 1,
    [ValidateRange(4,1000)][int] $SwitchCount = 4
)

$ErrorActionPreference = 'Stop'
if (Get-Service -Name GoodbyeDPI -ErrorAction SilentlyContinue) {
    throw 'Use a fresh test VM without a GoodbyeDPI service.'
}
$engine = Get-Item -LiteralPath $LoadTestEngine
if ($engine.Name -cne 'goodbyedpi-load-test.exe') { throw 'Build the service-load-test target first.' }

Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

public sealed class PolicyLoadLane : IDisposable {
    private static readonly byte[] Request = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n");
    private static readonly byte[] Renamed = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nhoSt: example.test\r\n\r\n");
    private readonly TcpClient client, server;
    private readonly Thread worker;
    private volatile byte[] expected;
    private volatile Exception failure;
    private volatile bool stopping;
    private long verified;

    public PolicyLoadLane(TcpListener listener, bool renamed) {
        expected = renamed ? Renamed : Request;
        var endpoint = (IPEndPoint)listener.LocalEndpoint;
        client = new TcpClient(endpoint.AddressFamily);
        try {
            var connect = client.ConnectAsync(endpoint.Address, endpoint.Port);
            if (!connect.Wait(5000)) throw new TimeoutException("TCP connect timed out.");
            server = listener.AcceptTcpClient();
            foreach (TcpClient peer in new[] { client, server }) {
                peer.NoDelay = true;
                peer.SendTimeout = peer.ReceiveTimeout = 5000;
            }
            client.LingerState = new LingerOption(true, 0);
            worker = new Thread(Run) { IsBackground = true };
            worker.Start();
        } catch {
            client.Close();
            if (server != null) server.Close();
            throw;
        }
    }

    public long Verified {
        get {
            if (failure != null) throw new InvalidOperationException("Policy traffic verification failed.", failure);
            return Interlocked.Read(ref verified);
        }
    }

    public void BeginSwitch() { expected = null; }
    public void ConfirmSwitch(bool renamed) { expected = renamed ? Renamed : Request; }

    private void Run() {
        var received = new byte[Request.Length];
        try {
            NetworkStream upstream = client.GetStream(), downstream = server.GetStream();
            while (!stopping) {
                byte[] initial = expected;
                upstream.Write(Request, 0, Request.Length);
                for (int offset = 0; offset < received.Length; ) {
                    int read = downstream.Read(received, offset, received.Length - offset);
                    if (read == 0) throw new InvalidOperationException("TCP stream ended early.");
                    offset += read;
                }
                byte[] required = initial == expected ? initial : null;
                bool original = true, renamed = true;
                for (int i = 0; i < received.Length; ++i) {
                    original &= received[i] == Request[i];
                    renamed &= received[i] == Renamed[i];
                }
                if ((!original && !renamed) || (required == Request && !original) || (required == Renamed && !renamed))
                    throw new InvalidOperationException("Unexpected policy result on established TCP stream.");
                downstream.WriteByte(0x5a);
                if (upstream.ReadByte() != 0x5a) throw new InvalidOperationException("TCP return traffic changed.");
                Interlocked.Increment(ref verified);
                Thread.Sleep(2);
            }
        } catch (Exception error) { failure = error; }
    }

    public void Dispose() {
        stopping = true;
        bool stopped = worker.Join(6000);
        client.Close();
        server.Close();
        if (!stopped) {
            worker.Join(6000);
            throw new TimeoutException("The traffic worker did not stop.");
        }
        if (failure != null) throw new InvalidOperationException("Policy traffic verification failed.", failure);
    }
}
'@

$workspace = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ('gdpi-load-' + [Guid]::NewGuid().ToString('N')))
$bundle = Join-Path $workspace.FullName 'bundle'
Copy-Item -LiteralPath (Get-Item -LiteralPath $PackageDirectory).FullName -Destination $bundle -Recurse
$testExe = Join-Path $bundle 'goodbyedpi.exe'
$original = [Diagnostics.FileVersionInfo]::GetVersionInfo($testExe)
if ($engine.VersionInfo.ProductVersion -cne $original.ProductVersion) { throw 'Use a fixture built with the release binaries.' }
Copy-Item -LiteralPath $engine.FullName -Destination $testExe -Force
$manifestPath = Join-Path $bundle 'package-manifest.json'
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
$manifest.files.'goodbyedpi.exe' = (Get-FileHash -LiteralPath $testExe).Hash.ToLowerInvariant()
[IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 8))
$manager = Join-Path $bundle 'manage.ps1'
$control = Join-Path $bundle 'goodbyedpi-control.exe'
$settings = @('http-host-case','pass' | ForEach-Object {
    $directory = New-Item -ItemType Directory -Path (Join-Path $workspace.FullName $_)
    $lines = @('version = 3','activation = next-evaluation','preset = keep-http3','unmatched = pass')
    for ($i = 1; $i -lt $RuleCount; ++$i) {
        $lines += @("[policy earlier-$i]", "priority = $i", 'protocol = http', 'mode = pass', "include = extra-$i.txt")
        $names = for ($j = 0; $j -lt 64; ++$j) { "node$j.rule-$i.example.test" }
        $names | Set-Content -LiteralPath (Join-Path $directory.FullName "extra-$i.txt") -Encoding Ascii
    }
    ($lines + @('[policy load]', "priority = $RuleCount", 'protocol = http', "mode = $_", 'include = hosts.txt')) |
        Set-Content -LiteralPath (Join-Path $directory.FullName 'policy.ini') -Encoding Ascii
    'example.test' | Set-Content -LiteralPath (Join-Path $directory.FullName 'hosts.txt') -Encoding Ascii
    $directory.FullName
})

$listeners = @(
    [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 17616)
    [Net.Sockets.TcpListener]::new([Net.IPAddress]::IPv6Loopback, 17616)
)
$lanes = [Collections.Generic.List[PolicyLoadLane]]::new()
$records = [Collections.Generic.List[object]]::new()

function Read-Status {
    $value = & $control --status --json | ConvertFrom-Json
    if ($LASTEXITCODE) { throw 'The controller could not read the service.' }
    $value
}

function Wait-Verified([PolicyLoadLane] $Lane, [long] $Minimum) {
    $deadline = [DateTime]::UtcNow.AddSeconds(10)
    while ($Lane.Verified -lt $Minimum) {
        if ([DateTime]::UtcNow -ge $deadline) { throw 'The TCP lane did not verify its payload.' }
        Start-Sleep -Milliseconds 20
    }
}

function Add-Lanes([bool] $Renamed) {
    foreach ($listener in $listeners) {
        $lane = [PolicyLoadLane]::new($listener, $Renamed)
        $lanes.Add($lane)
        Wait-Verified $lane 5
    }
}

function Record-Activation($Status, $Activation, [string] $Expected, [double] $WallMs, [long] $Traffic) {
    $metrics = $Activation.metrics
    if ($Activation.result -cne $Expected -or ($Activation.generation -notmatch '^[1-9][0-9]*$') -or
        !$metrics -or $metrics.PSObject.Properties['slot_capacity'] -or
        $metrics.PSObject.Properties['tracker_scan_entries'] -or
        $metrics.processing_us -lt ($metrics.prepare_us + $metrics.lock_wait_us + $metrics.lock_held_us) -or !$Traffic) {
        throw "Invalid $Expected measurement: $($Activation | ConvertTo-Json -Compress -Depth 6)"
    }
    $records.Add([ordered]@{
        private_bytes = (Get-Process -Id $Status.engine.pid).PrivateMemorySize64
        result = $Expected; generation = $Activation.generation; end_to_end_ms = $WallMs
        verified_exchanges_during_operation = $Traffic; metrics = $metrics
    })
}

try {
    foreach ($listener in $listeners) { $listener.Start(16) }
    & $manager Install -PackageDirectory $bundle -SettingsDirectory $settings[0] -AllowUnsigned | Out-Null
    $baseline = Read-Status
    $runId = $baseline.engine.run_id
    if (!$runId -or !$baseline.engine.process_identity_verified) { throw 'The load-test service did not become ready.' }
    Add-Lanes $true
    for ($step = 1; $step -le $SwitchCount; ++$step) {
        $traffic = @($lanes | ForEach-Object Verified)
        $timer = [Diagnostics.Stopwatch]::StartNew()
        foreach ($lane in $lanes) { $lane.BeginSwitch() }
        $receipt = & $manager ActivatePolicy -SettingsDirectory $settings[$step % 2] -Json | ConvertFrom-Json
        if ($receipt.Code -cne 'ok' -or !$receipt.LiveActivation -or
            $receipt.RequestedGeneration -cne $receipt.AppliedGeneration) { throw 'The service rejected a compatible policy.' }
        $deadline = [DateTime]::UtcNow.AddSeconds(5)
        do {
            $current = Read-Status
            $activation = $current.policy_activation
            if ($activation.generation -ceq $receipt.AppliedGeneration -and $activation.metrics) { break }
            Start-Sleep -Milliseconds 20
        } while ([DateTime]::UtcNow -lt $deadline)
        if ($activation.generation -cne $receipt.AppliedGeneration) { throw 'Activation generation did not reach diagnostics.' }
        $expected = 'applied'
        foreach ($lane in $lanes) { $lane.ConfirmSwitch($step % 2 -eq 0) }
        $timer.Stop()
        $verified = 0L
        for ($i = 0; $i -lt $lanes.Count; ++$i) {
            $verified += $lanes[$i].Verified - $traffic[$i]
            Wait-Verified $lanes[$i] ($lanes[$i].Verified + 6)
        }
        if ($current.engine.run_id -cne $runId -or !$current.engine.process_identity_verified -or
            $current.engine.send_failures -or $current.engine.packets_consumed -or !$current.engine.packets_sent) {
            throw 'The live switch restarted the service or changed pass-through accounting.'
        }
        if ($current.engine.policy_rule_count -ne $RuleCount) { throw "Unexpected rule count." }
        Record-Activation $current $activation $expected $timer.Elapsed.TotalMilliseconds $verified
        if ($step -lt 4) { Add-Lanes ($step % 2 -eq 0) }
    }
    foreach ($lane in $lanes) { $lane.Dispose() }
    $lanes.Clear()
    $memory = @($records | ForEach-Object private_bytes)
    [ordered]@{
        private_bytes = [ordered]@{
            first = $memory[0]; last = $memory[-1]; peak = ($memory | Measure-Object -Maximum).Maximum
            growth_after_warmup = $memory[-1] - $memory[3]
        }
        schema_version = 1; workload = 'managed_policy_dual_stack_loopback'; rule_count = $RuleCount
        version = $original.ProductVersion; architecture = $manifest.architecture; activations = $records
    } | ConvertTo-Json -Depth 8
} finally {
    try {
        foreach ($lane in $lanes) {
            try { $lane.Dispose() } catch { Write-Warning $_.Exception.Message }
        }
        foreach ($listener in $listeners) { $listener.Stop() }
    } finally {
        if (Get-Service -Name GoodbyeDPI -ErrorAction SilentlyContinue) { & $manager Uninstall | Out-Null }
    }
}
