# Run in a disposable elevated VM. The fixture replaces only the receive filter so
# the production service, reload worker and packet loop can process local TCP traffic.
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string] $PackageDirectory,
    [Parameter(Mandatory)][string] $LoadTestEngine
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
    private readonly byte[] expected;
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

    private void Run() {
        var received = new byte[Request.Length];
        try {
            NetworkStream upstream = client.GetStream(), downstream = server.GetStream();
            while (!stopping) {
                upstream.Write(Request, 0, Request.Length);
                for (int offset = 0; offset < received.Length; ) {
                    int read = downstream.Read(received, offset, received.Length - offset);
                    if (read == 0) throw new InvalidOperationException("TCP stream ended early.");
                    offset += read;
                }
                for (int i = 0; i < received.Length; ++i)
                    if (received[i] != expected[i]) throw new InvalidOperationException("The stream changed policy or bytes.");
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
$source = Get-Content -LiteralPath $manager -Raw
$anchor = 'function Restore-FailedChange($Failure) {'
if ([regex]::Matches($source,[regex]::Escape($anchor)).Count -ne 1) { throw 'Missing failure observation point.' }
$observe = @'
    $pending = Get-Deployment (Get-ManagedService)
    $result = Get-DeploymentStatus $pending
    $result.policy_activation | ConvertTo-Json -Depth 8 |
        Set-Content -LiteralPath (Join-Path $PSScriptRoot 'rejected.json') -Encoding Ascii
'@
$observingManager = Join-Path $workspace.FullName 'observe-rejection.ps1'
[IO.File]::WriteAllText($observingManager, $source.Replace($anchor, $anchor + [Environment]::NewLine + $observe))

$settings = @('http-host-case','pass' | ForEach-Object {
    $directory = New-Item -ItemType Directory -Path (Join-Path $workspace.FullName $_)
    @('version = 2','preset = keep-http3','unmatched = pass','[policy load]', 'priority = 1',
      'protocol = http', "mode = $_", 'include = hosts.txt') |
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

function Record-Activation($Activation, [string] $Expected, [int] $Slots, [double] $WallMs, [long] $Traffic) {
    $metrics = $Activation.metrics
    if ($Activation.result -cne $Expected -or ($Activation.generation -notmatch '^[1-9][0-9]*$') -or
        !$metrics -or $metrics.slots_in_use -ne $Slots -or $metrics.slot_capacity -ne 4 -or
        $metrics.tracker_capacity -ne 16384 -or $metrics.tracker_scan_entries -gt $metrics.tracker_capacity -or
        $metrics.processing_us -lt ($metrics.prepare_us + $metrics.lock_wait_us + $metrics.lock_held_us) -or !$Traffic) {
        throw "Invalid $Expected measurement: $($Activation | ConvertTo-Json -Compress -Depth 6)"
    }
    $records.Add([ordered]@{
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
    for ($step = 1; $step -le 4; ++$step) {
        $traffic = @($lanes | ForEach-Object Verified)
        $timer = [Diagnostics.Stopwatch]::StartNew()
        if ($step -lt 4) {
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
        } else {
            $expected = 'policy_slots_full'
            try {
                & $observingManager ActivatePolicy -SettingsDirectory $settings[0] | Out-Null
                throw 'All four generations were pinned and the service accepted another policy.'
            } catch {
                if ($_.Exception.Data['GoodbyeDPICode'] -cne $expected) { throw }
            }
            $activation = Get-Content -LiteralPath (Join-Path $workspace.FullName 'rejected.json') -Raw | ConvertFrom-Json
            if (!$activation.metrics.tracker_scan_entries) { throw 'Slot pressure did not inspect flow bindings.' }
            $current = Read-Status
            if ($current.configured_deployment.policy_id -cne $beforeRejected.configured_deployment.policy_id -or
                $current.engine.policy_generation -cne $current.configured_deployment.generation) {
                throw 'The rejected policy did not restore the current policy.'
            }
        }
        $timer.Stop()
        $verified = 0L
        for ($i = 0; $i -lt $lanes.Count; ++$i) {
            $verified += $lanes[$i].Verified - $traffic[$i]
            Wait-Verified $lanes[$i] ($traffic[$i] + 5)
        }
        if ($current.engine.run_id -cne $runId -or !$current.engine.process_identity_verified -or
            $current.engine.send_failures -or $current.engine.packets_consumed -or !$current.engine.packets_sent) {
            throw 'The live switch restarted the service or changed pass-through accounting.'
        }
        Record-Activation $activation $expected $step $timer.Elapsed.TotalMilliseconds $verified
        if ($step -lt 4) { Add-Lanes ($step % 2 -eq 0) }
        if ($step -eq 3) { $beforeRejected = $current }
    }
    foreach ($lane in $lanes) { $lane.Dispose() }
    $lanes.Clear()
    [ordered]@{
        schema_version = 1; workload = 'managed_policy_dual_stack_loopback'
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
