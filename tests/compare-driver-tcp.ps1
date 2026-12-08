#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string] $Baseline,
    [Parameter(Mandatory)][string] $Candidate,
    [ValidateRange(1, 20)][int] $Repeats = 5
)

$ErrorActionPreference = 'Stop'
$baselineExe = (Get-Item -LiteralPath $Baseline).FullName
$candidateExe = (Get-Item -LiteralPath $Candidate).FullName
$cases = @(
    @{ Name = 'direct'; Executable = $candidateExe; Mode = 'direct' }
    @{ Name = 'baseline'; Executable = $baselineExe; Mode = 'single' }
    @{ Name = 'candidate'; Executable = $candidateExe; Mode = 'single' }
    @{ Name = 'batch'; Executable = $candidateExe; Mode = 'batch' }
)

function Get-Median([double[]] $Values) {
    $ordered = @($Values | Sort-Object)
    $middle = [int][Math]::Floor($ordered.Count / 2)
    if ($ordered.Count % 2) { return $ordered[$middle] }
    return ($ordered[$middle - 1] + $ordered[$middle]) / 2
}

$runs = [ordered]@{}
foreach ($case in $cases) { $runs[$case.Name] = @() }
for ($repeat = 0; $repeat -lt $Repeats; ++$repeat) {
    for ($offset = 0; $offset -lt $cases.Count; ++$offset) {
        $case = $cases[($repeat + $offset) % $cases.Count]
        $json = & $case.Executable driver-tcp $case.Mode
        if ($LASTEXITCODE) { throw "TCP benchmark $($case.Name) exited $LASTEXITCODE on run $($repeat + 1). $json" }
        $run = $json | ConvertFrom-Json
        if ($run.schema_version -ne 1 -or $run.workload -cne 'dual_stack_tcp_loopback' -or
            $run.mode -cne $case.Mode -or !$run.passed -or $run.failed -or
            $run.completed -ne $run.connections -or $run.server_completed -ne $run.connections -or
            $run.workers -le 0 -or $run.connections -le 0 -or $run.bytes_verified_each_direction -le 0) {
            throw "Unexpected benchmark result from $($case.Name)."
        }
        if ($case.Mode -ne 'direct' -and (!$run.ipv4_packets -or !$run.ipv6_packets -or
            $run.reinjected -ne $run.ipv4_packets + $run.ipv6_packets)) {
            throw "Driver capture did not cover both families in $($case.Name)."
        }
        $runs[$case.Name] += $run
    }
}

$reference = $runs.direct[0]
$summary = [ordered]@{}
foreach ($case in $cases) {
    $samples = $runs[$case.Name]
    foreach ($sample in $samples) {
        if ($sample.architecture -cne $reference.architecture -or
            $sample.workers -ne $reference.workers -or $sample.connections -ne $reference.connections -or
            $sample.bytes_verified_each_direction -ne $reference.bytes_verified_each_direction) {
            throw 'The builds used different architectures or ran different TCP workloads.'
        }
    }
    $median = [ordered]@{
        engine_version = $samples[0].engine_version
        architecture = $samples[0].architecture
        mode = $case.Mode
    }
    foreach ($name in 'goodput_mib_s','elapsed_ms','process_cpu_ms','driver_cpu_ms','connect_p95_ms',
        'exchange_p95_ms','ipv4_packets','ipv6_packets','reinjected','receive_calls','send_calls') {
        $median[$name] = Get-Median @($samples | ForEach-Object { $_.$name })
    }
    $summary[$case.Name] = $median
}

$windows = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
[ordered]@{
    schema_version = 1
    workload = $reference.workload
    windows_build = "$($windows.CurrentBuildNumber).$($windows.UBR)"
    logical_processors = [Environment]::ProcessorCount
    repeats = $Repeats
    workers = $reference.workers
    connections = $reference.connections
    bytes_verified_each_direction = $reference.bytes_verified_each_direction
    median = $summary
    samples = $runs
} | ConvertTo-Json -Depth 7
