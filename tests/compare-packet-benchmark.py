"""Compare two Windows builds using the same version of the packet benchmark."""

import argparse
import json
import os
from pathlib import Path
from statistics import median
import subprocess


WORKLOADS = ("http", "dns4", "dns6", "mixed", "default", "tls4", "tls6", "policy", "pass")
METRICS = ("cpu_ns_per_packet", "p95_us_per_packet", "wall_ms", "peak_kib")
STATUS_METRICS = ("receive_ms", "p95_us_per_packet")


def measure(executable, workload):
    result = subprocess.run(
        [str(executable), workload], cwd=executable.parent, check=True,
        capture_output=True, text=True, timeout=60,
    )
    row = dict(column.split("=", 1) for column in result.stdout.split())
    if row["mode"] != "engine" or row["workload"] != workload:
        raise ValueError(f"Unexpected benchmark result: {result.stdout}")
    counters = tuple(row[key] for key in ("packets", "updated", "consumed", "emitted", "signature"))
    return counters, {key: float(row[key]) for key in METRICS}


def measure_status(executable):
    if executable.name.lower() != "goodbyedpi-test.exe":
        raise ValueError("The registry delay benchmark requires goodbyedpi-test.exe")
    env = {**os.environ, "GOODBYEDPI_TEST_SCENARIO": "service-status-latency"}
    run = subprocess.run([str(executable), "-r"], cwd=executable.parent, env=env,
                         capture_output=True, text=True, timeout=15)
    line = next((line for line in run.stdout.splitlines() if line.startswith("mode=status ")), "")
    row = dict(column.split("=", 1) for column in line.split())
    if (run.returncode != 13 or row.get("workload") != "registry-delay"
            or f"stub final-snapshot {row.get('packets')}" not in run.stderr.splitlines()):
        raise ValueError(f"Invalid registry delay benchmark result: {run.stdout}\n{run.stderr}")
    return row["packets"], {key: float(row[key]) for key in STATUS_METRICS}


def medians(samples, metrics):
    return [{key: median(row[key] for row in group) for key in metrics} for group in samples]


def compare_status(executables, repeats):
    samples = [[], []]
    packets = None
    for sample in range(repeats):
        for index in (0, 1) if sample % 2 == 0 else (1, 0):
            count, metrics = measure_status(executables[index])
            if packets is not None and packets != count:
                raise ValueError("Registry delay benchmark packet counts differ")
            packets = count
            samples[index].append(metrics)
    before, after = medians(samples, STATUS_METRICS)
    return {
        "packets": int(packets),
        "baseline": before,
        "candidate": after,
        "receive_reduction_pct": round(100 * (1 - after["receive_ms"] / before["receive_ms"]), 2),
        "p95_reduction_pct": round(100 * (1 - after["p95_us_per_packet"] / before["p95_us_per_packet"]), 2),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--repeats", type=int, default=7)
    parser.add_argument("--status-benchmark", type=Path, nargs=2, metavar=("BASELINE_TEST_EXE", "CANDIDATE_TEST_EXE"),
                        help="compare packet receive intervals under injected service registry delays")
    parser.add_argument("--require-targets", action="store_true",
                        help="require at least 10%% lower DNS CPU cost and at most 5%% p95 regression")
    args = parser.parse_args()
    if args.repeats < 3:
        parser.error("Use at least three repeats")
    executables = [args.baseline.resolve(strict=True), args.candidate.resolve(strict=True)]
    samples = {workload: [[], []] for workload in WORKLOADS}
    counters = {}
    for sample in range(args.repeats):
        for workload in WORKLOADS:
            for index in (0, 1) if sample % 2 == 0 else (1, 0):
                counts, metrics = measure(executables[index], workload)
                if counters.setdefault(workload, counts) != counts:
                    raise ValueError(f"Packet decisions or output bytes changed for {workload}")
                samples[workload][index].append(metrics)

    results = {}
    for workload, pairs in samples.items():
        baseline, candidate = medians(pairs, METRICS)
        cpu_change = 100 * (1 - candidate["cpu_ns_per_packet"] / baseline["cpu_ns_per_packet"])
        p95_change = 100 * (candidate["p95_us_per_packet"] / baseline["p95_us_per_packet"] - 1)
        results[workload] = {
            "baseline": baseline,
            "candidate": candidate,
            "cpu_reduction_pct": round(cpu_change, 2),
            "p95_change_pct": round(p95_change, 2),
        }
    cpu_target = any(results[name]["cpu_reduction_pct"] >= 10 for name in ("dns4", "dns6"))
    p95_target = all(row["p95_change_pct"] <= 5 for row in results.values())
    report = {"runs_per_build": args.repeats, "results": results, "targets_met": cpu_target and p95_target}
    if args.status_benchmark:
        test_executables = [path.resolve(strict=True) for path in args.status_benchmark]
        report["registry_delay"] = compare_status(test_executables, args.repeats)
    print(json.dumps(report, indent=2))
    return int(args.require_targets and not (cpu_target and p95_target))


if __name__ == "__main__":
    raise SystemExit(main())
