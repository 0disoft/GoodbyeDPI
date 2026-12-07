"""Compare two Windows builds using the same version of the packet benchmark."""

import argparse
import json
from pathlib import Path
from statistics import median
import subprocess


WORKLOADS = ("http", "dns4", "dns6", "mixed")
METRICS = ("cpu_ns_per_packet", "p95_us_per_packet", "wall_ms", "peak_kib")


def measure(executable, workload):
    result = subprocess.run(
        [str(executable), workload], cwd=executable.parent, check=True,
        capture_output=True, text=True, timeout=60,
    )
    row = dict(column.split("=", 1) for column in result.stdout.split())
    if row["mode"] != "engine" or row["workload"] != workload:
        raise ValueError(f"Unexpected benchmark result: {result.stdout}")
    counters = tuple(row[key] for key in ("packets", "updated", "consumed"))
    return counters, {key: float(row[key]) for key in METRICS}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--repeats", type=int, default=7)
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
                    raise ValueError(f"Packet decision counts changed for {workload}")
                samples[workload][index].append(metrics)

    results = {}
    for workload, pairs in samples.items():
        baseline, candidate = (
            {key: median(row[key] for row in group) for key in METRICS} for group in pairs
        )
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
    print(json.dumps({"runs_per_build": args.repeats, "results": results,
                      "targets_met": cpu_target and p95_target}, indent=2))
    return int(args.require_targets and not (cpu_target and p95_target))


if __name__ == "__main__":
    raise SystemExit(main())
