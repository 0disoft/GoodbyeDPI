"""Compare uncached policy decisions, transition replay and optional live service measurements."""

import argparse
import json
from math import ceil, isfinite
from pathlib import Path
from statistics import median
import subprocess


def run(binary, mode, evaluator):
    result = subprocess.run([str(binary), mode, evaluator], cwd=binary.parent,
                            check=True, text=True, capture_output=True, timeout=90)
    return [dict(item.split("=", 1) for item in line.split()) for line in result.stdout.splitlines()]


def number(value):
    parsed = float(value)
    if not isfinite(parsed) or parsed < 0:
        raise ValueError("Invalid performance measurement")
    return parsed


def lookup(binary, evaluator, large=False):
    rows = run(binary, "policy-large" if large else "policy-lookup", evaluator)
    counts = (33, 64, 128, 256) if large else (1, 8, 32)
    times, decisions = {}, {}
    for row in rows:
        key = row["rules"] + "_" + row["case"]
        if row["evaluator"] != evaluator or key in times or int(row["checks"]) != (8192 if large else 65536):
            raise ValueError("Unexpected policy lookup result")
        times[key] = number(row["ns_per_lookup"])
        if not times[key]:
            raise ValueError("Invalid lookup time")
        decisions[key] = row["signature"]
    if set(times) != {f"{n}_{case}" for n in counts for case in ("first", "last", "miss")}:
        raise ValueError("Missing policy lookup samples")
    return times, decisions


def replay(binary, _):
    row, = run(binary, "policy-generations", "transition")
    if row["mode"] != "generations" or row["evaluator"] != "transition":
        raise ValueError("Unexpected transition replay")
    metrics = ("cpu_ns_per_packet", "p95_us_per_packet", "private_kib", "p95_switch_us")
    return {key: number(row[key]) for key in metrics}, (row["packets"], row["signature"])


def delta(before, after):
    return {"baseline": before, "candidate": after,
            "change_pct": round(100 * (after / before - 1), 2) if before else None}


def compare(measure, pair, repeats):
    samples = [[], []]
    expected = None
    for i in range(repeats):
        for side in ((0, 1) if i % 2 == 0 else (1, 0)):
            values, identity = measure(*pair[side])
            if expected is not None and identity != expected:
                raise ValueError("Policy decisions or output bytes changed")
            expected = identity
            samples[side].append(values)
    return {key: delta(*(median(row[key] for row in group) for group in samples)) for key in samples[0][0]}


def live(path):
    report = json.loads(path.read_text(encoding="utf-8-sig"))
    records = report["activations"]
    if (report["schema_version"] != 1 or report["workload"] != "managed_policy_dual_stack_loopback"
            or len(records) < 4 or any(row["result"] != "applied" or
                                        row["verified_exchanges_during_operation"] < 1 for row in records)):
        raise ValueError("Invalid live activation report")
    metrics = {}
    for key in ("processing_us", "prepare_us", "lock_wait_us", "lock_held_us", "end_to_end_ms"):
        values = sorted(number(row[key] if key == "end_to_end_ms" else row["metrics"][key]) for row in records)
        metrics["p95_" + key] = values[ceil(len(values) * .95) - 1]
    return (report["architecture"], report.get("rule_count", 1), len(records)), metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--baseline", type=Path, help="Previous benchmark executable. Defaults to same-build linear lookup.")
    parser.add_argument("--live", type=Path, nargs=2, metavar=("BEFORE", "AFTER"))
    parser.add_argument("--repeats", type=int, default=7)
    parser.add_argument("--require-targets", action="store_true", help="Enforce release lookup targets on a quiet host")
    parser.add_argument("--large", action="store_true", help="Compare 33 to 256 rules against the same build's reference")
    parser.add_argument("--require-scaling", action="store_true", help="Require a speedup on both 32-rule slow paths")
    args = parser.parse_args()
    if args.repeats < 3:
        parser.error("Use at least three repeats")
    candidate = args.candidate.resolve(strict=True)
    baseline = args.baseline.resolve(strict=True) if args.baseline else candidate
    pair = [(baseline, "current" if args.baseline else "linear"), (candidate, "current")]
    times = compare(lookup, pair, args.repeats)
    report = {"repeats": args.repeats, "baseline": "previous" if args.baseline else "linear",
              "lookup_ns": times}
    if args.large:
        report["large_vs_reference_ns"] = compare(lookup, [(candidate, "reference", True),
                                                              (candidate, "current", True)], args.repeats)
    if args.baseline:
        report["median_lookup_change_pct"] = median(row["change_pct"] for row in times.values())
        report["transition"] = compare(replay, pair, args.repeats)
    if args.live:
        (workload, before), (other, after) = map(live, args.live)
        if workload != other:
            raise ValueError("Live architecture, rule count or number of activations differ")
        report["live_workload"] = dict(zip(("architecture", "rules", "activations"), workload))
        report["live"] = {key: delta(before[key], after[key]) for key in before}
    scaling = all(times[key]["candidate"] < times[key]["baseline"] for key in ("32_last", "32_miss"))
    if args.large:
        large = report["large_vs_reference_ns"]
        scaling = scaling and all(large[key]["candidate"] < large[key]["baseline"] for key in ("256_last", "256_miss"))
    targets = (times["32_miss"]["candidate"] <= 2200 and times["32_last"]["candidate"] <= 2300
               and all(times[f"{n}_first"]["change_pct"] <= 10 for n in (1, 8, 32)))
    if args.baseline:
        targets = targets and report["median_lookup_change_pct"] <= 5
    report.update(scaling=scaling, lookup_targets_met=targets)
    print(json.dumps(report, indent=2))
    return int((args.require_scaling and not scaling) or (args.require_targets and not targets))


if __name__ == "__main__":
    raise SystemExit(main())
