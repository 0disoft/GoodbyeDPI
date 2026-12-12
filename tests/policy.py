"""Validate policy schema and packet decisions without opening a driver handle."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def run(executable, *arguments, expected=0):
    result = subprocess.run([str(executable), *map(str, arguments)], capture_output=True,
                            text=True, cwd=executable.parent, timeout=20)
    assert result.returncode == expected, (result.returncode, result.stdout, result.stderr)
    return result.stdout


def check_explanation(control, path, protocol, host, status, source, mode, rule=None):
    arguments = () if host is None else (host,)
    report = json.loads(run(control, "--explain-policy-json", path, protocol, *arguments))
    assert report["schema_version"] == 1 and report["protocol"] == protocol, report
    assert report["host_status"] == status and report["source"] == source, report
    assert report["mode"] == mode and report["rule"] == rule, report
    return report


def main():
    control, benchmark = (Path(path).resolve() for path in sys.argv[1:])
    run(benchmark, "verify-policy-flows")
    reference, optimized = (
        dict(field.split("=", 1) for field in run(benchmark, "policy-generations", mode).split())
        for mode in ("reference", "optimized")
    )
    assert reference["signature"] == optimized["signature"], (reference, optimized)
    run(benchmark, "policy-generations", "transition")
    lookups = []
    for evaluator in ("reference", "current"):
        rows = [dict(field.split("=", 1) for field in line.split())
                for line in run(benchmark, "policy-lookup", evaluator).splitlines()]
        assert {(int(row["rules"]), row["case"]) for row in rows} == {
            (count, case) for count in (1, 8, 32) for case in ("first", "last", "miss")
        }, rows
        lookups.append([(row["rules"], row["case"], row["checks"], row["signature"]) for row in rows])
    assert lookups[0] == lookups[1], lookups
    with TemporaryDirectory(prefix="gdpi-policy-") as temporary:
        directory = Path(temporary)
        (directory / "include.txt").write_text("example.test\n", encoding="ascii")
        (directory / "pass.txt").write_text("pass.example.test\n", encoding="ascii")
        (directory / "exclude.txt").write_text("excluded.example.test\n", encoding="ascii")
        native = """version = 3
activation = next-evaluation
preset = keep-http3
unmatched = pass
observe-tls = true

[policy change]
priority = 20
protocol = http
mode = http-host-case
include = include.txt
exclude = exclude.txt

[policy bypass]
priority = 10
protocol = both
mode = pass
include = pass.txt
"""
        path = directory / "policy.ini"
        path.write_text(native, encoding="utf-8-sig")
        report = json.loads(run(control, "--preview-policy-json", path))
        assert report["schema_version"] == 3 and report["activation"] == "next-evaluation" and report["unmatched"] == "pass", report
        assert [rule["id"] for rule in report["rules"]] == ["bypass", "change"], report
        assert report["base_settings"]["observe_tls"] and not report["base_settings"]["quic_block"], report
        contract = report["reload_contract"]
        assert contract["preset"] == "keep-http3" and contract["observe_tls"] is True, report
        key = contract["comparison_key"]
        assert len(key) == 4 and key[:2] == ["keep-http3", "true"] and all(isinstance(field, str) for field in key), key
        run(benchmark, "verify-managed-policy", path)
        run(benchmark, "verify-policy-evaluator", path)

        for protocol, host, reasons in (
            ("http", "example.test:80", ["not_included", "selected"]),
            ("http", "excluded.example.test", ["not_included", "excluded"]),
            ("tls", "example.test", ["not_included", "protocol_mismatch"]),
            ("tls", "pass.example.test", ["selected"]),
            ("tls", "not a hostname", []),
        ):
            trace = json.loads(run(control, "--trace-policy-json", path, protocol, host))
            original = json.loads(run(control, "--explain-policy-json", path, protocol, host))
            steps = trace.pop("steps")
            assert trace == original and [s["reason"] for s in steps] == reasons, (trace, steps)
            assert [s["priority"] for s in steps] == [10, 20][:len(reasons)]
        change = {"id": "change", "priority": 20}
        bypass = {"id": "bypass", "priority": 10}
        check_explanation(control, path, "http", " Child.EXAMPLE.test.:443 ", "valid", "rule", "http-host-case", change)
        check_explanation(control, path, "http", "pass.example.test", "valid", "rule", "pass", bypass)
        check_explanation(control, path, "http", "child.excluded.example.test", "valid", "unmatched", "pass")
        check_explanation(control, path, "http", "example.test.evil", "valid", "unmatched", "pass")
        check_explanation(control, path, "http", "example.test:65536", "invalid", "unmatched", "pass")
        check_explanation(control, path, "tls", "pass.example.test", "valid", "rule", "pass", bypass)
        check_explanation(control, path, "tls", "child.example.test", "valid", "unmatched", "pass")
        check_explanation(control, path, "tls", "pass.example.test:443", "invalid", "unmatched", "pass")
        check_explanation(control, path, "tls", None, "missing", "unmatched", "pass")
        check_explanation(control, path, "http", "", "missing", "unmatched", "pass")
        assert not run(control, "--explain-policy-json", path, "udp", "example.test", expected=11)
        assert not run(control, "--explain-policy-json", path, expected=11)
        assert not run(control, "--explain-policy-json", path, "tls", "example.test", "extra", expected=11)

        path.write_text(native + "exclude = pass.txt\n", encoding="ascii")
        check_explanation(control, path, "http", "pass.example.test", "valid", "rule", "http-host-case", change)
        run(benchmark, "verify-policy-evaluator", path)

        sections = [
            f"[policy rule-{index}]\npriority = {index}\nprotocol = http\nmode = http-host-case\n"
            f"include = {'include.txt' if index == 32 else 'pass.txt'}\n"
            for index in range(1, 258)
        ]
        header = "version = 3\nactivation = next-evaluation\npreset = default\nunmatched = pass\n"
        path.write_text(header + "".join(reversed(sections[:32])), encoding="ascii")
        check_explanation(control, path, "http", "example.test", "valid", "rule", "http-host-case",
                          {"id": "rule-32", "priority": 32})
        run(benchmark, "verify-policy-evaluator", path)

        # The same suffix can select multiple rules. Check priority, exclusions,
        # protocol filtering and the high bit (rule 32) against the reference.
        for position in (2, 4, 8, 16, 31):
            rules = [f"[policy r{i}]\npriority = {i}\nprotocol = both\nmode = pass\ninclude = noise.txt\n"
                     for i in range(1, 33)]
            rules[position - 1] = (f"[policy preferred]\npriority = {position}\nprotocol = http\nmode = pass\n"
                                   "include = include.txt\nexclude = exclude.txt\n")
            rules[-1] = "[policy fallback]\npriority = 32\nprotocol = both\nmode = inherit\ninclude = include.txt\n"
            (directory / "noise.txt").write_text("noise.test\n", encoding="ascii")
            path.write_text(header + "".join(reversed(rules)), encoding="ascii")
            run(benchmark, "verify-policy-evaluator", path)
            for protocol, name, chosen in (("http", "CHILD.Example.test.:443", position),
                                           ("http", "child.excluded.example.test", 32),
                                           ("tls", "example.test", 32)):
                check_explanation(control, path, protocol, name, "valid", "rule",
                                  "inherit" if chosen == 32 else "pass",
                                  {"id": "fallback" if chosen == 32 else "preferred", "priority": chosen})
        # Force a double bucket collision in the four-rule 64-slot index.
        def buckets(text):
            value = 2166136261
            for byte in reversed(text.encode("ascii")):
                value = ((value ^ byte) * 16777619) & 0xffffffff
            return value & 63, (value >> 14) & 63

        seen = {}
        for index in range(4097):
            domain = f"d{index}.collision.test"
            other = seen.setdefault(buckets(domain), domain)
            if other != domain:
                break
        assert other != domain
        (directory / "collision.txt").write_text(other + "\n", encoding="ascii")
        collision = sections[0].replace("rule-1", "collision").replace("priority = 1", "priority = 4")
        collision = collision.replace("pass.txt", "collision.txt")
        path.write_text(header + "".join(sections[:3]) + collision, encoding="ascii")
        check_explanation(control, path, "http", domain, "valid", "unmatched", "pass")
        check_explanation(control, path, "http", other, "valid", "rule", "http-host-case",
                          {"id": "collision", "priority": 4})
        large = []
        for n in range(1, 257):
            (directory / f"scope-{n}.txt").write_text(f"node{n}.test\nshared.test\n", encoding="ascii")
            large.append(f"[policy item-{n}]\npriority = {n}\nprotocol = both\nmode = pass\n"
                         f"include = scope-{n}.txt\nexclude = exclude.txt\n")
        for count in (33, 63, 64, 65, 96, 127, 128, 129, 224, 255, 256):
            path.write_text(header + "".join(reversed(large[:count])), encoding="ascii")
            run(benchmark, "verify-policy-evaluator", path)
            trace = json.loads(run(control, "--trace-policy-json", path, "tls", f"sub.node{count}.test"))
            assert len(trace["steps"]) == count and trace["rule"]["id"] == f"item-{count}", trace
        # Restrict earlier matches across word boundaries using both protocol and exclusions.
        (directory / "skip.txt").write_text("shared.test\n", encoding="ascii")
        mixed = [item.replace("both", "http") if n < 65 else
                 item.replace("exclude.txt", "skip.txt") if n < 256 else item
                 for n, item in enumerate(large, 1)]
        path.write_text(header + "".join(mixed), encoding="ascii")
        run(benchmark, "verify-policy-evaluator", path)
        check_explanation(control, path, "tls", "shared.test", "valid", "rule", "pass",
                          {"id": "item-256", "priority": 256})
        check_explanation(control, path, "http", "shared.test", "valid", "rule", "pass",
                          {"id": "item-1", "priority": 1})
        large_copy = directory / "large-copy"
        run(control, "--copy-policy", path, large_copy)
        assert len(list(large_copy.iterdir())) == 513
        run(benchmark, "verify-policy-evaluator", large_copy / "policy.ini")
        path.write_text(header + "".join(sections), encoding="ascii")
        assert not run(control, "--explain-policy-json", path, "http", "example.test", expected=11)

        (directory / "equivalent.txt").write_bytes(b"# alternate source\r\nEXAMPLE.test.\r\nexample.test\r\n")
        first = directory / "first.ini"
        second = directory / "second.ini"
        first.write_text(native.split("[policy bypass]", 1)[0], encoding="ascii")
        second.write_text(first.read_text(encoding="ascii").replace("include.txt", "equivalent.txt")
                          .replace("exclude.txt", "pass.txt").replace("http-host-case", "pass"), encoding="ascii")
        run(benchmark, "verify-policy-sharing", first, second)
        copy = directory / "editable copy"
        original = native.encode("utf-8")
        path.write_bytes(original)
        run(control, "--copy-policy", path, copy)
        saved = {file: file.read_bytes() for file in copy.iterdir()}
        siblings = set(directory.iterdir())
        run(control, "--copy-policy", path, copy, expected=11)
        assert set(directory.iterdir()) == siblings
        assert {file: file.read_bytes() for file in copy.iterdir()} == saved
        retry = directory / "retry"
        retry.write_bytes(b"occupied")
        run(control, "--copy-policy", path, retry, expected=11)
        assert retry.read_bytes() == b"occupied" and set(directory.iterdir()) == siblings | {retry}
        retry.unlink()
        run(control, "--copy-policy", path, retry)
        assert (retry / "policy.ini").read_bytes() == saved[copy / "policy.ini"]
        assert path.read_bytes() == original
        assert json.loads(run(control, "--preview-policy-json", copy / "policy.ini")) == report
        run(benchmark, "verify-managed-policy", copy / "policy.ini")
        run(benchmark, "verify-policy-evaluator", copy / "policy.ini")
        assert json.loads(run(control, "--analyze-policy-json", second))["rules"][0]["duplicates"] == 1
        analysis = json.loads(run(control, "--analyze-policy-json", path))
        assert analysis["editable"] and analysis["rules"][1]["overlap"]
        assert analysis["rules"][1]["first_overlap"] == "bypass" and not analysis["rules"][1]["shadowed"]
        def conflicts(earlier, later, extra=""):
            path.write_text(header + "[policy early]\npriority = 1\nmode = pass\nprotocol = " + earlier +
                            "\ninclude = include.txt\n" + extra + "[policy later]\npriority = 2\nmode = pass\n"
                            "include = pass.txt\nprotocol = " + later + "\n", encoding="ascii")
            return json.loads(run(control, "--analyze-policy-json", path))["rules"][1]

        assert conflicts("both", "http")["shadowed"]
        assert conflicts("http", "both")["overlap"] and not conflicts("http", "both")["shadowed"]
        assert not conflicts("tls", "http")["first_overlap"]
        assert not conflicts("both", "both", "exclude = pass.txt\n")["first_overlap"]
        (directory / "hole.txt").write_text("child.pass.example.test\n", encoding="ascii")
        assert conflicts("both", "both", "exclude = hole.txt\n")["overlap"]
        for protocol, shadowed in (("http", False), ("both", True)):
            path.write_text(header +
                            "[policy root]\npriority = 1\nmode = pass\nprotocol = both\n"
                            "include = include.txt\nexclude = pass.txt\n"
                            f"[policy fill]\npriority = 2\nmode = pass\nprotocol = {protocol}\ninclude = pass.txt\n"
                            "[policy last]\npriority = 3\nmode = inherit\nprotocol = both\ninclude = include.txt\n",
                            encoding="ascii")
            last = json.loads(run(control, "--analyze-policy-json", path))["rules"][2]
            assert last["shadowed"] is shadowed and last["overlap"] is not shadowed, last
            assert last["first_overlap"] == "root"
            for proto in ("http", "tls"):
                selected = json.loads(run(control, "--explain-policy-json", path, proto, "child.pass.example.test"))
                assert selected["rule"]["id"] == ("fill" if shadowed or proto == "http" else "last")
        path.write_text(native + "exclude = pass.txt\n", encoding="ascii")
        assert json.loads(run(control, "--analyze-policy-json", path))["rules"][0]["empty"]
        for candidate in (first, second):
            assert json.loads(run(control, "--preview-policy-json", candidate))["reload_contract"]["comparison_key"] == key
        for changed in (native.replace("keep-http3", "default"), native.replace("observe-tls = true", "observe-tls = false")):
            path.write_text(changed, encoding="ascii")
            assert json.loads(run(control, "--preview-policy-json", path))["reload_contract"]["comparison_key"] != key

        for bad in (native.replace("priority = 10", "priority = 20"),
                    native.replace("include = pass.txt", r"include = ..\pass.txt"),
                    native.replace("protocol = http", "protocol = tls"),
                    native.replace("mode = pass", "mode = unknown"),
                    native.replace("observe-tls = true", "observe-tls = true\nobserve-tls = false"),
                    native.replace("version = 3", "version = 1"),
                    native.replace("version = 3", "version = 2"),
                    native.replace("activation = next-evaluation", ""),
                    native.replace("next-evaluation", "pinned"),
                    native.replace("next-evaluation", "next-evaluation\nactivation = next-evaluation")):
            path.write_text(bad, encoding="ascii")
            assert not run(control, "--preview-policy-json", path, expected=11)

        (directory / "profiles.ini").write_text(
            "version = 1\n[profile original]\narg = -r\ninclude = include.txt\nexclude = exclude.txt\n", encoding="ascii")
        path.write_text("version = 3\nactivation = next-evaluation\nimported-profile = original\n", encoding="ascii")
        report = json.loads(run(control, "--preview-policy-json", path))
        assert report["imported_profile"] == "original" and report["base_settings"]["include_count"] == 1, report
        assert report["reload_contract"] is None, report
        run(benchmark, "verify-managed-policy", path)
        run(benchmark, "verify-policy-evaluator", path)
        report = check_explanation(control, path, "http", "example.test", "valid", "imported-profile", "inherit")
        assert report["imported_profile"] == "original", report
    print("Policy schema, ordered rules, packet scope and legacy packet replay passed.")


if __name__ == "__main__":
    main()
