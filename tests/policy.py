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


def main():
    control, benchmark = (Path(path).resolve() for path in sys.argv[1:])
    run(benchmark, "verify-policy-flows")
    reference, optimized = (
        dict(field.split("=", 1) for field in run(benchmark, "policy-generations", mode).split())
        for mode in ("reference", "optimized")
    )
    assert reference["signature"] == optimized["signature"], (reference, optimized)
    run(benchmark, "policy-generations", "transition")
    with TemporaryDirectory(prefix="gdpi-policy-") as temporary:
        directory = Path(temporary)
        (directory / "include.txt").write_text("example.test\n", encoding="ascii")
        (directory / "pass.txt").write_text("pass.example.test\n", encoding="ascii")
        (directory / "exclude.txt").write_text("excluded.example.test\n", encoding="ascii")
        native = """version = 2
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
        assert report["schema_version"] == 2 and report["unmatched"] == "pass", report
        assert [rule["id"] for rule in report["rules"]] == ["bypass", "change"], report
        assert report["base_settings"]["observe_tls"] and not report["base_settings"]["quic_block"], report
        contract = report["reload_contract"]
        assert contract["preset"] == "keep-http3" and contract["observe_tls"] is True, report
        key = contract["comparison_key"]
        assert len(key) == 4 and key[:2] == ["keep-http3", "true"] and all(isinstance(field, str) for field in key), key
        run(benchmark, "verify-managed-policy", path)

        (directory / "equivalent.txt").write_bytes(b"# alternate source\r\nEXAMPLE.test.\r\nexample.test\r\n")
        first = directory / "first.ini"
        second = directory / "second.ini"
        first.write_text(native.split("[policy bypass]", 1)[0], encoding="ascii")
        second.write_text(first.read_text(encoding="ascii").replace("include.txt", "equivalent.txt")
                          .replace("exclude.txt", "pass.txt").replace("http-host-case", "pass"), encoding="ascii")
        run(benchmark, "verify-policy-sharing", first, second)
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
                    native.replace("version = 2", "version = 1")):
            path.write_text(bad, encoding="ascii")
            assert not run(control, "--preview-policy-json", path, expected=11)

        (directory / "profiles.ini").write_text(
            "version = 1\n[profile original]\narg = -r\ninclude = include.txt\nexclude = exclude.txt\n", encoding="ascii")
        path.write_text("version = 2\nimported-profile = original\n", encoding="ascii")
        report = json.loads(run(control, "--preview-policy-json", path))
        assert report["imported_profile"] == "original" and report["base_settings"]["include_count"] == 1, report
        assert report["reload_contract"] is None, report
        run(benchmark, "verify-managed-policy", path)
    print("Policy schema, ordered rules, packet scope and legacy packet replay passed.")


if __name__ == "__main__":
    main()
