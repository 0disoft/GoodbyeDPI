"""Exercise the Windows CLI and service lifecycle against an in-process driver stub."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("--control", type=Path)
    args = parser.parse_args()
    executable = args.executable.resolve(strict=True)
    count = 0

    def run(options, *, scenario="", expected=0, trace=(), output=(), errors=()):
        nonlocal count
        environment = {**os.environ, "GOODBYEDPI_TEST_SCENARIO": scenario}
        case = subprocess.run(
            [str(executable), *options], cwd=executable.parent, env=environment,
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
        )
        label = f"{scenario or 'cli'} {options}"
        assert case.returncode == expected, (label, case.returncode, case.stdout, case.stderr)
        observed = [line for line in case.stderr.splitlines() if line.startswith("stub ")]
        assert observed == [f"stub {entry}" for entry in trace], (label, observed)
        for substring in output:
            assert substring in case.stdout, (label, substring, case.stdout)
        for substring in errors:
            assert substring in case.stderr, (label, substring, case.stderr)
        count += 1
        return case.stdout

    baseline = json.loads(Path(__file__).with_name("cli-baseline.json").read_text())
    for case in baseline["cases"]:
        text = run(["--check-config", *case["args"]], output=["Configuration is valid."])
        summary = re.search(r"^Block passive:.*?^Max payload size: [0-9]+$", text, re.M | re.S)
        assert summary and summary[0].splitlines() == case["summary"], (case["args"], text)

    text = run(["--version"])
    header = Path(__file__).resolve().parents[1] / "src" / "version.h"
    version = re.search(r'^#define GOODBYEDPI_VERSION "([^"]+)"$', header.read_text(), re.M)
    assert version and text.strip() == version[1], text
    run(["--help"], output=["Usage:", "--check-config"])
    run(["--check-config", "--debug-exit", "-9"], output=["Configuration is valid."])
    run(["--check-config", "-1"], scenario="service-diagnostics",
        output=["Configuration is valid."])
    run(
        ["--check-config", "--dns-addr", "192.0.2.53", "--dns-port", "5353",
         "--dnsv6-addr", "2001:db8::53", "--dnsv6-port", "5354"],
        output=["IPv4 DNS resolver: 192.0.2.53 port 5353",
                "IPv6 DNS resolver: 2001:db8::53 port 5354", "udp.DstPort == 5353",
                "udp.DstPort == 5354"],
    )
    run(["--check-config", "--max-payload", "808"], output=["Max payload size: 808"])
    run(["--check-config", "--max-payload=809"], output=["Max payload size: 809"])
    run(["--check-config", "--auto-ttl", "1-4-11"], output=["auto: 1-4-11"])
    run(["--check-config", "--auto-ttl=5"], output=["auto: 5-5-10"])

    with tempfile.TemporaryDirectory() as temporary:
        separated = Path(temporary) / executable.name
        shutil.copyfile(executable, separated)
        environment = {**os.environ, "PATH": str(executable.parent) + os.pathsep + os.environ["PATH"]}
        missing_dll = subprocess.run(
            [str(separated), "--version"], cwd=executable.parent, env=environment,
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
        )
        assert missing_dll.returncode == 12, missing_dll
        assert "Cannot load a compatible WinDivert.dll beside goodbyedpi.exe." in missing_dll.stderr, missing_dll
        count += 1

        domain_list = Path(temporary) / "example domains.txt"
        domain_list.write_text("example.test\n", encoding="ascii")
        run(["--check-config", "--blacklist", str(domain_list)], output=["Domain list: enabled"])
        run(["--check-config", "--blacklist", str(domain_list) + ".missing"], expected=7,
            errors=["Cannot load domain list"])
        domain_list.write_bytes(b"\xef\xbb\xbf# domains\r\nExample.TEST.\r\nexample.test\r\n")
        exclusion = Path(temporary) / "exceptions.txt"
        exclusion.write_text("exempt.example.test\n", encoding="ascii")
        profile = Path(temporary) / "profiles.ini"
        profile.write_text(
            "version = 1\n[profile default]\narg = -9\ninclude = example domains.txt\n"
            "exclude = exceptions.txt\n[profile http]\narg = -r\ninclude = example domains.txt\n"
            "exclude = exceptions.txt\n[profile empty]\n",
            encoding="utf-8-sig",
        )
        run(["--check-config", "--config", str(profile)],
            output=["Profile: default", "Block QUIC/HTTP3: 1", "Domains included: 1; excluded: 1"])
        run(["--config", str(profile), "--keep-quic", "--check-config"],
            output=["Profile: default", "Block QUIC/HTTP3: 0"])
        run(["--check-config", f"--config={profile}", "--profile=empty"],
            output=["Profile: empty", "Block QUIC/HTTP3: 0", "Domain list: disabled"])
        run(["--check-config", "--config", str(profile), "--profile", "missing"], expected=11,
            errors=["Profile 'missing' was not found"])
        run(["--check-config", "--profile", "http"], expected=11,
            errors=["--profile requires --config FILE"])
        run(["--check-config", "--config", str(profile), "--include-domains", str(exclusion)],
            output=["Domains included: 2; excluded: 1"])
        assert run(["--list-profiles", "--managed", "--config", str(profile)]).splitlines() == ["default", "http", "empty"]
        run(["--check-config", "--managed", "--config", str(profile)],
            output=["Profile: default", "Domains included: 1; excluded: 1"])
        run(["--check-config", "--managed", "--config", str(profile), "--include-domains", str(exclusion)],
            expected=11, errors=["Use --managed"])
        run(["--config", str(profile), "--profile", "http"], scenario="scoped-http", expected=13,
            trace=["open 1", "recv 1", "send 86", "recv 2", "send 85", "recv 3", "send 83",
                   "recv 4", "send 101", "recv 5", "close 1"])
        tls_options = ["-e", "7", "--native-frag", "--frag-by-sni", "--include-domains", str(domain_list)]
        run([*tls_options, "--exclude-domains", str(exclusion), "--allow-no-sni"],
            scenario="tls-ipv6-scope", expected=13,
            trace=["open 1", "recv 1", "send 121", "send 76", "recv 2", "send 140",
                   "recv 3", "send 138", "recv 4", "send 110", "recv 5", "close 1"])
        run(tls_options, scenario="tls-ipv6-no-sni", expected=13,
            trace=["open 1", "recv 1", "send 110", "recv 2", "close 1"])
        run([*tls_options, "--allow-no-sni"], scenario="tls-ipv6-allow-no-sni", expected=13,
            trace=["open 1", "recv 1", "send 67", "send 103", "recv 2", "close 1"])
        invalid_profiles = (
            "version = 2\n[profile default]\n",
            "version = 1\n[profile default]\n[profile default]\n",
            "version = 1\n[profile default]\narg = --config=child.ini\n",
        )
        for invalid in invalid_profiles:
            profile.write_text(invalid, encoding="ascii")
            run(["--check-config", "--config", str(profile)], expected=11,
                errors=["Invalid profile file"])
        profile.write_text("version = 1\n[profile first]\narg = -r\n[profile second]\narg = --port=0\n", encoding="ascii")
        assert run(["--list-profiles", "--config", str(profile)]).splitlines() == ["first", "second"]
        run(["--check-config", "--config", str(profile), "--profile", "second"], expected=2,
            errors=["Port must", "Profile 'second'", f"{profile}:5"])
        for leaf in ("../outside.txt", "missing.txt", "C:\\outside.txt"):
            profile.write_text(f"version = 1\n[profile first]\narg = -r\n[profile second]\nexclude = {leaf}\n", encoding="ascii")
            run(["--check-config", "--config", str(profile), "--profile", "first"], output=["Configuration is valid."])
            run(["--check-config", "--managed", "--config", str(profile), "--profile", "first"], expected=11,
                errors=["a managed domain list must be a local .txt file", "profile 'second'", f"{profile}:5"])
        profile.write_text("version = 1\n[profile default]\ninclude = missing.txt\narg = --port=0\n", encoding="ascii")
        run(["--check-config", "--config", str(profile)], expected=7,
            errors=["Cannot load domain list", "Profile 'default'", f"{profile}:3"])
        profile.write_text("version = 1\n[profile default]\narg = --fake-with-sni\narg = " + "x" * 254 + "\n", encoding="ascii")
        run(["--check-config", "--config", str(profile)], expected=11,
            errors=["custom SNI", "Profile 'default'", f"{profile}:4"])
        profile.write_text("version = 1\n[profile default]\narg = -m\narg = -Zr\n", encoding="ascii")
        run(["--check-config", "--config", str(profile)], expected=1,
            errors=[f"Invalid option: -Zr. See --help.\nProfile 'default' at {profile}:4."])
        profile.write_text("version = 1\n[profile default]\narg = -rn\n", encoding="ascii")
        run(["--check-config", "--config", str(profile)], expected=11,
            errors=["requires an HTTP or HTTPS", "Profile 'default'", f"{profile}:3"])
        profile.write_text("version = 1\n[profile default]\narg = --auto-ttl\narg = nope\n", encoding="ascii")
        run(["--check-config", "--config", str(profile)], expected=8,
            errors=["Invalid auto TTL", "Profile 'default'", f"{profile}:4"])
        domain_list.write_text("valid.test\ninvalid..test\n", encoding="ascii")
        run(["--check-config", "--exclude-domains", str(domain_list)], expected=7,
            errors=["Invalid domain or list limit reached", ":2."])

    run(["--check-config", "--port", "1x"], expected=2, errors=["Port must"])
    run(["--check-config", "--port", "0"], expected=2, errors=["Port must"])
    run(["--check-config", "-f", "65536"], expected=9, errors=["Fragment size"])
    run(["--check-config", "--set-ttl", "256"], expected=10, errors=["Set TTL"])
    run(["--check-config", "--dns-port", "5353"], expected=5, errors=["Use --dns-addr"])
    run(["--check-config", "--auto-ttl=1-4-"], expected=8, errors=["Invalid auto TTL"])
    run(["--check-config", "--native-frag"], expected=11, errors=["requires an HTTP or HTTPS"])
    run(["--check-config", "-k", "8"], output=["Fragment HTTP: 8", "Fragment persistent HTTP: 8"])
    run(["--check-config", "--fake-from-hex", "NO"], expected=11, errors=["custom HEX"])
    run(["--check-config", "--fake-with-sni", "x" * 254], expected=11, errors=["custom SNI"])
    run(["--check-config", "--fake-gen", "30"], output=["custom payloads: 30"])
    run(["--check-config", "--fake-gen", "30", "--fake-gen", "1"], expected=11,
        errors=["Could not generate"])
    run(["--check-config", "--unknown"], expected=1, errors=["Invalid option"])
    run(["--check-config", "unused"], expected=1, errors=["Unexpected argument"])

    run(["-1"], scenario="partial", expected=12, trace=["open 1", "open 2", "close 1"],
        errors=["Cannot open the packet filter"])
    run(["-1"], scenario="service-partial", expected=12,
        trace=["state 2", "open 1", "open 2", "close 1", "state 1", "service-exit 12"])
    run(["-1"], scenario="service-diagnostics", expected=12,
        trace=["state 2", "starting 0", "open 1", "open 2", "close 1", "failed 12",
               "last-error 5", "state 1", "service-exit 12"])
    run(["-r"], scenario="service-status-storage", expected=13,
        trace=["state 2", "status-event Service diagnostics registry open failed during starting (Windows error 5).",
               "open 1", "status-event Service diagnostics write failed during ready (Windows error 29).",
               "state 4", "recv 1", "send 40", "recv 2", "close 1", "status-written 3",
               "status-record-written 2", "state 1",
               "service-exit 13"])
    run(["-9"], scenario="service-stop",
        trace=["state 2", "open 1", "open 2", "state 4", "recv-wait 2", "state 3", "shutdown 2",
               "recv-released 2", "close 2", "close 1", "state 1", "service-exit 0"])
    run(["-9", "--debug-exit"], trace=["open 1", "open 2", "close 2", "close 1"])
    run(["-9", "--debug-exit"], scenario="quic-filter",
        trace=["open 1", "quic-filter-cases 9", "open 2", "close 2", "close 1"])
    run(["-9", "--keep-quic", "--debug-exit"], scenario="quic-filter",
        trace=["open 1", "close 1"])
    run(["--dns-addr", "192.0.2.53", "--dnsv6-addr", "2001:db8::53"],
        expected=13, trace=["open 1", "dns-flush 0", "recv 1", "close 1"])
    run(["--dns-addr", "192.0.2.53"], scenario="dns-library", expected=13,
        trace=["open 1", "dns-system-library 1", "dns-flush 0", "recv 1", "close 1"])
    for resolver, options, length in (
        ("dns4", ["--dns-addr", "192.0.2.53", "--dns-port", "5353"], 52),
        ("dns6", ["--dnsv6-addr", "2001:db8::35", "--dnsv6-port", "5353"], 72),
    ):
        packets = [entry for n in range(1, 6) for entry in (f"recv {n}", f"send {length}")]
        run(options, scenario=resolver, expected=13,
            trace=["open 1", "dns-flush 0", *packets, "recv 6", "close 1"])
    both_packets = ["open 1", "open 2", "recv 1", "send 40", "recv 2", "send 60",
                    "recv 3", "close 2", "close 1"]
    run(["-4"], scenario="packets", expected=13, trace=both_packets,
        errors=["WinDivert receive failed"])
    run(["-4"], scenario="send-error", expected=13, trace=both_packets,
        errors=["WinDivert send failed", "WinDivert send failures: 2"])

    for mode, scenario, lengths in (
        ("--native-frag", "http-fin", (48, 78)),
        ("--reverse-frag", "http-fin-reverse", (78, 48)),
    ):
        run(["-f", "8", mode], scenario=scenario, expected=13,
            trace=["open 1", "recv 1", *(f"send {length}" for length in lengths), "recv 2", "close 1"])
    for mode, scenario, attempts in (
        ("--native-frag", "http-fragment-fail-first", ("send 48", "send 86")),
        ("--reverse-frag", "http-fragment-fail-second", ("send 78", "send 48", "send 86")),
    ):
        run(["-f", "8", mode], scenario=scenario, expected=13,
            trace=["open 1", "recv 1", *attempts, "recv 2", "close 1"],
            errors=["WinDivert send failed", "WinDivert send failures: 1"])
    run(["-k", "8"], scenario="http-persistent", expected=13,
        trace=["open 1", "recv 1", "send 48", "send 78", "recv 2", "send 48", "send 78",
               "recv 3", "close 1"])
    run(["-r", "--max-payload", "39"], scenario="payload-limit", expected=13,
        trace=["open 1", "recv 1", "send 79", "recv 2", "close 1"])

    print(f"{count} CLI, packet and lifecycle cases passed for {executable.name}.")
    if args.control:
        control = args.control.resolve(strict=True)
        probe = subprocess.run([str(control), "--invalid"], cwd=control.parent, timeout=15)
        assert probe.returncode == 87, (control, probe.returncode)
        probe = subprocess.run([str(control), "--status", "--json"], cwd=control.parent,
                               capture_output=True, text=True, timeout=15)
        status = json.loads(probe.stdout)
        assert status["schema_version"] == 1 and status["query_error"] == probe.returncode, status
        if probe.returncode == 1060:
            assert status["service_state"] == "not_installed" and status["engine"] is None, status
        print(f"Controller startup and status JSON passed for {control.name}.")


if __name__ == "__main__":
    main()
