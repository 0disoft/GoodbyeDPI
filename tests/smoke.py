"""Exercise the Windows CLI and service lifecycle against an in-process driver stub."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from connection_probe import check_compatibility_report, check_connection_probe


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

    preview_command = "--preview-config-json"
    preview = json.loads(run([preview_command], scenario="service-diagnostics"))
    assert preview["schema_version"] == 1 and preview["version"] == version[1], preview
    assert preview["profile"] is None and preview["default_preset"] == "-9" and not preview["inputs"], preview
    assert preview["settings"]["quic_block"] and preview["filters"]["quic"], preview
    assert preview["settings"]["fragmentation"]["https_bytes"] == 2, preview
    assert preview["settings"]["dns_ipv4"] is None and preview["filters"]["passive"] is None, preview
    assert "quic_block" in preview["independent_of_domain_policy"], preview
    observe = json.loads(run([preview_command, "--observe-tls"]))
    assert observe["default_preset"] == "-9" and observe["settings"]["observe_tls"], observe
    assert observe["filters"] == preview["filters"], observe

    preview = json.loads(run(
        [preview_command, "--dns-addr", "192.0.2.53", "--dns-port=5353",
         "--dnsv6-addr", "2001:db8::53", "--fake-resend", "0", "--debug-exit"],
        errors=["WARNING: fake-resend is 0"],
    ))
    assert preview["settings"]["dns_ipv4"] == {"address": "192.0.2.53", "port": 5353}, preview
    assert preview["settings"]["dns_ipv6"] == {"address": "2001:db8::53", "port": 53}, preview
    assert preview["settings"]["exit_after_filter_check"] and preview["settings"]["fake_requests"]["resend"] == 0
    assert preview["inputs"] == [
        {"option": option, "source": "cli"} for option in
        ("--dns-addr", "--dns-port", "--dnsv6-addr", "--fake-resend", "--debug-exit")
    ], preview
    assert "udp.DstPort == 5353" in preview["filters"]["packet"], preview
    preview = json.loads(run([preview_command, "-rq", "--keep-quic", "-f", "2", "-k", "3"],
                             errors=["HTTP fragment size is already set to 2"]))
    assert preview["inputs"] == [{"option": option, "source": "cli"} for option in
                                 ("-r", "-q", "--keep-quic", "-f", "-k")], preview
    assert preview["settings"]["fragmentation"]["persistent_http_bytes"] == 2, preview
    assert run([preview_command, "--port=0"], expected=2, errors=["Port must"]) == ""
    assert run([preview_command, "--help"], expected=1, errors=["Choose one inspection command"]) == ""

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
        preview = json.loads(run([preview_command, "--config", str(profile), "--keep-quic", "--allow-no-sni"]))
        assert preview["profile"] == "default" and preview["default_preset"] is None, preview
        assert preview["inputs"] == [
            {"option": "-9", "source": "profile", "line": 3},
            {"option": "--include-domains", "source": "profile", "line": 4},
            {"option": "--exclude-domains", "source": "profile", "line": 5},
            {"option": "--keep-quic", "source": "cli"},
            {"option": "--allow-no-sni", "source": "cli"},
        ], preview
        assert preview["domain_policy"]["include_count"] == preview["domain_policy"]["exclude_count"] == 1
        assert not preview["domain_policy"]["allow_missing_sni"], preview
        assert not preview["settings"]["quic_block"] and preview["filters"]["quic"] is None, preview
        run(["--preview-config", "--config", str(profile), "--keep-quic"],
            output=["Profile: default", "Block QUIC/HTTP3: 0", "-9 (profile line 3)",
                    "--keep-quic (command line)", "QUIC and legacy TCP window tuning use independent scopes"])
        preview = json.loads(run([preview_command, "--managed", "--config", str(profile), "--profile", "empty"]))
        assert preview["profile"] == "empty" and preview["default_preset"] is None and not preview["inputs"], preview
        assert run([preview_command, "--list-profiles", "--config", str(profile)], expected=11) == ""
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
        for family, first, second in (("ipv4", 101, 56), ("ipv6", 121, 76)):
            run([*tls_options, "--observe-tls"], scenario=f"tls-observe-{family}", expected=13,
                trace=["open 1", "recv 1", f"send {first}", "recv 2", f"send {second}", "recv 3", "close 1"],
                output=["TLS observation: named=1 missing=0 incomplete=1 invalid=0 ech=0 reassembled=1"])
        run([*tls_options, "--allow-no-sni", "--observe-tls"], scenario="tls-unresolved", expected=13,
            trace=["open 1", "recv 1", "send 151", "recv 2", "send 137", "recv 3", "send 121", "recv 4", "close 1"],
            output=["TLS observation: named=0 missing=0 incomplete=1 invalid=1 ech=1 reassembled=0",
                    "excluded=0 not-included=0 unresolved=2"])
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
               "state 4", "recv 1", "send 40", "recv 2", "close 1", "status-written 2",
               "status-record-written 2", "state 1",
               "service-exit 13"])
    run(["-r"], scenario="service-status-coalesce",
        trace=["state 2", "open 1", "state 4", "live-snapshot 1", "producer-progress 3", "live-snapshot 3",
               "state 3", "shutdown 1", "close 1", "final-snapshot 3", "state 1", "service-exit 0"])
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

    if args.control:
        control = args.control.resolve(strict=True)
        check_connection_probe(control)
        check_compatibility_report(control)
        probe = subprocess.run([str(control), "--invalid"], cwd=control.parent, timeout=15)
        assert probe.returncode == 87, (control, probe.returncode)
        for options in (("--setup-run", "--allow-unsigned"),
                        ("--setup-install", "--allow-unsigned", "--allow-unsigned")):
            invalid_setup = subprocess.run([str(control), *options], cwd=control.parent,
                                           capture_output=True, timeout=15)
            assert invalid_setup.returncode == 87, (options, invalid_setup.returncode)
        probe = subprocess.run([str(control), "--status", "--json"], cwd=control.parent,
                               capture_output=True, text=True, timeout=15)
        status = json.loads(probe.stdout)
        assert status["schema_version"] == 1 and status["query_error"] == probe.returncode, status
        if probe.returncode == 1060:
            assert status["service_state"] == "not_installed" and status["engine"] is None, status
        preview = subprocess.run([str(control), "--preview-config-json", "-9", "--keep-quic"],
                                 cwd=control.parent, capture_output=True, text=True, timeout=15, check=True)
        assert json.loads(preview.stdout) == json.loads(run(["--preview-config-json", "-9", "--keep-quic"]))
        with tempfile.TemporaryDirectory() as temporary:
            profiles = Path(temporary) / "profiles.ini"
            profiles.write_text(run(["--print-builtin-profiles"]), encoding="ascii")
            assert run(["--list-profiles", "--config", str(profiles)]).splitlines() == ["default", "keep-http3"]
            for name, arguments in (("default", ["-9"]), ("keep-http3", ["-9", "--keep-quic"])):
                named = json.loads(run(["--preview-config-json", "--config", str(profiles), "--profile", name]))
                direct = json.loads(run(["--preview-config-json", *arguments]))
                assert named["settings"] == direct["settings"] and named["filters"] == direct["filters"], named
                assert bool(named["filters"]["quic"]) == (name == "default"), named
        invalid = subprocess.run([str(control), "--preview-config-json", "--port=0"], cwd=control.parent,
                                 capture_output=True, text=True, timeout=15)
        assert invalid.returncode == 2 and not invalid.stdout, (invalid.returncode, invalid.stderr)
        with tempfile.TemporaryDirectory() as temporary:
            isolated = Path(temporary) / control.name
            shutil.copyfile(control, isolated)
            probe = subprocess.run([str(isolated), "--diagnose", "--json"], cwd=control.parent,
                                   capture_output=True, text=True, timeout=15, check=True)
            diagnostics = json.loads(probe.stdout)
            assert diagnostics["schema_version"] == 1 and diagnostics["version"] == version[1], diagnostics
            assert diagnostics["bundle"]["engine"]["state"] == "missing", diagnostics
            assert diagnostics["bundle"]["windivert_dll"]["state"] == "missing", diagnostics
            if diagnostics["bundle"]["native_driver_file"]:
                assert diagnostics["bundle"]["native_driver"]["state"] == "missing", diagnostics
            setup = subprocess.run([str(isolated), "--setup", "--json"], cwd=control.parent,
                                   capture_output=True, text=True, timeout=15, check=True)
            plan = json.loads(setup.stdout)
            assert plan["schema_version"] == 1 and plan["service_query_error"] == status["query_error"], plan
            assert plan["actions"] == {"preview": False, "run_once": False, "install": False}, plan
            assert diagnostics["bfe"]["state"] in ("running", "stopped", "starting", "stopping",
                                                  "paused", "transitioning", "unknown", "not_installed")
            if status["service_state"] == "not_installed":
                assert diagnostics["managed_service"]["service_state"] == "not_installed", diagnostics
                assert diagnostics["filter_readiness"] == "unconfirmed", diagnostics
            probe = subprocess.run([str(isolated), "--diagnose"], cwd=control.parent,
                                   capture_output=True, text=True, timeout=15, check=True)
            assert "WinDivert.dll: missing" in probe.stdout and "Base Filtering Engine:" in probe.stdout
        print(f"Controller startup, built-in profiles, setup, local diagnostics and loopback probe passed for {control.name}.")
    print(f"{count} CLI, packet and lifecycle cases passed for {executable.name}.")


if __name__ == "__main__":
    main()
