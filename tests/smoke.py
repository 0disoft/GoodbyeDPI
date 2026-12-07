"""Exercise the Windows CLI and service lifecycle against an in-process driver stub."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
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
    assert text.strip() == "v0.3.0", text
    run(["--help"], output=["Usage:", "--check-config"])
    run(["--check-config", "--debug-exit", "-9"], output=["Configuration is valid."])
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
        domain_list = Path(temporary) / "example domains.txt"
        domain_list.write_text("example.test\n", encoding="ascii")
        run(["--check-config", "--blacklist", str(domain_list)], output=["Domain list: enabled"])
        run(["--check-config", "--blacklist", str(domain_list) + ".missing"], expected=7,
            errors=["Cannot load domain list"])

    run(["--check-config", "--port", "1x"], expected=2, errors=["Port must"])
    run(["--check-config", "--port", "0"], expected=2, errors=["Port must"])
    run(["--check-config", "-f", "65536"], expected=9, errors=["Fragment size"])
    run(["--check-config", "--set-ttl", "256"], expected=10, errors=["Set TTL"])
    run(["--check-config", "--dns-port", "5353"], expected=5, errors=["Use --dns-addr"])
    run(["--check-config", "--auto-ttl=1-4-"], expected=8, errors=["Invalid auto TTL"])
    run(["--check-config", "--native-frag"], expected=11, errors=["requires an HTTP or HTTPS"])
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
    run(["-9"], scenario="service-stop",
        trace=["state 2", "open 1", "open 2", "state 4", "state 3", "shutdown 2",
               "close 2", "close 1", "state 1", "service-exit 0"])
    run(["-9", "--debug-exit"], trace=["open 1", "open 2", "close 2", "close 1"])
    run(["--dns-addr", "192.0.2.53", "--dnsv6-addr", "2001:db8::53"],
        expected=13, trace=["open 1", "dns-flush 0", "recv 1", "close 1"])
    both_packets = ["open 1", "open 2", "recv 1", "send 40", "recv 2", "send 60",
                    "recv 3", "close 2", "close 1"]
    run(["-4"], scenario="packets", expected=13, trace=both_packets,
        errors=["WinDivert receive failed"])
    run(["-4"], scenario="send-error", expected=13, trace=both_packets,
        errors=["WinDivert send failed", "WinDivert send failures: 2"])

    print(f"{count} CLI, packet and lifecycle cases passed for {executable.name}.")


if __name__ == "__main__":
    main()
