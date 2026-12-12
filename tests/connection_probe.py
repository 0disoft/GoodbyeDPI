"""Verify WinHTTP with a loopback server isolated from external DNS and sites."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread


def check_connection_probe(control):
    paths = []
    release_stall = Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            paths.append(self.path)
            assert not self.headers.get("Authorization"), self.headers
            assert not self.headers.get("Cookie"), self.headers
            if self.path == "/stall":
                release_stall.wait(timeout=13)
                return
            if self.path == "/ok":
                self.send_response(204)
            elif self.path == "/failure":
                self.send_response(503)
            elif self.path.startswith("/redirect?"):
                self.send_response(302)
                self.send_header("Location", "/must-not-be-requested")
            else:
                self.send_response(403)
            self.end_headers()

        def log_message(self, *args):
            pass

    def run(url, expected=0):
        return subprocess.run([str(control), "--probe", url, "--json"], cwd=control.parent,
                              text=True, capture_output=True, timeout=15, check=expected == 0)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            redirected = run(base + "/redirect?fixture=1")
            report = json.loads(redirected.stdout)
            assert report["schema_version"] == 1 and report["transport"] == "winhttp_direct_tcp", report
            assert report["http_status"] == 302 and report["windows_error"] == 0, report
            assert report["stages"] == {"dns": "not_applicable", "tcp": "ok", "tls": "not_applicable", "http": "ok"}, report
            assert report["context_stable"] and report["before"] == report["after"], report
            assert "fixture=1" not in redirected.stdout, redirected.stdout

            report = json.loads(run(f"http://localhost:{server.server_port}/denied").stdout)
            assert report["http_status"] == 403 and report["stages"]["http"] == "ok", report
            assert report["stages"]["dns"] in {"ok", "not_observed"}, report
            assert paths == ["/redirect?fixture=1", "/denied"], paths

            for url in ("ftp://127.0.0.1/a", "http://", base + "/#fragment", "http://user:pass@localhost/",
                        "http://127.0.0.1:0/", "http://127.0.0.1:65536/", "http://localhost:/",
                        "http://local%68ost/", base + "/space here", "http://localhost\\other/path"):
                rejected = run(url, expected=87)
                assert rejected.returncode == 87 and not rejected.stdout, (url, rejected)
            assert len(paths) == 2, paths
            def batch(*targets):
                return subprocess.run([str(control), "--probe-batch", *targets], cwd=control.parent,
                                      text=True, capture_output=True, timeout=15)

            for args in ((), (base, "ftp://localhost"), (base,) * 13):
                rejected = batch(*args)
                assert rejected.returncode == 87 and not rejected.stdout, rejected
            assert len(paths) == 2, paths
            targets = [base + path for path in ("/denied", "/ok", "/redirect?private=1", "/failure")] * 3
            group = batch(*targets)
            assert group.returncode == 0, group
            assert all(secret not in group.stdout for secret in
                       ("127.0.0.1", "private", "/denied", "run_id", "profile", "pid")), group.stdout
            result = json.loads(group.stdout)
            assert result["stable"] and result["generation"] is None, result
            rows = result["results"]
            assert [row["index"] for row in rows] == list(range(1, 13)), rows
            assert [row["outcome"] for row in rows] == ["http_4xx", "success", "redirect", "http_5xx"] * 3, rows
            assert all(row["explanation"] and row["stages"]["http"] == "ok" for row in rows)
            assert len(paths) == 14, paths
            stalled = run(base + "/stall", expected=1)
            report = json.loads(stalled.stdout)
            assert stalled.returncode == 1 and report["windows_error"] == 12002 and report["http_status"] is None, report
            assert report["stages"]["tcp"] == "ok" and report["stages"]["http"] == "failed", report
        finally:
            release_stall.set()
            server.shutdown()
            worker.join(timeout=3)

    with socket.socket() as closed_port:
        closed_port.bind(("127.0.0.1", 0))
        unavailable = run(f"http://127.0.0.1:{closed_port.getsockname()[1]}/", expected=1)
        report = json.loads(unavailable.stdout)
        assert unavailable.returncode == 1 and report["http_status"] is None, (unavailable, report)
        assert report["stages"]["tcp"] == "failed" and report["stages"]["http"] == "not_observed", report


def check_compatibility_report(control):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    class IPv6Server(ThreadingHTTPServer):
        address_family = socket.AF_INET6

    reports = []
    for address, kind, server_type in (("127.0.0.1", "ipv4", ThreadingHTTPServer),
                                        ("::1", "ipv6", IPv6Server)):
        with server_type((address, 0), Handler) as server:
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            host = f"[{address}]" if kind == "ipv6" else address
            url = f"http://{host}:{server.server_port}/private-test-path?key=private-test-query"
            try:
                result = subprocess.run([str(control), "--compat-report", url], cwd=control.parent,
                                        text=True, capture_output=True, timeout=15, check=True)
            finally:
                server.shutdown()
                worker.join(timeout=3)
            report = json.loads(result.stdout)
            assert report["schema_version"] == 1 and report["target"] == {"scheme": "http", "address_kind": kind}, report
            assert report["connection"]["stages"] == {"dns": "not_applicable", "tcp": "ok",
                                                       "tls": "not_applicable", "http": "ok"}, report
            assert report["connection"]["http_status"] == 204, report
            for private in (address, ":" + str(server.server_port), "private-test-path", "private-test-query"):
                assert private not in result.stdout, result.stdout
            reports.append(report)
    return reports


def check_saved_comparison(fixture):
    with TemporaryDirectory(prefix="gdpi-private-report-") as directory:
        root = Path(directory)
        file = root / "local-\uacf5\uac1c.gdc"
        subprocess.run([str(fixture)], cwd=root, check=True, timeout=15)
        stable = (root / "stable.json").read_text(encoding="ascii")
        reopened = (root / "reopened.json").read_text(encoding="ascii")
        changed = (root / "changed.json").read_text(encoding="ascii")
        baseline = (root / "baseline.json").read_text(encoding="ascii")
        assert stable == reopened
        for exported in (stable, changed, baseline):
            for private in ("127.0.0.1", "9797", "private-test", "314159", "271828", "gdpi-private-report-"):
                assert private not in exported, (private, exported)
        baseline = json.loads(baseline)
        assert baseline["comparable"] is False and baseline["latest"] is None, baseline

        report = json.loads(stable)
        assert report["schema_version"] == 1 and report["comparable"] is True, report
        assert report["baseline"]["http_status"] == 204 and report["latest"]["http_status"] == 403, report
        assert report["baseline"]["outcome"] == "success" and report["latest"]["outcome"] == "http_4xx"
        assert report["baseline"]["before"]["driver"] == "ready", report
        assert report["baseline"]["before"]["policy_activation"] == "applied", report
        assert report["latest"]["after"]["applied_generation"] == "18446744073709551615", report
        assert report["latest"]["stages"] == {
            "dns": "not_applicable", "tcp": "ok", "tls": "not_applicable", "http": "ok",
        }, report
        report = json.loads(changed)
        assert report["comparable"] is False and report["latest"]["context_stable"] is False, report
        assert report["latest"]["after"]["policy_activation"] == "policy_slots_full", report
        assert report["latest"]["after"]["applied_generation"] == "18446744073709551614", report

        valid = file.read_bytes()
        assert b"127.0.0.1:9797/private-test-path?private-test-key=1" in valid
        assert b"private-test-profile" not in valid
        for corrupt in (
            valid[:-2], valid + b"\x00", valid + b"\n", b"A" * 5000,
            valid.replace(b"comparison 1", b"comparison 2"),
            valid.replace(b"18446744073709551615", b"18446744073709551616"),
            valid.replace(b"127.0.0.1:", b"user:password@127.0.0.1:"),
            valid.replace(b" 3 2 1 ", b" 9 2 1 ", 1),
        ):
            assert corrupt != valid
            file.write_bytes(corrupt)
            rejected = subprocess.run([str(fixture), "open"], cwd=root, capture_output=True, timeout=15)
            assert rejected.returncode == 13, (corrupt[:250], rejected)
            assert (root / "reopened.json").read_text(encoding="ascii") == reopened
        assert not list(root.glob("*.tmp"))


def check_probe_cancellation(fixture):
    request_arrived = Event()
    release_request = Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            assert self.path == "/cancel", self.path
            request_arrived.set()
            release_request.wait(timeout=20)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            arguments = [str(fixture), "cancel", str(server.server_port)]
            with subprocess.Popen(arguments, cwd=fixture.parent, text=True, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                try:
                    assert request_arrived.wait(timeout=10), "The probe did not reach the loopback server."
                    stdout, stderr = child.communicate("c", timeout=15)
                    assert child.returncode == 0, (child.returncode, stdout, stderr)
                finally:
                    if child.poll() is None:
                        child.kill()
        finally:
            release_request.set()
            server.shutdown()
            worker.join(timeout=3)


if __name__ == "__main__":
    fixture = Path(sys.argv[1]).resolve(strict=True)
    check_saved_comparison(fixture)
    print("Saved comparison round trip, input validation, service stability and redacted support report passed.")
    check_probe_cancellation(fixture)
    print("An in-flight WinHTTP probe was cancelled without saving a sample.")
