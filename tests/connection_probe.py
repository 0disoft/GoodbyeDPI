"""Verify WinHTTP with a loopback server isolated from external DNS and sites."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import subprocess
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
            if self.path.startswith("/redirect?"):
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
