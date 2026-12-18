"""Exercise safe Gladinet 2025 version detectors on loopback HTTP."""

import json
import os
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = {
    cve: ROOT / "cves" / f"{cve}.yaml"
    for cve in ("CVE-2025-11371", "CVE-2025-12480", "CVE-2025-14611", "CVE-2025-30406")
}
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
        if self.server.catch_all or self.path == self.server.allowed_path:
            status, content_type, body, headers = self.server.response
        else:
            status, content_type, body, headers = 404, "text/plain", "not found", {}
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_args):
        pass


def page(product, build, *, title=None, copyright=True, prefix=""):
    footer = ""
    if copyright:
        footer = (
            "<footer>©2008-2026 GLADINET, INC. ALL RIGHTS RESERVED."
            f"<span>(Build {build})</span></footer>"
        )
    return (
        f"{prefix}<!doctype html><html><head><title>{title or product + ' - Login'}</title>"
        "</head><body><form><input name='username'><input name='password'></form>"
        f"{footer}</body></html>"
    )


def expected(*cves):
    return set(cves)


def fixtures():
    all_centrestack = expected("CVE-2025-11371", "CVE-2025-14611", "CVE-2025-30406")
    triofox_old = expected("CVE-2025-11371", "CVE-2025-12480", "CVE-2025-14611")
    yield "CentreStack last confirmed 30406", "", "/portal/LoginPage.aspx", (200, "text/html", page("CentreStack", "16.1.10296.56315"), {}), False, all_centrestack
    yield "CentreStack 30406 uncertainty gap", "", "/portal/LoginPage.aspx", (200, "text/html", page("CentreStack", "16.1.10296.56316"), {}), False, expected("CVE-2025-11371", "CVE-2025-14611")
    yield "CentreStack 11371 affected maximum", "", "/portal/LoginPage.aspx", (200, "text/html", page("CentreStack", "16.7.10368.56560"), {}), False, expected("CVE-2025-11371", "CVE-2025-14611")
    yield "CentreStack 11371 uncertainty gap", "", "/portal/LoginPage.aspx", (200, "text/html", page("CentreStack", "16.7.10368.56561"), {}), False, expected("CVE-2025-14611")
    yield "CentreStack before 11371 fix", "", "/portal/LoginPage.aspx", (200, "text/html", page("CentreStack", "16.10.10408.56682"), {}), False, expected("CVE-2025-14611")
    yield "CentreStack 11371 fixed", "", "/portal/LoginPage.aspx", (200, "text/html", page("CentreStack", "16.10.10408.56683"), {}), False, expected("CVE-2025-14611")
    yield "CentreStack last 14611 affected", "", "/portal/LoginPage.aspx", (200, "text/html", page("CentreStack", "16.12.10420.56790"), {}), False, expected("CVE-2025-14611")
    yield "CentreStack 14611 fixed", "", "/portal/LoginPage.aspx", (200, "text/html", page("CentreStack", "16.12.10420.56791"), {}), False, expected()
    yield "Triofox old", "", "/portal/LoginPage.aspx", (200, "text/html", page("Triofox", "16.1.10296.56315"), {}), False, triofox_old
    yield "Triofox last 12480 affected", "", "/portal/LoginPage.aspx", (200, "text/html", page("Triofox", "16.7.10368.56559"), {}), False, triofox_old
    yield "Triofox 12480 fixed and 11371 affected", "", "/portal/LoginPage.aspx", (200, "text/html", page("Triofox", "16.7.10368.56560"), {}), False, expected("CVE-2025-11371", "CVE-2025-14611")
    yield "Triofox 11371 gap", "", "/portal/LoginPage.aspx", (200, "text/html", page("Triofox", "16.7.10368.56561"), {}), False, expected("CVE-2025-14611")
    yield "Gladinet Cloud CentreStack branding", "", "/portal/LoginPage.aspx", (200, "text/html", page("Gladinet Cloud", "12.3.9422.51002"), {}), False, all_centrestack
    yield "subpath", "/tenant", "/tenant/portal/LoginPage.aspx", (200, "text/html; charset=utf-8", page("CentreStack", "16.1.10296.56315"), {}), False, all_centrestack
    yield "wrong content type", "", "/portal/LoginPage.aspx", (200, "application/json", page("CentreStack", "16.1.10296.56315"), {}), False, expected()
    yield "wrong title", "", "/portal/LoginPage.aspx", (200, "text/html", page("CentreStack", "16.1.10296.56315", title="File Portal - Login"), {}), False, expected()
    yield "hidden build", "", "/portal/LoginPage.aspx", (200, "text/html", page("CentreStack", "", copyright=False), {}), False, expected()
    yield "malformed build", "", "/portal/LoginPage.aspx", (200, "text/html", page("CentreStack", "16.7.56560"), {}), False, expected()
    yield "header confusion", "", "/portal/LoginPage.aspx", (200, "application/json", page("CentreStack", "16.1.10296.56315"), {"X-Example": "text/html"}), False, expected()
    yield "off origin redirect", "", "/portal/LoginPage.aspx", (302, "text/html", page("CentreStack", "16.1.10296.56315"), {"Location": "https://example.invalid/"}), False, expected()
    yield "unrelated build confusion", "", "/portal/LoginPage.aspx", (200, "text/html", page("CentreStack", "16.12.10420.56791", prefix="<p>(Build 16.1.10296.56315)</p>"), {}), False, expected()
    yield "generic catch all", "", "/portal/LoginPage.aspx", (200, "text/html", "<html><title>Welcome</title></html>", {}), True, expected()


class DetectorTests(unittest.TestCase):
    def test_boundaries_product_proof_and_request_safety(self):
        with ExitStack() as stack:
            targets = []
            expected_by_port = {}
            names = {}
            servers = []
            for name, target_path, allowed_path, response, catch_all, detections in fixtures():
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                stack.callback(server.server_close)
                server.allowed_path = allowed_path
                server.response = response
                server.catch_all = catch_all
                server.requests = []
                servers.append(server)
                Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
                stack.callback(server.shutdown)
                targets.append(f"http://127.0.0.1:{server.server_port}{target_path}")
                expected_by_port[server.server_port] = detections
                names[server.server_port] = name

            temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            hosts = temp / "hosts"
            hosts.write_text("\n".join(targets) + "\n")
            forbidden = ("codex", "openai", "endolum", "customer")

            for cve, template in TEMPLATES.items():
                for server in servers:
                    server.requests.clear()
                command = [
                    os.environ.get("NUCLEI_BINARY", "nuclei"), "-duc", "-ni", "-jsonl", "-silent",
                    "-no-stdin", "-timeout", "3", "-retries", "0", "-H", f"User-Agent: {USER_AGENT}",
                    "-l", str(hosts), "-t", str(template),
                ]
                result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=120)
                actual = {port: None for port in expected_by_port}
                for line in result.stdout.splitlines():
                    finding = json.loads(line)
                    port = urlsplit(finding["url"]).port
                    versions = finding.get("extracted-results") or []
                    self.assertIsNone(actual[port], names[port])
                    actual[port] = versions[0] if versions else "missing"

                for server in servers:
                    port = server.server_port
                    with self.subTest(template=cve, fixture=names[port]):
                        should_match = cve in expected_by_port[port]
                        self.assertEqual(actual[port] is not None, should_match)
                        self.assertEqual(len(server.requests), 1)
                        request_line, headers = server.requests[0]
                        self.assertTrue(request_line.startswith("GET "))
                        raw = request_line + "\r\n" + "\r\n".join(f"{name}: {value}" for name, value in headers)
                        self.assertFalse(any(token in raw.lower() for token in forbidden))
                        self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
