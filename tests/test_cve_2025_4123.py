"""Exercise the safe Grafana CVE-2025-4123 version detector on loopback."""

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


TEMPLATE = Path(__file__).resolve().parents[1] / "cves" / "auto" / "CVE-2025-4123.yaml"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
        status, content_type, body = self.server.responses.get(self.path, self.server.fallback)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_args):
        pass


def health(version):
    return json.dumps({"commit": "abc123", "database": "ok", "version": version})


def fixtures():
    versions = (
        ("7.5.17", None),
        ("8.0.0", "8.0.0"),
        ("10.4.18", "10.4.18"),
        ("10.4.18+security-01", None),
        ("10.4.18+security-02", None),
        ("10.4.19", None),
        ("11.2.9", "11.2.9"),
        ("11.2.9+security-01", None),
        ("11.2.10", None),
        ("11.3.6", "11.3.6"),
        ("11.3.6+security-01", None),
        ("11.3.7", None),
        ("11.4.4", "11.4.4"),
        ("11.4.4+security-01", None),
        ("11.4.5", None),
        ("11.5.4", "11.5.4"),
        ("11.5.4+security-01", None),
        ("11.5.5", None),
        ("11.6.1", "11.6.1"),
        ("11.6.1+security-01", None),
        ("11.6.2", None),
        ("12.0.0", "12.0.0"),
        ("12.0.0+security-01", None),
        ("12.0.1", None),
    )
    for version, expected in versions:
        yield version, {"/api/health": (200, "application/json", health(version))}, expected, "", None

    yield "context path", {
        "/ops/api/health": (200, "application/json", health("11.5.4"))
    }, "11.5.4", "/ops", None
    yield "common grafana prefix", {
        "/grafana/api/health": (200, "application/json", health("11.6.1"))
    }, "11.6.1", "", None
    yield "missing commit", {
        "/api/health": (200, "application/json", json.dumps({"database": "ok", "version": "11.5.4"}))
    }, None, "", None
    yield "missing database", {
        "/api/health": (200, "application/json", json.dumps({"commit": "abc123", "version": "11.5.4"}))
    }, None, "", None
    yield "malformed version", {
        "/api/health": (200, "application/json", health("current"))
    }, None, "", None
    yield "invalid JSON", {
        "/api/health": (200, "application/json", '{"commit":"abc123","database":"ok","version":"11.5.4"')
    }, None, "", None
    yield "HTML example", {
        "/api/health": (200, "text/html", f"<pre>{health('11.5.4')}</pre>")
    }, None, "", None
    yield "generic catch all", {}, None, "", (200, "text/html", "<html><title>Welcome</title></html>")


class DetectorTests(unittest.TestCase):
    def test_boundaries_security_suffix_product_and_routes(self):
        with ExitStack() as stack:
            targets = []
            expected = {}
            names = {}
            servers = []
            for name, responses, detection, target_path, fallback in fixtures():
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                servers.append(server)
                stack.callback(server.server_close)
                server.responses = responses
                server.requests = []
                server.fallback = fallback or (404, "text/plain", "not found")
                Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
                stack.callback(server.shutdown)
                port = server.server_port
                targets.append(f"http://127.0.0.1:{port}{target_path}")
                expected[port] = detection
                names[port] = name

            temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            hosts = temp / "hosts"
            hosts.write_text("\n".join(targets) + "\n")
            command = [
                os.environ.get("NUCLEI_BINARY", "nuclei"), "-duc", "-ni", "-jsonl", "-silent",
                "-no-stdin", "-timeout", "3", "-retries", "0", "-H", f"User-Agent: {USER_AGENT}",
                "-l", str(hosts), "-t", str(TEMPLATE),
            ]
            result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=120)
            actual = {port: None for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                port = urlsplit(finding["url"]).port
                versions = finding.get("extracted-results") or []
                self.assertIsNone(actual[port], names[port])
                actual[port] = versions[0] if versions else "missing"

            for port, detection in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], detection)

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertTrue(server.requests)
                for request_line, headers in server.requests:
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{name}: {value}" for name, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
