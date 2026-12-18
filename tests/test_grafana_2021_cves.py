"""Exercise the safe Grafana version detectors on loopback HTTP."""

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
    "CVE-2021-39226": ROOT / "cves" / "auto" / "CVE-2021-39226.yaml",
    "CVE-2021-43798": ROOT / "cves" / "auto" / "CVE-2021-43798.yaml",
}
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


def health(version, *, commit="abc123", database="ok"):
    return json.dumps({"commit": commit, "database": database, "version": version})


def login(version):
    settings = json.dumps({"buildInfo": {"version": version, "commit": "abc123"}})
    return f"<html><head><title>Grafana</title></head><body><script>window.grafanaBootData = {{settings:{settings}}};</script></body></html>"


def fixtures():
    for version, expected in (
        ("7.5.10", {"CVE-2021-39226"}),
        ("7.5.11", set()),
        ("8.0.0-alpha1", set()),
        ("8.0.0-beta1", {"CVE-2021-43798"}),
        ("8.0.0-beta2", {"CVE-2021-43798"}),
        ("8.0.0-rc1", {"CVE-2021-43798"}),
        ("8.0.0", {"CVE-2021-39226", "CVE-2021-43798"}),
        ("8.0.6", {"CVE-2021-39226", "CVE-2021-43798"}),
        ("8.0.7", {"CVE-2021-39226"}),
        ("8.1.5", {"CVE-2021-39226", "CVE-2021-43798"}),
        ("8.1.6", {"CVE-2021-43798"}),
        ("8.1.7", {"CVE-2021-43798"}),
        ("8.1.8", set()),
        ("8.2.0", {"CVE-2021-43798"}),
        ("8.2.6", {"CVE-2021-43798"}),
        ("8.2.7", set()),
        ("8.3.0", {"CVE-2021-43798"}),
        ("8.3.1", set()),
        ("8.4.0", set()),
    ):
        yield version, {"/api/health": (200, "application/json", health(version))}, expected, "", None

    yield "2.0.0 login", {
        "/login": (200, "text/html", login("2.0.0"))
    }, set(), "", None
    yield "2.0.1 login", {
        "/login": (200, "text/html", login("2.0.1"))
    }, {"CVE-2021-39226"}, "", None
    yield "7.5.10 login", {
        "/login": (200, "text/html", login("7.5.10"))
    }, {"CVE-2021-39226"}, "", None
    yield "7.5.11 login", {
        "/login": (200, "text/html", login("7.5.11"))
    }, set(), "", None
    yield "grafana prefixed login", {
        "/grafana/login": (200, "text/html", login("7.5.10"))
    }, {"CVE-2021-39226"}, "", None

    yield "context path", {
        "/ops/api/health": (200, "application/json", health("8.0.6"))
    }, {"CVE-2021-39226", "CVE-2021-43798"}, "/ops", None
    yield "common grafana prefix", {
        "/grafana/api/health": (200, "application/json", health("8.2.6"))
    }, {"CVE-2021-43798"}, "", None
    yield "missing commit", {
        "/api/health": (200, "application/json", json.dumps({"database": "ok", "version": "8.0.6"}))
    }, set(), "", None
    yield "missing database", {
        "/api/health": (200, "application/json", json.dumps({"commit": "abc123", "version": "8.0.6"}))
    }, set(), "", None
    yield "malformed version", {
        "/api/health": (200, "application/json", health("current"))
    }, set(), "", None
    yield "invalid JSON", {
        "/api/health": (200, "application/json", '{"commit":"abc123","database":"ok","version":"8.0.6"')
    }, set(), "", None
    yield "HTML example", {
        "/api/health": (200, "text/html", f"<pre>{health('8.0.6')}</pre>")
    }, set(), "", None
    yield "generic catch all", {}, set(), "", (200, "text/html", "<html><title>Welcome</title></html>")


class DetectorTests(unittest.TestCase):
    def test_boundaries_product_and_routes(self):
        with ExitStack() as stack:
            targets = []
            expected = {}
            names = {}
            servers = []
            for name, responses, detections, target_path, fallback in fixtures():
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
                expected[port] = detections
                names[port] = name

            temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            hosts = temp / "hosts"
            hosts.write_text("\n".join(targets) + "\n")
            command = [
                os.environ.get("NUCLEI_BINARY", "nuclei"), "-duc", "-ni", "-jsonl", "-silent",
                "-no-stdin", "-timeout", "3", "-retries", "0", "-H", f"User-Agent: {USER_AGENT}",
                "-l", str(hosts),
            ]
            for template in TEMPLATES.values():
                command.extend(["-t", str(template)])
            result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=120)
            actual = {port: set() for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                actual[urlsplit(finding["url"]).port].add(finding["template-id"])

            for port, detections in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], detections)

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
