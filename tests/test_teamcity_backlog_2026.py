"""Exercise the TeamCity backlog detectors on loopback HTTP."""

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


TEMPLATE_DIR = Path(__file__).resolve().parents[1] / "cves"
TEMPLATES = {
    cve: TEMPLATE_DIR / f"{cve}.yaml"
    for cve in (
        "CVE-2026-132231",
        "CVE-2026-132232",
        "CVE-2026-132233",
        "CVE-2026-132234",
    )
}
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
ALL_CVES = set(TEMPLATES)


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
        status, content_type, body, headers = self.server.responses.get(
            self.path,
            self.server.fallback,
        )
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_args):
        pass


def page(version, *, title="TeamCity", version_span=True):
    return (
        f"<!DOCTYPE html><html><head><title>{title}</title></head><body>"
        f"<h1>{title}</h1>"
        + (f'<span>Version</span> {version}' if version_span else "")
        + "</body></html>"
    )


def html(body, status=200, content_type="text/html; charset=utf-8", headers=None):
    return status, content_type, body, headers or {}


def fixtures():
    for version, expected in (
        ("2024.12.1", ALL_CVES),
        ("2025.11.0", ALL_CVES),
        ("2025.11.6", ALL_CVES),
        ("2025.11.7", set()),
        ("2025.11.8", set()),
        ("2026.1.0", ALL_CVES),
        ("2026.1.2", ALL_CVES),
        ("2026.1.3", set()),
        ("2026.2.0", set()),
        ("2026.3.0", set()),
    ):
        yield version, {"/login.html": html(page(version))}, expected
    yield "wrong product", {
        "/login.html": html(page("2026.1.2", title="Other Product"))
    }, set()
    yield "missing version", {
        "/login.html": html(page("", version_span=False))
    }, set()
    yield "malformed version", {"/login.html": html(page("2026"))}, set()
    yield "wrong media type", {
        "/login.html": html(page("2026.1.2"), content_type="application/json")
    }, set()
    yield "wrong status", {
        "/login.html": html(page("2026.1.2"), status=404)
    }, set()
    yield "off origin redirect", {
        "/login.html": html(
            page("2026.1.2"),
            status=302,
            headers={"Location": "https://example.invalid/"},
        )
    }, set()
    yield "generic catchall", {}, set(), html("<html><title>Other</title></html>")


class DetectorTests(unittest.TestCase):
    def test_teamcity_backlog_detectors(self):
        with ExitStack() as stack:
            targets = []
            expected = {}
            names = {}
            servers = []
            for fixture in fixtures():
                name, responses, detection_set, *fallback = fixture
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                stack.callback(server.server_close)
                server.responses = responses
                server.requests = []
                server.fallback = (
                    fallback[0] if fallback else (404, "text/plain", "not found", {})
                )
                servers.append(server)
                Thread(
                    target=server.serve_forever,
                    kwargs={"poll_interval": 0.02},
                    daemon=True,
                ).start()
                stack.callback(server.shutdown)
                targets.append(f"http://127.0.0.1:{server.server_port}")
                expected[server.server_port] = detection_set
                names[server.server_port] = name

            temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            hosts = temp / "hosts"
            hosts.write_text("\n".join(targets) + "\n")
            command = [
                os.environ.get("NUCLEI_BINARY", "nuclei"),
                "-duc",
                "-ni",
                "-jsonl",
                "-silent",
                "-no-stdin",
                "-timeout",
                "3",
                "-retries",
                "0",
                "-H",
                f"User-Agent: {USER_AGENT}",
                "-l",
                str(hosts),
            ]
            for template in TEMPLATES.values():
                command.extend(("-t", str(template)))
            result = subprocess.run(
                command,
                check=True,
                capture_output=True,
                text=True,
                timeout=120,
            )
            actual = {port: set() for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                port = urlsplit(finding["url"]).port
                template_id = finding["template-id"]
                self.assertNotIn(template_id, actual[port], names[port])
                actual[port].add(template_id)
                self.assertTrue(finding.get("extracted-results"), names[port])

            for port, detection_set in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], detection_set)

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertEqual(len(server.requests), 1, names[server.server_port])
                for request_line, headers in server.requests:
                    self.assertEqual(request_line, "GET /login.html HTTP/1.1")
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{name}: {value}" for name, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
