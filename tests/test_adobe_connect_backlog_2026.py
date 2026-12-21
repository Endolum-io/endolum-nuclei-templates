"""Exercise the Adobe Connect backlog detectors on loopback HTTP."""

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
        "CVE-2026-121349",
        "CVE-2026-121351",
        "CVE-2026-121352",
        "CVE-2026-121353",
        "CVE-2026-121354",
        "CVE-2026-121355",
        "CVE-2026-121356",
        "CVE-2026-121887",
        "CVE-2026-121889",
        "CVE-2026-121892",
        "CVE-2026-121894",
        "CVE-2026-121896",
        "CVE-2026-121898",
        "CVE-2026-121902",
        "CVE-2026-121904",
        "CVE-2026-121906",
        "CVE-2026-121908",
    )
}
ALL_CVES = set(TEMPLATES)
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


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


def common_info(version, *, product=True, version_tag=True):
    common = "<common locale=\"en\">" if product else "<other locale=\"en\">"
    version_xml = f"<version>{version}</version>" if version_tag else ""
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<results><status code="ok"/>'
        f'{common}<url>/api/xml?action=common-info</url>{version_xml}</common>'
        "</results>"
    )


def xml(body, status=200, content_type="text/xml; charset=utf-8", headers=None):
    return status, content_type, body, headers or {}


def fixtures():
    for version, expected in (
        ("12.12.2", set()),
        ("12.12.a", set()),
        ("12.12.1", set()),
        ("12.12.0", ALL_CVES),
        ("12.12", ALL_CVES),
        ("12.11.h", ALL_CVES),
        ("12.11.i", set()),
        ("12.11", ALL_CVES),
        ("12.10.e", ALL_CVES),
        ("12.10.f", set()),
        ("12.10", ALL_CVES),
        ("12.9.a", set()),
        ("12.9", ALL_CVES),
        ("12.8.a", set()),
        ("12.8", ALL_CVES),
        ("12.7.1", ALL_CVES),
        ("11.2.2", ALL_CVES),
        ("12.13.0", set()),
    ):
        yield version, {"/api/xml?action=common-info": xml(common_info(version))}, expected
    yield "wrong product", {
        "/api/xml?action=common-info": xml(common_info("12.12", product=False))
    }, set()
    yield "missing version", {
        "/api/xml?action=common-info": xml(common_info("", version_tag=False))
    }, set()
    yield "malformed version", {
        "/api/xml?action=common-info": xml(common_info("12.12.x"))
    }, set()
    yield "wrong media type", {
        "/api/xml?action=common-info": xml(common_info("12.12"), content_type="text/html")
    }, set()
    yield "wrong status", {
        "/api/xml?action=common-info": xml(common_info("12.12"), status=404)
    }, set()
    yield "off origin redirect", {
        "/api/xml?action=common-info": xml(
            common_info("12.12"),
            status=302,
            headers={"Location": "https://example.invalid/"},
        )
    }, set()
    yield "generic catchall", {}, set(), xml("<html><title>Other</title></html>", content_type="text/html")


class DetectorTests(unittest.TestCase):
    def test_adobe_connect_backlog_detectors(self):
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
                timeout=180,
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
                    self.assertEqual(
                        request_line, "GET /api/xml?action=common-info HTTP/1.1"
                    )
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{name}: {value}" for name, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
