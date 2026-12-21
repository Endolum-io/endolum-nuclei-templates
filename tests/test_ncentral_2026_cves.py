"""Exercise safe N-able N-central exact build detectors on loopback HTTP."""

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
    for cve in ("CVE-2026-18577", "CVE-2026-86218")
}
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


def version_page(version, *, title="N-able N-central", product_class="ncentral"):
    return (
        "<html><head>"
        f"<title>{title}</title>"
        "</head><body>"
        f'<div class="{product_class}"></div>'
        f'<script>window.loginConfig = {{ ncentralVersion: "{version}" }};</script>'
        "</body></html>"
    )


def html(body, content_type="text/html; charset=utf-8", status=200, headers=None):
    return status, content_type, body, headers or {}


def detections(*cves):
    return set(cves)


def fixtures():
    both = detections("CVE-2026-18577", "CVE-2026-86218")
    later = detections("CVE-2026-86218")

    for version, expected in (
        ("2025.4.0.1", both),
        ("2026.3.0.27", both),
        ("2026.3.1.7", both),
        ("2026.3.1.9", both),
        ("2026.3.1.10", later),
        ("2026.3.1.13", later),
        ("2026.3.1.14", set()),
        ("2026.4.0.14", set()),
    ):
        yield version, {"/login": html(version_page(version))}, expected, ""

    yield "subpath", {
        "/ncentral/login": html(version_page("2026.3.1.9")),
    }, both, "/ncentral"
    yield "wrong title", {
        "/login": html(version_page("2026.3.1.9", title="Other product")),
    }, set(), ""
    yield "wrong product class", {
        "/login": html(version_page("2026.3.1.9", product_class="other")),
    }, set(), ""
    yield "wrong media type", {
        "/login": html(version_page("2026.3.1.9"), "application/json"),
    }, set(), ""
    yield "malformed version", {
        "/login": html(version_page("2026.3.1")),
    }, set(), ""
    yield "suffix version", {
        "/login": html(version_page("2026.3.1.9-rc1")),
    }, set(), ""
    yield "off origin redirect", {
        "/login": html(
            "redirect", status=302, headers={"Location": "https://example.invalid/"}
        ),
    }, set(), ""
    yield "generic catch all", {}, set(), "", html(version_page("2026.3.1.9"))


class DetectorTests(unittest.TestCase):
    def test_boundaries_product_proof_and_request_safety(self):
        with ExitStack() as stack:
            targets = []
            expected = {}
            names = {}
            servers = []
            for fixture in fixtures():
                name, responses, detection_set, target_path, *fallback = fixture
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                stack.callback(server.server_close)
                server.responses = responses
                server.requests = []
                server.server_path = target_path
                server.fallback = fallback[0] if fallback else (404, "text/plain", "not found", {})
                servers.append(server)
                Thread(
                    target=server.serve_forever,
                    kwargs={"poll_interval": 0.02},
                    daemon=True,
                ).start()
                stack.callback(server.shutdown)
                targets.append(f"http://127.0.0.1:{server.server_port}{target_path}")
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
                self.assertEqual(len(server.requests), 4)
                request_paths = [request_line.split()[1] for request_line, _ in server.requests]
                self.assertEqual(request_paths.count(server.server_path + "/login"), 2)
                self.assertEqual(request_paths.count(server.server_path + "/favicon.ico"), 2)
                for request_line, headers in server.requests:
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{name}: {value}" for name, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
