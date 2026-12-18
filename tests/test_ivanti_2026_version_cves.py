"""Exercise safe Ivanti Sentry and EPMM version detectors on loopback HTTP."""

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


TEMPLATE_DIR = Path(__file__).resolve().parents[1] / "cves" / "auto"
TEMPLATES = {
    "CVE-2026-10520": TEMPLATE_DIR / "CVE-2026-10520.yaml",
    "CVE-2026-6973": TEMPLATE_DIR / "CVE-2026-6973.yaml",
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


def sentry_page(version, *, logo="sentry-ivanti-logo"):
    return (
        "<html><head><title>Ivanti System Manager: Sign In</title></head>"
        f'<body><img class="{logo}"><div class="product-version">'
        f"{version}</div></body></html>"
    )


def epmm_system_page(version, *, copyright_text="Ivanti. All rights reserved."):
    return (
        "<html><head><title>Ivanti System Manager: Sign In</title></head>"
        f'<body><div class="product-version">{version}</div>'
        f"<footer>{copyright_text}</footer></body></html>"
    )


def epmm_user_page(*, title="Ivanti User Portal", stylesheet="ui.login.css?12.7.0"):
    return (
        f"<html><head><title>{title}</title>"
        f'<link rel="stylesheet" href="/{stylesheet}"></head>'
        "<body>Ivanti User Portal</body></html>"
    )


def html(body, content_type="text/html; charset=utf-8", status=200, headers=None):
    return status, content_type, body, headers or {}


def fixtures():
    for version, expected in (
        ("10.4.9", set()),
        ("10.5.0", {"CVE-2026-10520"}),
        ("10.5.1", {"CVE-2026-10520"}),
        ("10.5.2", set()),
        ("10.6.0", {"CVE-2026-10520"}),
        ("10.6.1", {"CVE-2026-10520"}),
        ("10.6.2", set()),
        ("10.7.0", {"CVE-2026-10520"}),
        ("10.7.1", set()),
        ("10.7.0-rc1", set()),
    ):
        yield f"Sentry {version}", {
            "/mics/login.jsp": html(sentry_page(version)),
        }, expected, ""

    for version, expected in (
        ("12.5.1.0", set()),
        ("12.6.0.0", {"CVE-2026-6973"}),
        ("12.6.1.0", {"CVE-2026-6973"}),
        ("12.6.1.1", set()),
        ("12.7.0.0", {"CVE-2026-6973"}),
        ("12.7.0.1", set()),
        ("12.8.0.0", {"CVE-2026-6973"}),
        ("12.8.0.1", set()),
        ("12.8.0.0-rc1", set()),
    ):
        yield f"EPMM {version}", {
            "/mifs/user/login.jsp": html(epmm_user_page()),
            "/mics/login.jsp": html(epmm_system_page(version)),
        }, expected, ""

    yield "EPMM subpath", {
        "/core/mifs/user/login.jsp": html(epmm_user_page()),
        "/core/mics/login.jsp": html(epmm_system_page("12.7.0.0")),
    }, {"CVE-2026-6973"}, "/core"
    yield "Sentry wrong media type", {
        "/mics/login.jsp": html(sentry_page("10.7.0"), "application/json"),
    }, set(), ""
    yield "Sentry wrong product", {
        "/mics/login.jsp": html(sentry_page("10.7.0", logo="other-logo")),
    }, set(), ""
    yield "EPMM missing user proof", {
        "/mics/login.jsp": html(epmm_system_page("12.7.0.0")),
    }, set(), ""
    yield "EPMM wrong system product", {
        "/mifs/user/login.jsp": html(epmm_user_page()),
        "/mics/login.jsp": html(epmm_system_page("12.7.0.0", copyright_text="Other")),
    }, set(), ""
    yield "EPMM wrong user product", {
        "/mifs/user/login.jsp": html(epmm_user_page(title="Other Portal")),
        "/mics/login.jsp": html(epmm_system_page("12.7.0.0")),
    }, set(), ""
    yield "malformed version", {
        "/mifs/user/login.jsp": html(epmm_user_page()),
        "/mics/login.jsp": html(epmm_system_page("current")),
    }, set(), ""
    yield "off origin redirect", {
        "/mifs/user/login.jsp": html("redirect", status=302, headers={"Location": "https://example.invalid/"}),
    }, set(), ""
    yield "generic catch all", {}, set(), "", html("<html><title>Welcome</title></html>")


class DetectorTests(unittest.TestCase):
    def test_boundaries_product_proof_and_request_safety(self):
        with ExitStack() as stack:
            targets = []
            expected = {}
            names = {}
            servers = []
            for fixture in fixtures():
                name, responses, detections, target_path, *fallback = fixture
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                stack.callback(server.server_close)
                server.responses = responses
                server.requests = []
                server.fallback = fallback[0] if fallback else (404, "text/plain", "not found", {})
                servers.append(server)
                Thread(
                    target=server.serve_forever,
                    kwargs={"poll_interval": 0.02},
                    daemon=True,
                ).start()
                stack.callback(server.shutdown)
                targets.append(f"http://127.0.0.1:{server.server_port}{target_path}")
                expected[server.server_port] = detections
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

            for port, detections in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], detections)

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertGreaterEqual(len(server.requests), 2)
                self.assertLessEqual(len(server.requests), 3)
                for request_line, headers in server.requests:
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{name}: {value}" for name, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
