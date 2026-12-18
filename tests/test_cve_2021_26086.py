"""Exercise the safe Jira CVE-2021-26086 version detector on loopback."""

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


TEMPLATE = Path(__file__).resolve().parents[1] / "cves" / "auto" / "CVE-2021-26086.yaml"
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


def jira_page(version, *, marker="Atlassian Jira", version_field=True):
    version_html = f' data-version="{version}"' if version_field else ""
    return (
        "<html><head>"
        f'<meta name="application-name" content="JIRA" data-name="jira"{version_html}>'
        f'<meta name="ajs-version-number" content="{version}">'
        f"</head><body>{marker}</body></html>"
    )


def fixtures():
    for version, expected in (
        ("7.13.19", "7.13.19"),
        ("8.5.13", "8.5.13"),
        ("8.5.14", None),
        ("8.5.99", None),
        ("8.6.0", "8.6.0"),
        ("8.13.5", "8.13.5"),
        ("8.13.6", None),
        ("8.13.99", None),
        ("8.14.0", "8.14.0"),
        ("8.16.0", "8.16.0"),
        ("8.16.1", None),
        ("8.17.0", None),
    ):
        yield version, {"/secure/AboutPage.jspa": (200, "text/html", jira_page(version))}, expected, "", None

    yield "Jira context path", {
        "/context/secure/AboutPage.jspa": (200, "text/html", jira_page("8.16.0"))
    }, "8.16.0", "/context", None
    yield "common jira prefix", {
        "/jira/secure/AboutPage.jspa": (200, "text/html", jira_page("8.13.5"))
    }, "8.13.5", "", None
    yield "login page", {
        "/login.jsp": (200, "text/html", jira_page("8.5.13"))
    }, "8.5.13", "", None
    yield "prefixed login page", {
        "/jira/login.jsp": (200, "text/html", jira_page("8.16.0"))
    }, "8.16.0", "", None
    yield "localized body", {
        "/secure/AboutPage.jspa": (200, "text/html", jira_page("8.5.13", marker="Atlassian Jira Projektmanagement"))
    }, "8.5.13", "", None
    yield "wrong product", {
        "/secure/AboutPage.jspa": (
            200,
            "text/html",
            '<html><head><meta name="application-name" content="OTHER" data-name="other" data-version="8.5.13">'
            '<meta name="ajs-version-number" content="8.5.13"></head><body>Example issue tracker</body></html>',
        )
    }, None, "", None
    yield "missing version", {
        "/secure/AboutPage.jspa": (200, "text/html", jira_page("", version_field=False))
    }, None, "", None
    yield "malformed version", {
        "/secure/AboutPage.jspa": (200, "text/html", jira_page("current"))
    }, None, "", None
    yield "generic catch all", {}, None, "", (
        200,
        "text/html",
        '<html><body>Atlassian Jira data-name="jira" application-name 8.5.13</body></html>',
    )


class DetectorTests(unittest.TestCase):
    def test_boundaries_product_and_routes(self):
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
