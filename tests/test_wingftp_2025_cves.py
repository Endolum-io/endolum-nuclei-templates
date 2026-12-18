"""Exercise the safe Wing FTP Server 2025 version detectors on loopback."""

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
CVES = ("CVE-2025-47812", "CVE-2025-47813")
TEMPLATES = {cve: ROOT / "cves" / "auto" / f"{cve}.yaml" for cve in CVES}
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
        response = self.server.responses.get(
            self.path, self.server.fallback
        )
        status, content_type, body, *extra_headers = response
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for name, value in extra_headers[0] if extra_headers else ():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_args):
        pass


def login_page(version, *, title="Wing FTP Server - Web Client", vendor=True):
    if vendor:
        footer = (
            'FTP server software powered by <b><a href="https://www.wftpserver.com/">'
            f"Wing FTP Server v{version}</a></b>"
        )
    else:
        footer = f"FTP server software powered by Example v{version}"
    return f"<html><head><title>{title}</title></head><body>{footer}</body></html>"


def fixtures():
    both = set(CVES)
    for version, expected in (
        ("1.0.0", both),
        ("7.3.9", both),
        ("7.4.0", both),
        ("7.4.3", both),
        ("7.4.4", set()),
        ("8.0.5", set()),
    ):
        yield version, {
            "/login.html": (200, "text/html; charset=utf-8", login_page(version))
        }, expected, ""

    yield "target context", {
        "/files/login.html": (
            200,
            "text/html",
            login_page("7.4.3"),
        )
    }, both, "/files"
    yield "root from target path", {
        "/login.html": (200, "text/html", login_page("7.4.3"))
    }, both, "/other"
    yield "wrong product", {
        "/login.html": (200, "text/html", login_page("7.4.3", vendor=False))
    }, set(), ""
    yield "wrong title", {
        "/login.html": (200, "text/html", login_page("7.4.3", title="FTP Login"))
    }, set(), ""
    yield "malformed version", {
        "/login.html": (200, "text/html", login_page("current"))
    }, set(), ""
    yield "wrong content type", {
        "/login.html": (200, "application/json", login_page("7.4.3"))
    }, set(), ""
    yield "content type text in unrelated header", {
        "/login.html": (
            200,
            "application/json",
            login_page("7.4.3"),
            (("X-Example", "text/html"),),
        )
    }, set(), ""
    yield "off origin redirect", {
        "/login.html": (
            302,
            "text/html",
            login_page("7.4.3"),
            (("Location", "https://example.invalid/login.html"),),
        )
    }, set(), ""
    yield "generic catch all", {}, set(), "", (
        200,
        "text/html",
        "<html><title>Welcome</title><body>Wing FTP Server v7.4.3</body></html>",
    )


class DetectorTests(unittest.TestCase):
    def test_boundaries_product_routes_and_headers(self):
        with ExitStack() as stack:
            targets, expected, names, servers = [], {}, {}, []
            for fixture in fixtures():
                name, responses, detections, target_path, *fallback = fixture
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                servers.append(server)
                stack.callback(server.server_close)
                server.responses = responses
                server.requests = []
                server.fallback = fallback[0] if fallback else (
                    404,
                    "text/plain",
                    "not found",
                )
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
                command.extend(["-t", str(template)])
            result = subprocess.run(
                command,
                check=True,
                capture_output=True,
                text=True,
                timeout=120,
            )
            actual = {port: set() for port in expected}
            versions = {port: set() for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                port = urlsplit(finding["url"]).port
                actual[port].add(finding["template-id"])
                versions[port].update(finding.get("extracted-results") or [])

            for port, detections in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], detections)
                    if detections:
                        self.assertEqual(len(versions[port]), 1)

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertLessEqual(len(server.requests), 2)
                for request_line, headers in server.requests:
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{name}: {value}" for name, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
