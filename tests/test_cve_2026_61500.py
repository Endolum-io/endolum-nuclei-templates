"""Exercise the safe HFS CVE-2026-61500 detector on loopback HTTP."""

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


TEMPLATE = Path(__file__).resolve().parents[1] / "cves" / "auto" / "CVE-2026-61500.yaml"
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


def page(version, *, fields=True, assignment="HFS = {"):
    native_fields = "" if not fields else """
        "API_VERSION": 12,
        "SPECIAL_URI": "/~api/",
        "PLUGINS_PUB_URI": "/~/plugins/",
        "FRONTEND_URI": "/~/frontend/",
    """
    return f"""<!doctype html><html><head><script>
    {assignment}
        "VERSION": "{version}",
        {native_fields}
        "prefixUrl": ""
    }}
    document.documentElement.setAttribute('ver', HFS.VERSION.split('-')[0])
    </script></head><body></body></html>"""


def fixtures():
    for version, expected in (
        ("2.99.9", None),
        ("3.0.0", "3.0.0"),
        ("3.1.4", "3.1.4"),
        ("3.2.0", "3.2.0"),
        ("3.2.1", None),
        ("4.0.0", None),
        ("3.2.0-beta.1", None),
        ("3.2.0+local", None),
    ):
        yield version, "", "/", (200, "text/html; charset=utf-8", page(version), {}), False, expected

    yield "subpath", "/files", "/files/", (200, "text/html", page("3.2.0"), {}), False, "3.2.0"
    yield "wrong content type", "", "/", (200, "application/json", page("3.2.0"), {}), False, None
    yield "missing native fields", "", "/", (200, "text/html", page("3.2.0", fields=False), {}), False, None
    yield "wrong assignment", "", "/", (200, "text/html", page("3.2.0", assignment="APP = {"), {}), False, None
    yield "missing version", "", "/", (200, "text/html", page(""), {}), False, None
    yield "malformed version", "", "/", (200, "text/html", page("current"), {}), False, None
    yield "wrong status", "", "/", (404, "text/html", page("3.2.0"), {}), False, None
    yield "header confusion", "", "/", (200, "application/json", page("3.2.0"), {"X-Example": "text/html"}), False, None
    yield "unrelated version confusion", "", "/", (200, "text/html", '"VERSION": "3.2.0"' + page("3.2.1"), {}), False, None
    yield "off origin redirect", "", "/", (302, "text/html", page("3.2.0"), {"Location": "https://example.invalid/"}), False, None
    yield "generic catch all", "", "/", (200, "text/html", "<html><title>Welcome</title></html>", {}), True, None


class DetectorTests(unittest.TestCase):
    def test_boundaries_product_proof_and_request_safety(self):
        with ExitStack() as stack:
            targets = []
            expected = {}
            names = {}
            servers = []
            for name, target_path, allowed_path, response, catch_all, detection in fixtures():
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                stack.callback(server.server_close)
                server.allowed_path = allowed_path
                server.response = response
                server.catch_all = catch_all
                server.requests = []
                servers.append(server)
                Thread(
                    target=server.serve_forever,
                    kwargs={"poll_interval": 0.02},
                    daemon=True,
                ).start()
                stack.callback(server.shutdown)
                targets.append(f"http://127.0.0.1:{server.server_port}{target_path}")
                expected[server.server_port] = detection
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
                "-t",
                str(TEMPLATE),
            ]
            result = subprocess.run(
                command,
                check=True,
                capture_output=True,
                text=True,
                timeout=120,
            )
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
                self.assertEqual(len(server.requests), 1)
                request_line, headers = server.requests[0]
                raw = request_line + "\r\n" + "\r\n".join(
                    f"{name}: {value}" for name, value in headers
                )
                self.assertFalse(any(token in raw.lower() for token in forbidden))
                self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
