"""Exercise the safe HFS CVE-2014-6287 detector on loopback HTTP."""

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


TEMPLATE = Path(__file__).resolve().parents[1] / "cves" / "CVE-2014-6287.yaml"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
        self.send_response(self.server.status)
        self.send_header("Content-Type", self.server.content_type)
        self.send_header("Server", self.server.hfs_server)
        for name, value in self.server.extra_headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(self.server.body.encode())

    def log_message(self, *_args):
        pass

    def version_string(self):
        return "fixture"


def page(version, *, product="HttpFileServer", vendor="http://www.rejetto.com/hfs/"):
    return (
        "<!DOCTYPE html><html><body><fieldset id='serverinfo'>"
        f'<a href="{vendor}">{product} {version}</a>'
        "</fieldset></body></html>"
    )


def fixtures():
    for version, detection in (
        ("2.3", "2.3"),
        ("2.3a", "2.3a"),
        ("2.3b", "2.3b"),
        ("2.3c", None),
        ("2.3d", None),
        ("2.2f", None),
        ("2.4", None),
    ):
        yield version, 200, "text/html; charset=UTF-8", f"HFS {version}", page(version), (), detection

    yield "wrong header product", 200, "text/html", "Apache", page("2.3b"), (), None
    yield "wrong body product", 200, "text/html", "HFS 2.3b", page("2.3b", product="Other"), (), None
    yield "wrong vendor", 200, "text/html", "HFS 2.3b", page("2.3b", vendor="https://example.test/"), (), None
    yield "version mismatch", 200, "text/html", "HFS 2.3b", page("2.3a"), (), None
    yield "missing version", 200, "text/html", "HFS", page(""), (), None
    yield "malformed version", 200, "text/html", "HFS current", page("current"), (), None
    yield "wrong media type", 200, "text/plain", "HFS 2.3b", page("2.3b"), (), None
    yield "header confusion", 200, "application/json", "HFS 2.3b", page("2.3b"), (("X-Example", "text/html"),), None
    yield "off origin redirect", 302, "text/html", "HFS 2.3b", page("2.3b"), (("Location", "https://example.invalid/"),), None
    yield "wrong status", 404, "text/html", "HFS 2.3b", page("2.3b"), (), None


class DetectorTests(unittest.TestCase):
    def test_boundaries_product_and_raw_request(self):
        with ExitStack() as stack:
            targets = []
            expected = {}
            names = {}
            servers = []
            for name, status, content_type, server_header, body, extra_headers, detection in fixtures():
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                stack.callback(server.server_close)
                server.status = status
                server.content_type = content_type
                server.hfs_server = server_header
                server.body = body
                server.extra_headers = extra_headers
                server.requests = []
                servers.append(server)
                Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
                stack.callback(server.shutdown)
                targets.append(f"http://127.0.0.1:{server.server_port}")
                expected[server.server_port] = detection
                names[server.server_port] = name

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
                self.assertEqual(len(server.requests), 1)
                request_line, headers = server.requests[0]
                self.assertEqual(request_line, "GET / HTTP/1.1")
                raw = request_line + "\r\n" + "\r\n".join(f"{name}: {value}" for name, value in headers)
                self.assertFalse(any(token in raw.lower() for token in forbidden))
                self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
