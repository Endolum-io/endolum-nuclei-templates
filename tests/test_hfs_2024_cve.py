"""Exercise the safe Rejetto HFS version detector on loopback HTTP."""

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


TEMPLATE = (
    Path(__file__).resolve().parents[1]
    / "cves"
    / "CVE-2024-23692.yaml"
)
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
HFS_PAGE = "<html><head><title>HFS /</title></head><body>files</body></html>"


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
        status, content_type, body, headers = self.server.response
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        pairs = headers.items() if isinstance(headers, dict) else headers
        for name, value in pairs:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_args):
        pass


def fixture(name, version, expected, *, body=HFS_PAGE, content_type="text/html", headers=None):
    response_headers = headers if headers is not None else {"Server": f"HFS {version}"}
    return name, (200, content_type, body, response_headers), expected


def fixtures():
    yield fixture("old major", "1.6", "1.6")
    yield fixture("old major letter", "1.6a", "1.6a")
    yield fixture("old 2.x letter", "2.2f", "2.2f")
    yield fixture("2.3 base", "2.3", "2.3")
    yield fixture("last affected", "2.3m", "2.3m")
    yield fixture("later letter", "2.3n", None)
    yield fixture("2.4 release candidate", "2.4.0-RC7", None)
    yield fixture("HFS 3", "3.0.0", None)
    yield fixture("numeric minor", "2.20", None)
    yield fixture("arbitrary 2.x suffix", "2.2junk", None)
    yield fixture("arbitrary 1.x suffix", "1.6junk", None)
    yield fixture("malformed version", "2.3m-junk", None)
    yield fixture("wrong title", "2.3m", None, body="<title>Files</title>")
    yield fixture("wrong media type", "2.3m", None, content_type="application/json")
    yield fixture(
        "header name confusion",
        "2.3m",
        None,
        headers={"X-Server": "HFS 2.3m"},
    )
    yield fixture(
        "hostile unrelated header",
        "2.3m",
        None,
        headers={"X-Original-Server": "HFS 2.3m"},
    )
    yield fixture(
        "duplicate HFS server",
        "2.3m",
        None,
        headers=[("Server", "HFS 2.3m"), ("Server", "HFS 3.0.0")],
    )
    yield fixture(
        "product confusion",
        "2.3m",
        None,
        headers={"Server": "NotHFS 2.3m"},
    )


class DetectorTests(unittest.TestCase):
    def test_boundaries_product_proof_and_request_safety(self):
        with ExitStack() as stack:
            targets = []
            expected = {}
            names = {}
            servers = []
            for name, configured_response, detection in fixtures():
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                stack.callback(server.server_close)
                server.response = configured_response
                server.requests = []
                servers.append(server)
                Thread(
                    target=server.serve_forever,
                    kwargs={"poll_interval": 0.02},
                    daemon=True,
                ).start()
                stack.callback(server.shutdown)
                targets.append(f"http://127.0.0.1:{server.server_port}")
                expected[server.server_port] = detection
                names[server.server_port] = name

            temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            hosts = temp / "hosts"
            hosts.write_text("\n".join(targets) + "\n")
            result = subprocess.run(
                [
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
                ],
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
                for request_line, headers in server.requests:
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{name}: {value}" for name, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
