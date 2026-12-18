"""Exercise the safe KACE CVE-2018-11138 detector on loopback HTTP."""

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


TEMPLATE = Path(__file__).resolve().parents[1] / "cves" / "CVE-2018-11138.yaml"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
        self.send_response(self.server.status)
        if self.server.appliance is not None:
            self.send_header("X-KACE-Appliance", self.server.appliance)
        if self.server.version is not None:
            self.send_header("X-KACE-Version", self.server.version)
        if self.server.location is not None:
            self.send_header("Location", self.server.location)
        self.end_headers()

    def log_message(self, *_args):
        pass


def fixtures():
    for version, detection in (
        ("6.4.999999", None),
        ("7.0.0", "7.0.0"),
        ("7.0.121306", "7.0.121306"),
        ("7.0.121307", None),
        ("7.1.0", "7.1.0"),
        ("7.1.149", "7.1.149"),
        ("7.1.150", None),
        ("7.2.0", "7.2.0"),
        ("7.2.102", "7.2.102"),
        ("7.2.103", None),
        ("8.0.0", "8.0.0"),
        ("8.0.318", "8.0.318"),
        ("8.0.319", "8.0.319"),
        ("8.0.320", None),
        ("8.1.0", "8.1.0"),
        ("8.1.107", "8.1.107"),
        ("8.1.108", None),
        ("8.2.0", None),
    ):
        yield version, 302, "K1000", version, "/common/login.php", detection

    yield "wrong status", 200, "K1000", "8.0.318", None, None
    yield "missing appliance", 302, None, "8.0.318", "/common/login.php", None
    yield "empty appliance", 302, "", "8.0.318", "/common/login.php", None
    yield "missing version", 302, "K1000", None, "/common/login.php", None
    yield "malformed version", 302, "K1000", "8.0.318-hotfix", "/common/login.php", None
    yield "generic redirect", 302, None, None, "/login", None


class DetectorTests(unittest.TestCase):
    def test_boundaries_product_and_raw_request(self):
        with ExitStack() as stack:
            targets = []
            expected = {}
            names = {}
            servers = []
            for name, status, appliance, version, location, detection in fixtures():
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                stack.callback(server.server_close)
                server.status = status
                server.appliance = appliance
                server.version = version
                server.location = location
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
                self.assertEqual(request_line, "GET /common/download_agent_installer.php HTTP/1.1")
                raw = request_line + "\r\n" + "\r\n".join(f"{name}: {value}" for name, value in headers)
                self.assertFalse(any(token in raw.lower() for token in forbidden))
                self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
