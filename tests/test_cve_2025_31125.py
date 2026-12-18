"""Exercise the Vite CVE-2025-31125 detector with Nuclei and loopback HTTP."""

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
    / "auto"
    / "CVE-2025-31125.yaml"
)
VITE_CLIENT = "\n".join(
    (
        "export function createHotContext() {}",
        "const beforeUpdate = 'vite:beforeUpdate';",
        "const beforeFullReload = 'vite:beforeFullReload';",
    )
)
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append(
            (self.requestline, tuple(self.headers.items()))
        )
        status, content_type, body = self.server.responses.get(
            self.path,
            self.server.fallback,
        )
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_args):
        pass


def json_response(document):
    return 200, "application/json", json.dumps(document)


def vite_fixture(version, prefix="", *, name="vite", client=VITE_CLIENT):
    return {
        f"{prefix}/node_modules/vite/package.json": json_response(
            {"name": name, "version": version}
        ),
        f"{prefix}/@vite/client": (200, "text/javascript", client),
    }


def fixtures():
    for version, expected in (
        ("0.0.0", "0.0.0"),
        ("4.5.10", "4.5.10"),
        ("4.5.11", None),
        ("4.99.99", None),
        ("5.0.0", "5.0.0"),
        ("5.4.15", "5.4.15"),
        ("5.4.16", None),
        ("5.99.99", None),
        ("6.0.0", "6.0.0"),
        ("6.0.12", "6.0.12"),
        ("6.0.13", None),
        ("6.0.99", None),
        ("6.1.0", "6.1.0"),
        ("6.1.2", "6.1.2"),
        ("6.1.3", None),
        ("6.1.99", None),
        ("6.2.0", "6.2.0"),
        ("6.2.3", "6.2.3"),
        ("6.2.4", None),
        ("6.99.99", None),
    ):
        yield f"Vite {version}", vite_fixture(version), expected, ""

    yield "root with target path", vite_fixture("6.2.3"), "6.2.3", "/console"
    yield "admin prefix", vite_fixture("5.4.15", "/admin"), "5.4.15", ""
    yield "wrong product", vite_fixture("6.2.3", name="other"), None, ""
    yield "missing version", {
        "/node_modules/vite/package.json": json_response({"name": "vite"}),
        "/@vite/client": (200, "text/javascript", VITE_CLIENT),
    }, None, ""
    yield "malformed version", {
        "/node_modules/vite/package.json": json_response(
            {"name": "vite", "version": "current"}
        ),
        "/@vite/client": (200, "text/javascript", VITE_CLIENT),
    }, None, ""
    yield "missing client proof", vite_fixture(
        "6.2.3", client="export default {};"
    ), None, ""

    catchall = (200, "text/html", "<html><title>Welcome</title></html>")
    yield "generic catch all", {}, None, "", catchall


class DetectorTests(unittest.TestCase):
    def test_boundaries_and_product_proof(self):
        with ExitStack() as stack:
            targets = []
            expected = {}
            names = {}
            servers = []
            for fixture in fixtures():
                name, responses, detection, target_path, *fallback = fixture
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
                port = server.server_port
                targets.append(f"http://127.0.0.1:{port}{target_path}")
                expected[port] = detection
                names[port] = name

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
                self.assertEqual(actual[port], None, names[port])
                actual[port] = versions[0] if versions else "missing"

            for port, detection in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], detection)

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertTrue(server.requests)
                for request_line, headers in server.requests:
                    raw_request = request_line + "\r\n" + "\r\n".join(
                        f"{name}: {value}" for name, value in headers
                    )
                    self.assertFalse(
                        any(token in raw_request.lower() for token in forbidden)
                    )
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
