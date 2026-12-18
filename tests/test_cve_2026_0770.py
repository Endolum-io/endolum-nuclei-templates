"""Exercise the Langflow CVE-2026-0770 detector with Nuclei and loopback HTTP."""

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
    / "CVE-2026-0770.yaml"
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


def version_response(version, *, package="Langflow", content_type="application/json"):
    return 200, content_type, json.dumps(
        {
            "version": version,
            "main_version": version,
            "package": package,
        }
    )


def fixtures():
    for version, expected in (
        ("1.4.1", None),
        ("1.4.2", "1.4.2"),
        ("1.4.3", None),
        ("1.4.2rc1", None),
        ("1.4.2+local", None),
        ("1.14.2", None),
    ):
        yield version, {
            "/api/v1/version": version_response(version)
        }, expected, ""

    yield "subpath", {
        "/console/api/v1/version": version_response("1.4.2")
    }, "1.4.2", "/console"
    yield "wrong product", {
        "/api/v1/version": version_response("1.4.2", package="Other")
    }, None, ""
    yield "wrong package case", {
        "/api/v1/version": version_response("1.4.2", package="langflow")
    }, None, ""
    yield "base package only", {
        "/api/v1/version": version_response("1.4.2", package="Langflow Base")
    }, None, ""
    yield "wrong content type", {
        "/api/v1/version": version_response(
            "1.4.2",
            content_type="text/plain",
        )
    }, None, ""
    yield "missing version", {
        "/api/v1/version": (
            200,
            "application/json",
            json.dumps({"package": "Langflow"}),
        )
    }, None, ""
    yield "malformed JSON", {
        "/api/v1/version": (
            200,
            "application/json",
            '{"version":"1.4.2","package":"Langflow"',
        )
    }, None, ""
    yield "generic catch all", {}, None, "", (
        200,
        "text/html",
        "<html><title>Welcome</title></html>",
    )


class DetectorTests(unittest.TestCase):
    def test_exact_version_and_product_proof(self):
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
                self.assertIsNone(actual[port], names[port])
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
