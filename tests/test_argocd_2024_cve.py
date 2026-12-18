"""Exercise the safe Argo CD exact version detector on loopback HTTP."""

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
    / "CVE-2024-37152.yaml"
)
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


def version_response(version, *, omit=None):
    body = {
        "Version": version,
        "BuildDate": "2024-05-24T15:00:00Z",
        "GitCommit": "0123456789abcdef0123456789abcdef01234567",
        "GitTreeState": "clean",
        "GoVersion": "go1.22.3",
        "Compiler": "gc",
        "Platform": "linux/amd64",
        "KustomizeVersion": "v5.4.2",
        "HelmVersion": "v3.14.4+g81c902a",
        "KubectlVersion": "v0.26.11",
        "JsonnetVersion": "v0.20.0",
    }
    if omit:
        body.pop(omit)
    return json.dumps(body)


def response(body, content_type="application/json", status=200, headers=None):
    return status, content_type, body, headers or {}


def fixtures():
    for version, expected in (
        ("v2.9.2", False),
        ("v2.9.3", True),
        ("v2.9.16+abc1234", True),
        ("v2.9.17", False),
        ("v2.10.0", True),
        ("v2.10.11+abc1234", True),
        ("v2.10.12", False),
        ("v2.11.0", True),
        ("v2.11.2+abc1234", True),
        ("v2.11.3", False),
        ("v2.12.0", False),
    ):
        yield version, {"/api/version": response(version_response(version))}, expected, ""

    yield "subpath", {
        "/argo/api/version": response(version_response("v2.11.2")),
    }, True, "/argo"
    yield "missing product field", {
        "/api/version": response(version_response("v2.11.2", omit="KustomizeVersion")),
    }, False, ""
    yield "malformed version", {
        "/api/version": response(version_response("v2.11")),
    }, False, ""
    yield "suffix confusion", {
        "/api/version": response(version_response("v2.11.2\"junk")),
    }, False, ""
    yield "wrong media type", {
        "/api/version": response(version_response("v2.11.2"), "text/html"),
    }, False, ""
    yield "redirect", {
        "/api/version": response(
            "redirect", "text/plain", 302, {"Location": "https://example.invalid/"}
        ),
    }, False, ""
    yield "catch all", {}, False, "", response(version_response("v2.11.2"))


class DetectorTests(unittest.TestCase):
    def test_boundaries_product_proof_and_request_safety(self):
        with ExitStack() as stack:
            targets = []
            expected = {}
            names = {}
            servers = []
            for fixture in fixtures():
                name, responses, should_match, target_path, *fallback = fixture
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
                expected[server.server_port] = should_match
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
            actual = {port: False for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                port = urlsplit(finding["url"]).port
                self.assertFalse(actual[port], names[port])
                actual[port] = True
                self.assertTrue(finding.get("extracted-results"), names[port])

            for port, should_match in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], should_match)

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertEqual(len(server.requests), 2)
                request_paths = [request_line.split()[1] for request_line, _ in server.requests]
                self.assertEqual(
                    request_paths.count(server.server_path + "/api/version"),
                    1,
                )
                self.assertEqual(
                    request_paths.count(server.server_path + "/favicon.ico"),
                    1,
                )
                for request_line, headers in server.requests:
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{name}: {value}" for name, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
