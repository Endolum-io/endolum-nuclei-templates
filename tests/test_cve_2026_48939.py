"""Exercise the iCagenda CVE-2026-48939 detector with loopback HTTP."""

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
    / "CVE-2026-48939.yaml"
)
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
MANIFEST_PATH = "/administrator/components/com_icagenda/icagenda.xml"


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append(
            (self.requestline, tuple(self.headers.items()))
        )
        response = self.server.responses.get(self.path)
        if response is None:
            response = self.server.fallback
        status, content_type, headers, body = response
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_args):
        pass


def manifest(
    version,
    *,
    name="iCagenda",
    author="Cyril Reze",
    author_url="www.joomlic.com",
    opening='<extension type="component" method="upgrade">',
    closing="</extension>",
    duplicate_version=None,
):
    extra = ""
    if duplicate_version is not None:
        extra = f"<version>{duplicate_version}</version>"
    return f"""<?xml version="1.0" encoding="UTF-8"?>
{opening}
  <name>{name}</name>
  <author>{author}</author>
  <authorUrl>{author_url}</authorUrl>
  <version>{version}</version>
  {extra}
  <description>COM_ICAGENDA_DESC</description>
{closing}
"""


def response(body, *, status=200, content_type="application/xml", headers=()):
    return status, content_type, headers, body


def fixtures():
    for version, expected in (
        ("3.2.0", None),
        ("3.2.1", "3.2.1"),
        ("3.9.14", "3.9.14"),
        ("3.9.15", None),
        ("3.10.0", None),
        ("4.0.0", "4.0.0"),
        ("4.0.7", "4.0.7"),
        ("4.0.8", None),
        ("4.1.0", None),
    ):
        yield version, {MANIFEST_PATH: response(manifest(version))}, expected, ""

    yield "subpath", {
        "/joomla" + MANIFEST_PATH: response(manifest("4.0.7"))
    }, "4.0.7", "/joomla"
    yield "reversed extension attributes", {
        MANIFEST_PATH: response(
            manifest(
                "3.9.14",
                opening='<extension method="upgrade" type="component">',
            )
        )
    }, "3.9.14", ""
    yield "wrong product", {
        MANIFEST_PATH: response(manifest("4.0.7", name="Other Calendar"))
    }, None, ""
    yield "wrong author", {
        MANIFEST_PATH: response(manifest("4.0.7", author="Other Author"))
    }, None, ""
    yield "wrong author URL", {
        MANIFEST_PATH: response(manifest("4.0.7", author_url="example.invalid"))
    }, None, ""
    yield "version suffix", {
        MANIFEST_PATH: response(manifest("4.0.7-beta1"))
    }, None, ""
    yield "duplicate version", {
        MANIFEST_PATH: response(
            manifest("4.0.7", duplicate_version="4.0.8")
        )
    }, None, ""
    yield "malformed XML", {
        MANIFEST_PATH: response(manifest("4.0.7", closing=""))
    }, None, ""
    yield "redirect", {
        MANIFEST_PATH: response(
            "",
            status=302,
            content_type="text/plain",
            headers=(("Location", "/login"),),
        ),
        "/login": response(manifest("4.0.7")),
    }, None, ""
    yield "generic catch all", {}, None, "", response(manifest("4.0.7"))


class DetectorTests(unittest.TestCase):
    def test_exact_manifest_product_and_version(self):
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
                server.server_path = target_path
                server.fallback = fallback[0] if fallback else response(
                    "not found",
                    status=404,
                    content_type="text/plain",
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
                self.assertEqual(len(server.requests), 2)
                request_paths = [
                    request_line.split()[1]
                    for request_line, _headers in server.requests
                ]
                self.assertEqual(
                    request_paths.count(server.server_path + MANIFEST_PATH),
                    1,
                )
                self.assertEqual(
                    request_paths.count(server.server_path + "/favicon.ico"),
                    1,
                )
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
