"""Exercise the safe Joomla exact version detector on loopback HTTP."""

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
    / "CVE-2023-23752.yaml"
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


def manifest(
    version,
    *,
    extension='<extension type="file" method="upgrade">',
    name="files_joomla",
    author="Joomla! Project",
    description="FILES_JOOMLA_XML_DESCRIPTION",
):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f"{extension}"
        f"<name>{name}</name>"
        f"<author>{author}</author>"
        f"<version>{version}</version>"
        f"<description>{description}</description>"
        "</extension>"
    )


def response(body, content_type="application/xml", status=200, headers=None):
    return status, content_type, body, headers or {}


def fixtures():
    for version, expected in (
        ("4.0.0", True),
        ("4.2.7", True),
        ("4.2.8", False),
        ("4.4.9", False),
        ("3.10.11", False),
        ("5.0.0", False),
    ):
        yield version, {"/administrator/manifests/files/joomla.xml": response(manifest(version))}, expected, ""

    yield "subpath", {
        "/site/administrator/manifests/files/joomla.xml": response(manifest("4.2.7")),
    }, True, "/site"
    yield "wrong extension", {
        "/administrator/manifests/files/joomla.xml": response(
            manifest("4.2.7", extension='<extension type="component">')
        ),
    }, False, ""
    yield "wrong name", {
        "/administrator/manifests/files/joomla.xml": response(
            manifest("4.2.7", name="other")
        ),
    }, False, ""
    yield "wrong author", {
        "/administrator/manifests/files/joomla.xml": response(
            manifest("4.2.7", author="Other Project")
        ),
    }, False, ""
    yield "wrong description", {
        "/administrator/manifests/files/joomla.xml": response(
            manifest("4.2.7", description="OTHER_DESCRIPTION")
        ),
    }, False, ""
    yield "malformed version", {
        "/administrator/manifests/files/joomla.xml": response(manifest("4.2")),
    }, False, ""
    yield "suffix version", {
        "/administrator/manifests/files/joomla.xml": response(manifest("4.2.7-dev")),
    }, False, ""
    yield "redirect", {
        "/administrator/manifests/files/joomla.xml": response(
            "redirect", "text/html", 302, {"Location": "https://example.invalid/"}
        ),
    }, False, ""
    yield "catch all", {}, False, "", response(manifest("4.2.7"))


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
                    request_paths.count(
                        server.server_path + "/administrator/manifests/files/joomla.xml"
                    ),
                    1,
                )
                self.assertEqual(request_paths.count(server.server_path + "/favicon.ico"), 1)
                for request_line, headers in server.requests:
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{name}: {value}" for name, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
