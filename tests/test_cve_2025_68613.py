"""Exercise the safe n8n CVE-2025-68613 version detector on loopback."""

import base64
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
TEMPLATE = ROOT / "cves" / "CVE-2025-68613.yaml"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
        response = self.server.responses.get(self.path, self.server.fallback)
        status, content_type, body, *extra_headers = response
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for name, value in extra_headers[0] if extra_headers else ():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_args):
        pass


def signin(version, *, meta_name="n8n:config:sentry", release_prefix="n8n@"):
    config = json.dumps(
        {"dsn": "", "environment": "production", "release": release_prefix + version},
        separators=(",", ":"),
    )
    encoded = base64.b64encode(config.encode()).decode()
    return (
        '<!doctype html><html><head><title>n8n.io - Workflow Automation</title>'
        f'<meta name="{meta_name}" content="{encoded}"></head><body></body></html>'
    )


def settings(version, *, instance_id="fixture", include_user_management=True):
    data = {"versionCli": version, "instanceId": instance_id}
    if include_user_management:
        data["userManagement"] = {"showSetupOnFirstLoad": False}
    return json.dumps({"data": data}, separators=(",", ":"))


def fixtures():
    for version, detected, sentry_meta in (
        ("0.210.9", False, False),
        ("0.211.0", True, False),
        ("1.50.0", True, False),
        ("1.100.0", True, False),
        ("1.110.1", True, False),
        ("1.111.0", True, True),
        ("1.120.3", True, True),
        ("1.120.4", False, True),
        ("1.121.0", True, True),
        ("1.121.1", False, True),
        ("1.122.0", False, True),
        ("2.0.0", False, True),
    ):
        signin_body = signin(version) if sentry_meta else "<html><title>n8n.io - Workflow Automation</title></html>"
        yield version, {
            "/signin": (200, "text/html; charset=utf-8", signin_body),
            "/rest/settings": (200, "application/json; charset=utf-8", settings(version)),
        }, detected, ""
    yield "context", {
        "/n8n/signin": (200, "text/html", "<html><title>n8n.io</title></html>"),
        "/n8n/rest/settings": (200, "application/json", settings("1.100.0")),
    }, True, "/n8n"
    yield "root fallback", {
        "/signin": (200, "text/html", "<html><title>n8n.io</title></html>"),
        "/rest/settings": (200, "application/json", settings("1.100.0")),
    }, True, "/other"
    yield "wrong product", {"/signin": (200, "text/html", signin("1.120.3", meta_name="example:sentry"))}, False, ""
    yield "wrong release", {"/signin": (200, "text/html", signin("1.120.3", release_prefix="example@"))}, False, ""
    yield "malformed base64", {"/signin": (200, "text/html", '<meta name="n8n:config:sentry" content="AAAA">')}, False, ""
    yield "settings wrong product", {"/rest/settings": (200, "application/json", settings("1.100.0", include_user_management=False))}, False, ""
    yield "settings malformed version", {"/rest/settings": (200, "application/json", settings("current"))}, False, ""
    yield "settings wrong content type", {"/rest/settings": (200, "text/html", settings("1.100.0"))}, False, ""
    yield "wrong content type", {"/signin": (200, "application/json", signin("1.120.3"))}, False, ""
    yield "header confusion", {"/signin": (200, "application/json", signin("1.120.3"), (("X-Example", "text/html"),))}, False, ""
    yield "off origin redirect", {"/signin": (302, "text/html", signin("1.120.3"), (("Location", "https://example.invalid/signin"),))}, False, ""
    yield "catch all", {}, False, "", (200, "text/html", "<html><title>n8n.io</title></html>")


class DetectorTests(unittest.TestCase):
    def test_boundaries_routes_product_and_headers(self):
        with ExitStack() as stack:
            targets, expected, names, servers = [], {}, {}, []
            for fixture in fixtures():
                name, responses, detected, target_path, *fallback = fixture
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                servers.append(server)
                stack.callback(server.server_close)
                server.responses = responses
                server.requests = []
                server.fallback = fallback[0] if fallback else (404, "text/plain", "not found")
                Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
                stack.callback(server.shutdown)
                targets.append(f"http://127.0.0.1:{server.server_port}{target_path}")
                expected[server.server_port] = detected
                names[server.server_port] = name

            temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            hosts = temp / "hosts"
            hosts.write_text("\n".join(targets) + "\n")
            result = subprocess.run(
                [
                    os.environ.get("NUCLEI_BINARY", "nuclei"), "-duc", "-ni", "-jsonl",
                    "-silent", "-no-stdin", "-timeout", "3", "-retries", "0",
                    "-H", f"User-Agent: {USER_AGENT}", "-l", str(hosts), "-t", str(TEMPLATE),
                ],
                check=True, capture_output=True, text=True, timeout=120,
            )
            actual = {port: [] for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                actual[urlsplit(finding["url"]).port].append(finding)

            for port, detected in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(bool(actual[port]), detected)
                    if detected:
                        self.assertEqual(len(actual[port]), 1)
                        self.assertEqual(len(actual[port][0].get("extracted-results") or []), 1)

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertLessEqual(len(server.requests), 4)
                for request_line, headers in server.requests:
                    raw = request_line + "\r\n" + "\r\n".join(f"{name}: {value}" for name, value in headers)
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
