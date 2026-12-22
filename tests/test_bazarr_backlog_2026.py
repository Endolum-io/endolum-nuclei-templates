"""Exercise the Bazarr backlog detector."""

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


TEMPLATE_DIR = Path(__file__).resolve().parents[1] / "cves"
ALL = {"CVE-2026-130156": TEMPLATE_DIR / "CVE-2026-130156.yaml"}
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


def resp(body, content_type, status=200, headers=None):
    return status, content_type, body, headers or {}


def run_group(test, templates, fixtures):
    with ExitStack() as stack:
        targets = []
        expected = {}
        names = {}
        servers = []
        for name, responses, detection_set, *fallback in fixtures:
            server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
            stack.callback(server.server_close)
            server.responses = responses
            server.requests = []
            server.fallback = (
                fallback[0] if fallback else (404, "text/plain", "not found", {})
            )
            servers.append(server)
            Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.02},
                daemon=True,
            ).start()
            stack.callback(server.shutdown)
            targets.append(f"http://127.0.0.1:{server.server_port}")
            expected[server.server_port] = detection_set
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
        ]
        for template in templates.values():
            command.extend(("-t", str(template)))
        result = subprocess.run(
            command,
            check=True,
            capture_output=True,
            text=True,
            timeout=180,
        )
        actual = {port: set() for port in expected}
        for line in result.stdout.splitlines():
            finding = json.loads(line)
            port = urlsplit(finding["url"]).port
            template_id = finding["template-id"]
            test.assertNotIn(template_id, actual[port], names[port])
            actual[port].add(template_id)
            test.assertTrue(finding.get("extracted-results"), names[port])

        for port, detection_set in expected.items():
            with test.subTest(fixture=names[port]):
                test.assertEqual(actual[port], detection_set)

        forbidden = ("codex", "openai", "endolum", "customer")
        for server in servers:
            for requestline, headers in server.requests:
                for header, value in headers:
                    test.assertNotIn(header.lower(), forbidden)
                    test.assertNotIn(header.lower(), ("authorization", "cookie"))
                test.assertNotIn("X-API-KEY", requestline)
                test.assertTrue(requestline.startswith("GET "), requestline)


def bazarr_body(version, title="Bazarr"):
    return json.dumps(
        {
            "swagger": "2.0",
            "basePath": "/api",
            "info": {
                "title": title,
                "version": version,
                "description": "API docs for Bazarr",
            },
            "paths": {"/system/status": {"get": {"summary": "System Status"}}},
        }
    )


def bazarr_fixtures():
    hit = {"CVE-2026-130156"}
    for version in ("1.6.3-beta.10", "1.6.3-beta.9", "1.6.2", "1.6.1", "1.5.1"):
        yield f"affected {version}", {
            "/api/swagger.json": resp(bazarr_body(version), "application/json")
        }, hit
    for version in ("1.6.3-beta.11", "1.6.3", "1.6.4", "1.7.0-beta.1"):
        yield f"fixed {version}", {
            "/api/swagger.json": resp(bazarr_body(version), "application/json")
        }, set()
    yield "missing product title", {
        "/api/swagger.json": resp(bazarr_body("1.6.3-beta.10", title="Other"), "application/json")
    }, set()
    yield "html not json", {
        "/api/swagger.json": resp(bazarr_body("1.6.3-beta.10"), "text/html")
    }, set()
    yield "version only outside info", {
        "/api/swagger.json": resp(
            json.dumps(
                {
                    "info": {"title": "Bazarr", "description": "API docs"},
                    "definitions": {"Version": {"version": "1.6.3-beta.10"}},
                }
            ),
            "application/json",
        )
    }, set()


class DetectorTests(unittest.TestCase):
    def test_bazarr_backlog_detector(self):
        run_group(self, ALL, bazarr_fixtures())


if __name__ == "__main__":
    unittest.main()
