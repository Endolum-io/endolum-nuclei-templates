"""Exercise safe LiteLLM 2026 version detectors with Nuclei and loopback HTTP."""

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
TEMPLATES = {
    "CVE-2026-40217": TEMPLATE_DIR / "CVE-2026-40217.yaml",
    "CVE-2026-42271": TEMPLATE_DIR / "CVE-2026-42271.yaml",
}
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append(
            (self.requestline, tuple(self.headers.items()))
        )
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


def readiness_response(
    version,
    *,
    content_type="application/json",
    overrides=None,
):
    body = {
        "status": "healthy",
        "db": "connected",
        "cache": None,
        "litellm_version": version,
        "success_callbacks": [],
        "use_aiohttp_transport": False,
    }
    body.update(overrides or {})
    return 200, content_type, json.dumps(body), {}


def fixtures():
    boundaries = (
        ("1.74.1", set()),
        ("1.74.2", {"CVE-2026-42271"}),
        ("1.81.7", {"CVE-2026-42271"}),
        ("1.81.8", {"CVE-2026-40217", "CVE-2026-42271"}),
        ("1.83.6", {"CVE-2026-40217", "CVE-2026-42271"}),
        ("1.83.7", {"CVE-2026-40217"}),
        ("1.83.9", {"CVE-2026-40217"}),
        ("1.83.10", set()),
        ("1.83.11", set()),
        ("1.83.6rc1", set()),
        ("1.83.6+local", set()),
    )
    for version, expected in boundaries:
        yield version, {
            "/health/readiness": readiness_response(version)
        }, expected, ""

    yield "subpath", {
        "/proxy/health/readiness": readiness_response("1.81.8")
    }, {"CVE-2026-40217", "CVE-2026-42271"}, "/proxy"
    yield "wrong content type", {
        "/health/readiness": readiness_response(
            "1.81.8",
            content_type="text/plain",
        )
    }, set(), ""
    yield "wrong status marker", {
        "/health/readiness": readiness_response(
            "1.81.8",
            overrides={"status": "ok"},
        )
    }, set(), ""
    yield "missing product field", {
        "/health/readiness": readiness_response(
            "1.81.8",
            overrides={"use_aiohttp_transport": None},
        )
    }, set(), ""
    yield "unrelated shape", {
        "/health/readiness": (
            200,
            "application/json",
            json.dumps(
                {
                    "status": "healthy",
                    "db": "connected",
                    "cache": None,
                    "litellm_version": "1.81.8",
                    "success_callbacks": [],
                }
            ),
            {},
        )
    }, set(), ""
    yield "malformed JSON", {
        "/health/readiness": (
            200,
            "application/json",
            '{"status":"healthy","db":"connected","cache":null,'
            '"litellm_version":"1.81.8","success_callbacks":[],'
            '"use_aiohttp_transport":false',
            {},
        )
    }, set(), ""
    yield "off origin redirect", {
        "/health/readiness": (
            302,
            "text/plain",
            "redirect",
            {"Location": "https://example.invalid/health/readiness"},
        )
    }, set(), ""
    yield "generic catch all", {}, set(), "", (
        200,
        "text/html",
        "<html><title>Welcome</title></html>",
        {},
    )


class DetectorTests(unittest.TestCase):
    def test_boundaries_product_proof_and_request_safety(self):
        with ExitStack() as stack:
            targets = []
            expected = {}
            names = {}
            servers = []
            for fixture in fixtures():
                name, responses, detections, target_path, *fallback = fixture
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                servers.append(server)
                stack.callback(server.server_close)
                server.responses = responses
                server.requests = []
                server.fallback = fallback[0] if fallback else (
                    404,
                    "text/plain",
                    "not found",
                    {},
                )
                Thread(
                    target=server.serve_forever,
                    kwargs={"poll_interval": 0.02},
                    daemon=True,
                ).start()
                stack.callback(server.shutdown)
                port = server.server_port
                targets.append(f"http://127.0.0.1:{port}{target_path}")
                expected[port] = detections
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
            ]
            for template in TEMPLATES.values():
                command.extend(("-t", str(template)))
            result = subprocess.run(
                command,
                check=True,
                capture_output=True,
                text=True,
                timeout=120,
            )
            actual = {port: set() for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                port = urlsplit(finding["url"]).port
                template_id = finding["template-id"]
                self.assertNotIn(template_id, actual[port], names[port])
                actual[port].add(template_id)
                versions = finding.get("extracted-results") or []
                self.assertTrue(versions, names[port])

            for port, detections in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], detections)

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertTrue(server.requests)
                self.assertLessEqual(len(server.requests), 2)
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
