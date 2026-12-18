"""Exercise the MLflow CVE-2026-64849 detector with Nuclei and loopback HTTP."""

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
    / "CVE-2026-64849.yaml"
)
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
WEBHOOK_ID = "00000000-0000-0000-0000-000000000000"
MLFLOW_UI = (
    '<!doctype html><html><head><title>MLflow</title></head>'
    '<body><div id="root" class="mlflow-ui-container"></div></body></html>'
)


class Response(BaseHTTPRequestHandler):
    def respond(self):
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

    def do_GET(self):
        self.respond()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.server.request_bodies.append(self.rfile.read(length))
        self.respond()

    def log_message(self, *_args):
        pass


def webhook_not_found():
    return 404, "application/json", json.dumps(
        {
            "error_code": "RESOURCE_DOES_NOT_EXIST",
            "message": f"Webhook with ID {WEBHOOK_ID} not found.",
        }
    )


def mlflow_fixture(version, prefix="", *, webhook=webhook_not_found(), ui=MLFLOW_UI):
    return {
        f"{prefix}/": (200, "text/html", ui),
        f"{prefix}/version": (200, "text/html; charset=utf-8", version),
        f"{prefix}/api/2.0/mlflow/webhooks/{WEBHOOK_ID}/test": webhook,
    }


def fixtures():
    for version, expected in (
        ("3.9.9", None),
        ("3.10.0", "3.10.0"),
        ("3.14.0", "3.14.0"),
        ("3.14.99", "3.14.99"),
        ("3.15.0", None),
        ("4.0.0", None),
        ("3.14.0rc1", None),
    ):
        yield version, mlflow_fixture(version), expected, ""

    yield "subpath", mlflow_fixture("3.14.0", "/mlflow"), "3.14.0", "/mlflow"
    yield "common mlflow prefix", mlflow_fixture(
        "3.14.0",
        "/mlflow",
    ), "3.14.0", ""
    yield "legacy mlflow prefix", {
        "/mlflow/": (200, "text/html", MLFLOW_UI),
        "/mlflow/version": (200, "text/html; charset=utf-8", "3.11.0"),
        f"/api/2.0/mlflow/webhooks/{WEBHOOK_ID}/test": webhook_not_found(),
    }, "3.11.0", ""
    yield "built in authentication", mlflow_fixture(
        "3.14.0",
        webhook=(
            401,
            "text/plain",
            "You are not authenticated. Please see the MLflow documentation.",
        ),
    ), None, ""
    yield "proxy protects webhook API", mlflow_fixture(
        "3.14.0",
        webhook=(403, "text/plain", "forbidden"),
    ), None, ""
    yield "wrong product", mlflow_fixture(
        "3.14.0",
        ui="<html><head><title>Other</title></head><body></body></html>",
    ), None, ""
    yield "wrong webhook error", mlflow_fixture(
        "3.14.0",
        webhook=(
            404,
            "application/json",
            json.dumps({"error_code": "RESOURCE_DOES_NOT_EXIST"}),
        ),
    ), None, ""
    yield "generic catch all", {}, None, "", (
        200,
        "text/html",
        "<html><title>Welcome</title></html>",
    )


class DetectorTests(unittest.TestCase):
    def test_boundaries_product_and_authentication_proof(self):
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
                server.request_bodies = []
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
                self.assertLessEqual(len(server.requests), 7)
                for body in server.request_bodies:
                    self.assertEqual(json.loads(body), {})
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
