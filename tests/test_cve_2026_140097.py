"""Exercise the Vite CVE-2026-140097 detector with Nuclei and loopback HTTP."""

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
    / "CVE-2026-140097.yaml"
)
VITE_CLIENT = "\n".join(
    (
        "export function createHotContext() {}",
        "const beforeUpdate = 'vite:beforeUpdate';",
        "const beforeFullReload = 'vite:beforeFullReload';",
    )
)
VITE_PLUS_CLIENT = (
    'import "/node_modules/vite-plus/node_modules/vite/dist/vite/client/env.mjs";\n'
    + VITE_CLIENT
)


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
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


def vite_plus_fixture(version, prefix="", *, client=VITE_PLUS_CLIENT):
    return {
        f"{prefix}/node_modules/vite-plus/package.json": json_response(
            {"name": "vite-plus", "version": version}
        ),
        f"{prefix}/@vite/client": (200, "text/javascript", client),
    }


def fixtures():
    for version, expected in (
        ("3.99.99", None),
        ("4.0.0", "4.0.0"),
        ("6.4.5", "6.4.5"),
        ("6.4.6", None),
        ("6.99.99", None),
        ("7.0.0", "7.0.0"),
        ("7.3.7", "7.3.7"),
        ("7.3.8", None),
        ("7.99.99", None),
        ("8.0.0", "8.0.0"),
        ("8.1.6", "8.1.6"),
        ("8.1.7", None),
        ("8.1.99", None),
        ("8.2.0", "8.2.0"),
        ("8.2.4", "8.2.4"),
        ("8.2.5", None),
        ("8.2.99", None),
        ("8.3.0", "8.3.0"),
        ("8.3.6", "8.3.6"),
        ("8.3.7", None),
        ("8.4.0", None),
    ):
        yield f"Vite {version}", vite_fixture(version), expected, ""

    yield "root with target path", vite_fixture("8.3.6"), "8.3.6", "/console"
    yield "admin prefix", vite_fixture("7.3.7", "/admin"), "7.3.7", ""
    yield "wrong product", vite_fixture("8.3.6", name="other"), None, ""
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
        "8.3.6", client="export default {};"
    ), None, ""

    for version, expected in (
        ("0.0.0", "0.0.0"),
        ("1.5.0", "1.5.0"),
        ("1.5.1", None),
        ("1.5.2", None),
    ):
        yield f"Vite Plus {version}", vite_plus_fixture(version), expected, ""
    yield "Vite Plus admin", vite_plus_fixture(
        "1.5.0", "/admin"
    ), "1.5.0", ""
    yield "Vite Plus missing client proof", vite_plus_fixture(
        "1.5.0", client="export default {};"
    ), None, ""

    catchall = (200, "text/html", "<html><title>Welcome</title></html>")
    yield "generic catch all", {}, None, "", catchall


class DetectorTests(unittest.TestCase):
    def test_boundaries_and_product_proof(self):
        with ExitStack() as stack:
            targets = []
            expected = {}
            names = {}
            for fixture in fixtures():
                name, responses, detection, target_path, *fallback = fixture
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                stack.callback(server.server_close)
                server.responses = responses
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


if __name__ == "__main__":
    unittest.main()
