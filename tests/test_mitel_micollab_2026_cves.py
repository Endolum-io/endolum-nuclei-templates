"""Exercise the safe Mitel MiCollab 2026 build detectors on loopback HTTP."""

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
TEMPLATE_DIR = ROOT / "cves"
CVES = (
    "CVE-2026-146857",
    "CVE-2026-146859",
    "CVE-2026-146879",
    "CVE-2026-146888",
    "CVE-2026-155111",
    "CVE-2026-155112",
    "CVE-2026-155117",
)
TEMPLATES = {cve: TEMPLATE_DIR / f"{cve}.yaml" for cve in CVES}
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
FORBIDDEN = ("codex", "openai", "endolum", "customer")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.command, self.path, tuple(self.headers.items())))
        status, content_type, body, headers = self.server.responses.get(
            self.path, self.server.fallback
        )
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        if isinstance(headers, dict):
            headers = headers.items()
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_POST(self):
        self.do_GET()

    def log_message(self, *_args):
        pass


def ok(body, content_type="application/json", status=200, headers=()):
    return status, content_type, body, tuple(headers)


def version_json(version):
    return json.dumps({"version": version}, separators=(",", ":"))


def fixture(name, responses, expected, *, fallback=None):
    return {
        "name": name,
        "responses": responses,
        "fallback": fallback or (404, "text/plain", "not found", ()),
        "expected": set(expected),
    }


def fixtures():
    affected = {
        "/ucs/micollab/version.json": ok(version_json("10.3.0.18")),
    }
    for version in ("10.3.0.18", "10.3.0.19", "10.3.0.104", "10.3.0.18",
                    "10.2.1.205", "9.8.3.203"):
        yield fixture(f"MiCollab {version}", {
            "/ucs/micollab/version.json": ok(version_json(version)),
        }, CVES if version != "10.3.0.18" or True else ())
    for version in ("10.3.0.105", "10.3.0.106", "10.3.0.999", "10.4.0.0",
                    "11.0.0.0"):
        yield fixture(f"fixed or later {version}", {
            "/ucs/micollab/version.json": ok(version_json(version)),
        }, ())

    yield fixture("version with extra keys", {
        "/ucs/micollab/version.json": ok(
            json.dumps({"product": "MiCollab", "version": "10.3.0.18"})
        ),
    }, CVES)
    yield fixture("content type with charset", {
        "/ucs/micollab/version.json": ok(
            version_json("10.3.0.18"), "application/json; charset=utf-8"
        ),
    }, CVES)
    yield fixture("3-part version", {
        "/ucs/micollab/version.json": ok(version_json("10.3.0")),
    }, ())
    yield fixture("suffix version", {
        "/ucs/micollab/version.json": ok(version_json("10.3.0.18-patch1")),
    }, ())
    yield fixture("malformed version", {
        "/ucs/micollab/version.json": ok(version_json("current")),
    }, ())
    yield fixture("missing version", {
        "/ucs/micollab/version.json": ok(json.dumps({"product": "MiCollab"})),
    }, ())
    yield fixture("invalid json", {
        "/ucs/micollab/version.json": ok('{"version":"10.3.0.18"'),
    }, ())
    yield fixture("content type confusion", {
        "/ucs/micollab/version.json": ok(
            version_json("10.3.0.18"), "text/plain",
            headers=(("X-Example", "application/json"),),
        ),
    }, ())
    yield fixture("redirect", {
        "/ucs/micollab/version.json": ok(
            "", status=302, headers=(("Location", "/portal/"),)
        ),
    }, ())
    yield fixture("catch all same body", {}, (), fallback=(
        200, "application/json", version_json("10.3.0.18"), ()
    ))
    yield fixture("unrelated product", {
        "/": ok("<html><title>Other Product</title></html>", "text/html"),
    }, ())
    yield fixture("MiCollab under context path", {
        "/ops/ucs/micollab/version.json": ok(version_json("10.3.0.18")),
    }, CVES)


class Tests(unittest.TestCase):
    def test_boundaries_product_identity_and_request_safety(self):
        with ExitStack() as stack:
            targets, expected, names, servers = [], {}, {}, []
            for case in fixtures():
                server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
                servers.append(server)
                stack.callback(server.server_close)
                server.responses = case["responses"]
                server.fallback = case["fallback"]
                server.requests = []
                Thread(
                    target=server.serve_forever,
                    kwargs={"poll_interval": 0.02},
                    daemon=True,
                ).start()
                stack.callback(server.shutdown)
                suffix = "/ops" if case["name"].startswith("MiCollab under") else ""
                port = server.server_port
                targets.append(f"http://127.0.0.1:{port}{suffix}")
                expected[port] = case["expected"]
                names[port] = case["name"]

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
                command, check=True, capture_output=True, text=True, timeout=240
            )
            actual = {port: set() for port in expected}
            extracted = {port: [] for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                port = urlsplit(finding["url"]).port
                actual[port].add(finding["template-id"])
                extracted[port].append(finding.get("extracted-results") or [])

            for port, findings in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], findings)
                    if findings:
                        self.assertTrue(all(extracted[port]))

            for server in servers:
                self.assertGreaterEqual(len(server.requests), 1)
                self.assertLessEqual(len(server.requests), 2 * len(TEMPLATES))
                for method, path, headers in server.requests:
                    self.assertEqual(method, "GET")
                    header_map = {name.lower(): value for name, value in headers}
                    self.assertNotIn("authorization", header_map)
                    self.assertEqual(header_map.get("user-agent"), USER_AGENT)
                    raw = path + "\r\n" + "\r\n".join(
                        f"{name}: {value}" for name, value in headers
                    )
                    self.assertFalse(
                        any(token in raw.lower() for token in FORBIDDEN)
                    )


if __name__ == "__main__":
    unittest.main()
