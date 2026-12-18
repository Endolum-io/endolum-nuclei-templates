"""Exercise the safe Zabbix 2022 version and prerequisite detectors on loopback."""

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
CVES = ("CVE-2022-23131", "CVE-2022-23134")
TEMPLATES = {cve: ROOT / "cves" / f"{cve}.yaml" for cve in CVES}
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
API_REQUEST = {
    "jsonrpc": "2.0",
    "method": "apiinfo.version",
    "params": [],
    "id": 1,
}


class Response(BaseHTTPRequestHandler):
    def respond(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self.server.requests.append(
            (self.command, self.path, tuple(self.headers.items()), body)
        )
        status, content_type, response, *extra_headers = self.server.responses.get(
            self.path, self.server.fallback
        )
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for name, value in extra_headers[0] if extra_headers else ():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(response.encode())

    do_GET = respond
    do_POST = respond

    def log_message(self, *_args):
        pass


def api(version):
    return json.dumps({"jsonrpc": "2.0", "result": version, "id": 1})


def login(*, saml=True):
    saml_link = '<a href="index_sso.php">SSO</a>' if saml else ""
    return (
        '<html><form action="index.php" method="post">'
        '<input name="name"><input name="password" type="password">'
        f"{saml_link}</form></html>"
    )


def setup_page():
    return (
        '<html><script src="jsLoader.php?files%5B0%5D=setup.js"></script>'
        '<form action="setup.php" method="post"></form></html>'
    )


def zabbix(version, prefix="", *, saml=True, setup=True, configured=True):
    responses = {
        f"{prefix}/api_jsonrpc.php": (200, "application/json", api(version)),
    }
    if configured:
        responses[f"{prefix}/index.php"] = (200, "text/html", login(saml=saml))
    if setup:
        responses[f"{prefix}/setup.php"] = (200, "text/html", setup_page())
    return responses


def fixtures():
    both = set(CVES)
    setup_only = {"CVE-2022-23134"}
    for version, expected in (
        ("5.3.99", set()),
        ("5.4.0", both),
        ("5.4.8", both),
        ("5.4.9rc1", set()),
        ("5.4.9rc2", set()),
        ("6.0.0alpha1", both),
        ("6.0.0beta1", setup_only),
        ("6.0.0beta2", set()),
        ("6.0.0", set()),
    ):
        yield version, zabbix(version), expected, ""

    yield "saml disabled", zabbix("5.4.8", saml=False), setup_only, ""
    yield "setup workaround", zabbix("5.4.8", setup=False), {
        "CVE-2022-23131"
    }, ""
    yield "not configured", zabbix("5.4.8", configured=False), set(), ""
    yield "common prefix", zabbix("5.4.8", "/zabbix"), both, ""
    yield "target path", zabbix("5.4.8", "/zabbix"), both, "/zabbix"
    yield "malformed version", zabbix("current"), set(), ""
    confused = zabbix("5.4.8")
    confused["/api_jsonrpc.php"] = (
        200, "text/plain", api("5.4.8"), (("X-Example", "application/json"),)
    )
    yield "content type header confusion", confused, set(), ""
    yield "wrong product", {
        "/api_jsonrpc.php": (200, "application/json", api("5.4.8")),
        "/index.php": (200, "text/html", "<html>sign in</html>"),
        "/setup.php": (200, "text/html", "<html>setup</html>"),
    }, set(), ""
    yield "generic catch all", {}, set(), "", (
        200,
        "text/html",
        '<html><input name="name"><input name="password">index_sso.php setup.js setup.php</html>',
    )


class DetectorTests(unittest.TestCase):
    def test_ranges_configuration_routes_and_headers(self):
        with ExitStack() as stack:
            targets, expected, names, servers = [], {}, {}, []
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
                )
                Thread(
                    target=server.serve_forever,
                    kwargs={"poll_interval": 0.02},
                    daemon=True,
                ).start()
                stack.callback(server.shutdown)
                targets.append(f"http://127.0.0.1:{server.server_port}{target_path}")
                expected[server.server_port] = detections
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
            for template in TEMPLATES.values():
                command.extend(["-t", str(template)])
            result = subprocess.run(
                command, check=True, capture_output=True, text=True, timeout=120
            )

            actual = {port: set() for port in expected}
            versions = {port: set() for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                port = urlsplit(finding["url"]).port
                actual[port].add(finding["template-id"])
                versions[port].update(finding.get("extracted-results") or [])

            for port, detections in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], detections)
                    if detections:
                        self.assertEqual(len(versions[port]), 1)

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertLessEqual(len(server.requests), 10)
                for method, path, headers, body in server.requests:
                    self.assertIn(method, {"GET", "POST"})
                    if method == "POST":
                        self.assertTrue(path.endswith("/api_jsonrpc.php"))
                        self.assertEqual(json.loads(body), API_REQUEST)
                    else:
                        self.assertEqual(body, b"")
                    raw = f"{method} {path}\r\n" + "\r\n".join(
                        f"{key}: {value}" for key, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
