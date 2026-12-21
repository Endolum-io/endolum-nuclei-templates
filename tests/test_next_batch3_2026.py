"""Exercise the NginxPulse, MeterSphere and OwnTracks Recorder backlog detectors."""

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
ALL = {
    cve: TEMPLATE_DIR / f"{cve}.yaml"
    for cve in (
        "CVE-2026-129171",
        "CVE-2026-131852",
        "CVE-2026-53998",
    )
}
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


def run_group(test, templates, fixtures, expected_paths):
    with ExitStack() as stack:
        targets = []
        expected = {}
        names = {}
        servers = []
        for fixture in fixtures:
            name, responses, detection_set, *fallback = fixture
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
            request_paths = [request_line.split()[1] for request_line, _ in server.requests]
            test.assertTrue(request_paths, names[server.server_port])
            test.assertEqual(set(request_paths), set(expected_paths), names[server.server_port])
            for request_line, headers in server.requests:
                test.assertTrue(request_line.startswith("GET "), request_line)
                raw = request_line + "\r\n" + "\r\n".join(
                    f"{name}: {value}" for name, value in headers
                )
                test.assertFalse(any(token in raw.lower() for token in forbidden))
                test.assertIn(("User-Agent", USER_AGENT), headers)


def nginxpulse_body(version, *, git_commit=True):
    data = {
        "version": version,
        "git_commit": "abc123",
        "update_available": False,
        "latest_version": version,
        "latest_release_url": "https://example.invalid/releases",
    }
    if not git_commit:
        data.pop("git_commit")
    return json.dumps(data, separators=(",", ":"))


def nginxpulse_fixtures():
    hit = {"CVE-2026-129171"}
    for version, expected in (
        ("1.4.9", set()),
        ("1.5.0", hit),
        ("1.6.25", hit),
        ("1.6.26", set()),
        ("1.7.0", set()),
        ("dev", set()),
    ):
        yield version, {
            "/": resp("<html><head><title>NginxPulse - Nginx</title></head></html>", "text/html; charset=utf-8"),
            "/api/version": resp(nginxpulse_body(version), "application/json"),
        }, expected
    yield "older api fields", {
        "/": resp("<html><title>NginxPulse</title></html>", "text/html"),
        "/api/version": resp('{"version":"1.6.17","git_commit":"abc123"}', "application/json"),
    }, hit
    yield "wrong root marker", {
        "/": resp("<html><title>Other</title></html>", "text/html"),
        "/api/version": resp(nginxpulse_body("1.6.25"), "application/json"),
    }, set()
    yield "missing git commit", {
        "/": resp("<html><title>NginxPulse</title></html>", "text/html"),
        "/api/version": resp(nginxpulse_body("1.6.25", git_commit=False), "application/json"),
    }, set()
    yield "wrong api media type", {
        "/": resp("<html><title>NginxPulse</title></html>", "text/html"),
        "/api/version": resp(nginxpulse_body("1.6.25"), "text/plain"),
    }, set()
    yield "access key protected api", {
        "/": resp("<html><title>NginxPulse</title></html>", "text/html"),
        "/api/version": resp('{"error":"key required"}', "application/json", status=401),
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")


def owntracks_body(version, *, git=True):
    data = {"version": version, "git": "abc123"}
    if not git:
        data.pop("git")
    return json.dumps(data, separators=(",", ":"))


def owntracks_fixtures():
    hit = {"CVE-2026-131852"}
    for version, expected in (
        ("0.9.9", hit),
        ("1.0.4", hit),
        ("1.0.5", set()),
        ("1.0.6", set()),
        ("dev", set()),
    ):
        yield version, {
            "/api/0/version": resp(owntracks_body(version), "application/json")
        }, expected
    yield "missing git field", {
        "/api/0/version": resp(owntracks_body("1.0.4", git=False), "application/json")
    }, set()
    yield "wrong media type", {
        "/api/0/version": resp(owntracks_body("1.0.4"), "text/plain")
    }, set()
    yield "malformed version", {
        "/api/0/version": resp('{"version":"1.0","git":"abc"}', "application/json")
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")



def phoenix_fixtures():
    hit = {"CVE-2026-53998"}
    for version, expected in (
        ("12.9.0", set()),
        ("13.0.0", hit),
        ("15.6.9", hit),
        ("15.7.0", set()),
        ("16.0.0", set()),
    ):
        yield version, {
            "/arize_phoenix_version": resp(
                version,
                "text/plain; charset=utf-8",
                headers={"x-phoenix-server-version": version},
            )
        }, expected
    yield "missing header", {
        "/arize_phoenix_version": resp("15.6.9", "text/plain; charset=utf-8")
    }, set()
    yield "malformed version", {
        "/arize_phoenix_version": resp(
            "15.6",
            "text/plain",
            headers={"x-phoenix-server-version": "15.6"},
        )
    }, set()
    yield "wrong status", {
        "/arize_phoenix_version": resp(
            "15.6.9",
            "text/plain",
            status=404,
            headers={"x-phoenix-server-version": "15.6.9"},
        )
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")


class DetectorTests(unittest.TestCase):
    def test_nginxpulse_backlog_detector(self):
        run_group(self, {"CVE-2026-129171": ALL["CVE-2026-129171"]}, nginxpulse_fixtures(), ("/", "/api/version"))

    def test_owntracks_backlog_detector(self):
        run_group(self, {"CVE-2026-131852": ALL["CVE-2026-131852"]}, owntracks_fixtures(), ("/api/0/version",))

    def test_phoenix_backlog_detector(self):
        run_group(self, {"CVE-2026-53998": ALL["CVE-2026-53998"]}, phoenix_fixtures(), ("/arize_phoenix_version",))


if __name__ == "__main__":
    unittest.main()
