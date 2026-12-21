"""Exercise the AVideo backlog detectors on loopback HTTP."""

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
AVIDEO = {
    cve: TEMPLATE_DIR / f"{cve}.yaml"
    for cve in (
        "CVE-2026-126542",
        "CVE-2026-126806",
        "CVE-2026-130648",
        "CVE-2026-130650",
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


def avideo_old_info_body(version):
    return json.dumps(
        {
            "title": "Site",
            "url": "http://127.0.0.1/",
            "language": "en",
            "version": version,
            "videos": [],
        },
        separators=(",", ":"),
    )


def avideo_modern_info_body(version):
    return json.dumps(
        {
            "id": "abc",
            "title": "Site",
            "url": "http://127.0.0.1/",
            "language": "en",
            "version": version,
            "date": "2026-12-21 00:00:00",
            "MySQLDate": "2026-12-21 00:00:00",
            "plugins": [],
            "totalVideos": 1,
            "totalUsers": 1,
            "totalChannels": 1,
            "totalVideosResponse": 0,
        },
        separators=(",", ":"),
    )


def avideo_html(marker="AVideo"):
    return (
        f"<!DOCTYPE html><html><head><title>Site</title>"
        f'<script src="/view/js/avideoDataTableTheme.js"></script>'
        f"</head><body>{marker}</body></html>"
    )


def fixtures():
    all_cves = set(AVIDEO)
    v126542 = {"CVE-2026-126542"}
    v126806 = {"CVE-2026-126806"}
    v130648 = {"CVE-2026-130648"}
    v130650 = {"CVE-2026-130650"}
    old_versions = {
        "6.4.9": v130650,
        "6.5": v126542 | v130648 | v130650,
        "7.8": v126542 | v130648 | v130650,
        "8.9": v126542 | v130648 | v130650,
        "10.8": v126542 | v130648 | v130650,
    }
    for version, expected in old_versions.items():
        marker = "YouPHPTube" if version in ("6.5", "7.8") else "AVideo"
        yield f"old {version}", {
            "/view/info.php?version=1": resp(avideo_old_info_body(version), "application/json"),
            "/": resp(avideo_html(marker), "text/html"),
        }, expected
    for version, expected in (
        ("14.2.0", v126542 | v130648 | v130650),
        ("14.3.0", all_cves),
        ("29.7.0", v126542 | v126806 | v130648),
        ("29.8.0", v130648),
        ("29.8.1", set()),
    ):
        yield version, {
            "/view/info.php?version=1": resp(avideo_modern_info_body(version), "application/json"),
            "/": resp(avideo_html(), "text/html"),
        }, expected
    yield "wrong product", {
        "/view/info.php?version=1": resp(avideo_modern_info_body("14.3.0"), "application/json"),
        "/": resp("<html><title>Other</title></html>", "text/html"),
    }, set()
    yield "missing version", {
        "/view/info.php?version=1": resp('{"title":"x","url":"y","language":"en"}', "application/json"),
        "/": resp(avideo_html(), "text/html"),
    }, set()
    yield "malformed version", {
        "/view/info.php?version=1": resp(avideo_modern_info_body("29.8.x"), "application/json"),
        "/": resp(avideo_html(), "text/html"),
    }, set()
    yield "wrong media type", {
        "/view/info.php?version=1": resp(avideo_modern_info_body("14.3.0"), "text/plain"),
        "/": resp(avideo_html(), "text/html"),
    }, set()
    yield "wrong status", {
        "/view/info.php?version=1": resp(avideo_modern_info_body("14.3.0"), "application/json", status=404),
        "/": resp(avideo_html(), "text/html"),
    }, set()
    yield "off origin redirect", {
        "/view/info.php?version=1": resp(
            "", "text/plain", status=302, headers={"Location": "https://example.invalid/"}
        ),
        "/": resp(avideo_html(), "text/html"),
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")


class DetectorTests(unittest.TestCase):
    def test_avideo_backlog_detectors(self):
        with ExitStack() as stack:
            targets = []
            expected = {}
            names = {}
            servers = []
            for fixture in fixtures():
                name, responses, detection_set, *fallback = fixture
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                stack.callback(server.server_close)
                server.responses = responses
                server.requests = []
                server.fallback = fallback[0] if fallback else (404, "text/plain", "not found", {})
                servers.append(server)
                Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
                stack.callback(server.shutdown)
                targets.append(f"http://127.0.0.1:{server.server_port}")
                expected[server.server_port] = detection_set
                names[server.server_port] = name

            temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            hosts = temp / "hosts"
            hosts.write_text("\n".join(targets) + "\n")
            command = [
                os.environ.get("NUCLEI_BINARY", "nuclei"),
                "-duc", "-ni", "-jsonl", "-silent", "-no-stdin", "-timeout", "3", "-retries", "0",
                "-H", f"User-Agent: {USER_AGENT}", "-l", str(hosts),
            ]
            for template in AVIDEO.values():
                command.extend(("-t", str(template)))
            result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=180)
            actual = {port: set() for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                port = urlsplit(finding["url"]).port
                template_id = finding["template-id"]
                self.assertNotIn(template_id, actual[port], names[port])
                actual[port].add(template_id)
                self.assertTrue(finding.get("extracted-results"), names[port])
            for port, detection_set in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], detection_set)
            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                request_paths = [request_line.split()[1] for request_line, _ in server.requests]
                self.assertTrue(request_paths, names[server.server_port])
                self.assertEqual(
                    set(request_paths), {"/view/info.php?version=1", "/"}, names[server.server_port]
                )
                for request_line, headers in server.requests:
                    self.assertTrue(request_line.startswith("GET "), request_line)
                    raw = request_line + "\r\n" + "\r\n".join(f"{n}: {v}" for n, v in headers)
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
