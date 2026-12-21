"""Exercise the NocoDB and SiYuan backlog detectors on loopback HTTP."""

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
NOCODB = {
    cve: TEMPLATE_DIR / f"{cve}.yaml"
    for cve in (
        "CVE-2026-126269",
        "CVE-2026-126273",
        "CVE-2026-126274",
        "CVE-2026-126280",
        "CVE-2026-130706",
        "CVE-2026-130712",
        "CVE-2026-130716",
        "CVE-2026-130730",
    )
}
SIYUAN = {
    cve: TEMPLATE_DIR / f"{cve}.yaml"
    for cve in (
        "CVE-2026-126265",
        "CVE-2026-130678",
        "CVE-2026-130679",
        "CVE-2026-130680",
        "CVE-2026-130681",
        "CVE-2026-130682",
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


def nocodb_html():
    return (
        "<!DOCTYPE html><html><head>"
        "<title>NocoDB</title>"
        '<meta property="og:site_name" content="NocoDB">'
        "</head><body><div id=\"app\"></div></body></html>"
    )


def nocodb_fixtures():
    all_cves = set(NOCODB)
    at_080 = {
        "CVE-2026-126269",
        "CVE-2026-126273",
        "CVE-2026-130706",
        "CVE-2026-130712",
        "CVE-2026-130730",
    }
    at_081 = {
        "CVE-2026-126269",
        "CVE-2026-126273",
        "CVE-2026-130706",
        "CVE-2026-130730",
    }
    at_090 = {"CVE-2026-130730"}
    for version, expected in (
        ("2026.07.9", all_cves),
        ("2026.08.0", at_080),
        ("2026.08.1", at_081),
        ("2026.09.0", at_090),
        ("2026.10.1", set()),
        ("2026.11.0", set()),
    ):
        yield version, {
            "/api/v1/version": resp(
                json.dumps(
                    {"currentVersion": version, "releaseVersion": "2026.10.1"},
                    separators=(",", ":"),
                ),
                "application/json; charset=utf-8",
            ),
            "/": resp(nocodb_html(), "text/html; charset=utf-8"),
        }, expected
    yield "wrong root page", {
        "/api/v1/version": resp('{"currentVersion":"2026.07.9","releaseVersion":null}', "application/json"),
        "/": resp("<html><title>Other</title></html>", "text/html"),
    }, set()
    yield "missing currentVersion", {
        "/api/v1/version": resp('{"releaseVersion":"2026.10.1"}', "application/json"),
        "/": resp(nocodb_html(), "text/html"),
    }, set()
    yield "malformed version", {
        "/api/v1/version": resp('{"currentVersion":"2026.09","releaseVersion":null}', "application/json"),
        "/": resp(nocodb_html(), "text/html"),
    }, set()
    yield "wrong media type", {
        "/api/v1/version": resp('{"currentVersion":"2026.07.9","releaseVersion":null}', "text/plain"),
        "/": resp(nocodb_html(), "text/html"),
    }, set()
    yield "wrong status", {
        "/api/v1/version": resp(
            '{"currentVersion":"2026.07.9","releaseVersion":null}',
            "application/json",
            status=404,
        ),
        "/": resp(nocodb_html(), "text/html"),
    }, set()
    yield "off origin redirect", {
        "/api/v1/version": resp(
            "",
            "text/plain",
            status=302,
            headers={"Location": "https://example.invalid/"},
        ),
        "/": resp(nocodb_html(), "text/html"),
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")


def siyuan_manifest():
    return (
        "{\n"
        '    "name": "SiYuan",\n'
        '    "short_name": "siyuan",\n'
        '    "start_url": "/",\n'
        '    "display": "standalone"\n'
        "}\n"
    )


def siyuan_version_body(version):
    return json.dumps({"code": 0, "msg": "", "data": version}, separators=(",", ":"))


def siyuan_fixtures():
    all_cves = set(SIYUAN)
    at_209 = {
        "CVE-2026-130678",
        "CVE-2026-130679",
        "CVE-2026-130681",
        "CVE-2026-130682",
    }
    at_210 = at_209 | {"CVE-2026-126265"}
    at_389 = {
        "CVE-2026-130678",
        "CVE-2026-130679",
        "CVE-2026-130680",
        "CVE-2026-130681",
        "CVE-2026-130682",
    }
    for version, expected in (
        ("2.0.9", at_209),
        ("2.1.0", at_210),
        ("3.3.0", all_cves),
        ("3.8.9", at_389),
        ("3.8.10", set()),
        ("3.9.0", set()),
    ):
        yield version, {
            "/api/system/version": resp(siyuan_version_body(version), "application/json; charset=utf-8"),
            "/manifest.webmanifest": resp(siyuan_manifest(), "application/manifest+json"),
        }, expected
    yield "alpine text plain manifest", {
        "/api/system/version": resp(siyuan_version_body("3.3.0"), "application/json; charset=utf-8"),
        "/manifest.webmanifest": resp(siyuan_manifest(), "text/plain; charset=utf-8"),
    }, all_cves
    yield "wrong manifest", {
        "/api/system/version": resp(siyuan_version_body("3.3.0"), "application/json"),
        "/manifest.webmanifest": resp('{"name":"Other","start_url":"/","short_name":"other"}', "application/json"),
    }, set()
    yield "missing data", {
        "/api/system/version": resp('{"code":0,"msg":""}', "application/json"),
        "/manifest.webmanifest": resp(siyuan_manifest(), "application/json"),
    }, set()
    yield "malformed version", {
        "/api/system/version": resp(siyuan_version_body("3.8"), "application/json"),
        "/manifest.webmanifest": resp(siyuan_manifest(), "application/json"),
    }, set()
    yield "wrong media type", {
        "/api/system/version": resp(siyuan_version_body("3.3.0"), "text/plain"),
        "/manifest.webmanifest": resp(siyuan_manifest(), "application/json"),
    }, set()
    yield "wrong status", {
        "/api/system/version": resp(siyuan_version_body("3.3.0"), "application/json", status=404),
        "/manifest.webmanifest": resp(siyuan_manifest(), "application/json"),
    }, set()
    yield "off origin redirect", {
        "/api/system/version": resp(
            "",
            "text/plain",
            status=302,
            headers={"Location": "https://example.invalid/"},
        ),
        "/manifest.webmanifest": resp(siyuan_manifest(), "application/json"),
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")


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


class DetectorTests(unittest.TestCase):
    def test_nocodb_backlog_detectors(self):
        run_group(self, NOCODB, nocodb_fixtures(), ("/api/v1/version", "/"))

    def test_siyuan_backlog_detectors(self):
        run_group(self, SIYUAN, siyuan_fixtures(), ("/api/system/version", "/manifest.webmanifest"))


if __name__ == "__main__":
    unittest.main()
