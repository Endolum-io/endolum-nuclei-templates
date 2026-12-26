"""Exercise the Argo CD 2026 version detectors on loopback HTTP."""

import json
import os
import re
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit


TEMPLATE_DIR = Path(__file__).resolve().parents[1] / "cves"
CVES = (
    "CVE-2026-159562", "CVE-2026-159537", "CVE-2026-159566",
    "CVE-2026-159568", "CVE-2026-159570", "CVE-2026-159571",
    "CVE-2026-159572", "CVE-2026-159576", "CVE-2026-159577",
    "CVE-2026-159579", "CVE-2026-159580",
)
TEMPLATES = {cve: TEMPLATE_DIR / f"{cve}.yaml" for cve in CVES}
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

RANGES = {
    "CVE-2026-159562": [((1, 8, 0), (3, 4, 19)), ((3, 5, 0), (3, 5, 13)), ((3, 6, 0), (3, 6, 7))],
    "CVE-2026-159537": [((2, 8, 0), (3, 4, 15)), ((3, 5, 0), (3, 5, 9)), ((3, 6, 0), (3, 6, 3))],
    "CVE-2026-159566": [((0, 5, 0), (3, 4, 15)), ((3, 5, 0), (3, 5, 9)), ((3, 6, 0), (3, 6, 3))],
    "CVE-2026-159568": [((1, 2, 0), (3, 4, 19)), ((3, 5, 0), (3, 5, 13)), ((3, 6, 0), (3, 6, 7))],
    "CVE-2026-159570": [((2, 14, 0), (3, 4, 15)), ((3, 5, 0), (3, 5, 9)), ((3, 6, 0), (3, 6, 3))],
    "CVE-2026-159571": [((2, 9, 0), (3, 4, 19)), ((3, 5, 0), (3, 5, 13)), ((3, 6, 0), (3, 6, 7))],
    "CVE-2026-159572": [((2, 4, 0), (3, 3, 16)), ((3, 4, 0), (3, 4, 11)), ((3, 5, 0), (3, 5, 5))],
    "CVE-2026-159576": [((2, 8, 0), (3, 4, 15)), ((3, 5, 0), (3, 5, 9)), ((3, 6, 0), (3, 6, 3))],
    "CVE-2026-159577": [((0, 4, 0), (3, 1, 0))],
    "CVE-2026-159579": [((2, 4, 0), (3, 3, 19)), ((3, 4, 0), (3, 4, 13)), ((3, 5, 0), (3, 5, 7))],
    "CVE-2026-159580": [((2, 8, 0), (2, 10, 0))],
}


def expected_for(full):
    match = re.fullmatch(
        r"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?",
        full,
    )
    if not match:
        return set()
    version = tuple(int(match.group(index)) for index in (1, 2, 3))
    prerelease = match.group(4)
    found = set()
    for cve, ranges in RANGES.items():
        if any(low <= version < high for low, high in ranges):
            found.add(cve)
    if version == (3, 6, 0) and prerelease:
        if re.fullmatch(r"rc[12](?:\.[0-9A-Za-z.-]+)?", prerelease):
            found.add("CVE-2026-159572")
        if re.fullmatch(r"[0-9A-Za-z.-]+", prerelease):
            found.add("CVE-2026-159579")
    return found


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


def version_response(version, *, omit=None):
    body = {
        "Version": version,
        "BuildDate": "2026-12-24T15:00:00Z",
        "GitCommit": "0123456789abcdef0123456789abcdef01234567",
        "GitTreeState": "clean",
        "GoVersion": "go1.24.0",
        "Compiler": "gc",
        "Platform": "linux/amd64",
        "KustomizeVersion": "v5.7.1",
        "HelmVersion": "v3.18.0+gabc1234",
        "KubectlVersion": "v0.33.0",
        "JsonnetVersion": "v0.21.0",
    }
    if omit:
        body.pop(omit)
    return json.dumps(body)


def response(body, content_type="application/json; charset=utf-8", status=200, headers=None):
    return status, content_type, body, headers or {}


def argo_index_html():
    return (
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
        "<title>Argo CD</title><base href=\"/\">"
        "<link rel='icon' type='image/png' href='assets/favicon/favicon-32x32.png'/>"
        "</head><body><div id=\"app\"></div></body>"
        "<script defer src=\"extensions.js\"></script></html>"
    )


def minimal_version_response(version):
    return json.dumps({"Version": version})


VERSIONS = [
    "0.3.9", "0.4.0", "0.5.0", "1.1.9", "1.2.0", "1.7.9", "1.8.0", "1.9.0",
    "2.0.0", "2.3.9", "2.4.0", "2.7.9", "2.8.0", "2.9.0", "2.9.9", "2.10.0",
    "2.14.0", "2.14.21", "3.0.0", "3.1.0", "3.2.0", "3.3.15", "3.3.16",
    "3.3.18", "3.3.19", "3.4.0", "3.4.10", "3.4.11", "3.4.12", "3.4.13",
    "3.4.14", "3.4.15", "3.4.18", "3.4.19", "3.5.0", "3.5.4", "3.5.5",
    "3.5.6", "3.5.7", "3.5.8", "3.5.9", "3.5.12", "3.5.13", "3.6.0-rc1",
    "3.6.0-rc2", "3.6.0-rc3", "3.6.0", "3.6.2", "3.6.3", "3.6.6", "3.6.7",
    "3.7.0", "3.5.12+abc1234", "3.4.18+abc1234", "3.6.0+abc1234",
    "3.6.0-rc1+abc1234", "3.6.0-rc2+abc1234", "3.6.0-rc3+abc1234",
    "3.6.0-rc1.1+abc1234", "3.6.0-beta1+abc1234",
]


def argo_fixtures():
    rows = []
    for version in VERSIONS:
        full = "v" + version
        rows.append((
            "version " + version,
            "",
            {
                "/api/version": response(minimal_version_response(full)),
                "/": response(argo_index_html(), "text/html; charset=utf-8"),
            },
            expected_for(version),
        ))
    rows += [
        (
            "without v prefix",
            "",
            {
                "/api/version": response(minimal_version_response("3.4.18")),
                "/": response(argo_index_html(), "text/html; charset=utf-8"),
            },
            expected_for("3.4.18"),
        ),
        (
            "subpath",
            "/argo",
            {
                "/argo/api/version": response(minimal_version_response("v3.5.12")),
                "/argo/": response(argo_index_html(), "text/html; charset=utf-8"),
            },
            expected_for("3.5.12"),
        ),
        (
            "subpath trailing slash",
            "/argo/",
            {
                "/argo/api/version": response(minimal_version_response("v3.5.12")),
                "/argo/": response(argo_index_html(), "text/html; charset=utf-8"),
            },
            expected_for("3.5.12"),
        ),
        (
            "full version response with ui",
            "",
            {
                "/api/version": response(version_response("v3.4.18")),
                "/": response(argo_index_html(), "text/html; charset=utf-8"),
            },
            expected_for("3.4.18"),
        ),
        (
            "full version response without ui",
            "",
            {"/api/version": response(version_response("v3.4.18"))},
            expected_for("3.4.18"),
        ),
        (
            "minimal version response without ui",
            "",
            {"/api/version": response(minimal_version_response("v3.4.18"))},
            set(),
        ),
        (
            "full json missing product field without ui",
            "",
            {"/api/version": response(version_response("v3.4.18", omit="Platform"))},
            set(),
        ),
        (
            "wrong product root page",
            "",
            {
                "/api/version": response(minimal_version_response("v3.4.18")),
                "/": response("<html><head><title>Other App</title></head></html>", "text/html"),
            },
            set(),
        ),
        (
            "wrong product root media",
            "",
            {
                "/api/version": response(minimal_version_response("v3.4.18")),
                "/": response(argo_index_html(), "text/plain"),
            },
            set(),
        ),
        (
            "malformed",
            "",
            {
                "/api/version": response(minimal_version_response("v2.11")),
                "/": response(argo_index_html(), "text/html"),
            },
            set(),
        ),
        (
            "suffix confusion",
            "",
            {
                "/api/version": response(minimal_version_response('v3.4.18"junk')),
                "/": response(argo_index_html(), "text/html"),
            },
            set(),
        ),
        (
            "wrong media type",
            "",
            {
                "/api/version": response(minimal_version_response("v3.4.18"), "text/html"),
                "/": response(argo_index_html(), "text/html"),
            },
            set(),
        ),
        (
            "redirect",
            "",
            {"/api/version": response("redirect", "text/plain", 302, {"Location": "https://example.invalid/"})},
            set(),
        ),
        (
            "catch all",
            "",
            {},
            set(),
            response(
                "<html><head><title>Argo CD</title></head><body>\"Version\":\"v3.4.18\" \"BuildDate\" \"GitCommit\" \"GitTreeState\" \"GoVersion\" \"Compiler\" \"Platform\"</body></html>",
                "text/html",
            ),
        ),
    ]
    return rows


class DetectorTests(unittest.TestCase):
    def test_argocd_boundaries_product_proof_and_request_safety(self):
        with ExitStack() as stack:
            targets, expected, names, servers, prefixes = [], {}, {}, [], {}
            for fixture in argo_fixtures():
                name, target_path, responses, detection_set, *fallback = fixture
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                stack.callback(server.server_close)
                server.responses = responses
                server.requests = []
                server.fallback = fallback[0] if fallback else (404, "text/plain", "not found", {})
                servers.append(server)
                Thread(
                    target=server.serve_forever,
                    kwargs={"poll_interval": 0.02},
                    daemon=True,
                ).start()
                stack.callback(server.shutdown)
                targets.append(f"http://127.0.0.1:{server.server_port}{target_path}")
                expected[server.server_port] = detection_set
                names[server.server_port] = name
                prefixes[server.server_port] = target_path.rstrip("/")

            temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            hosts = temp / "hosts"
            hosts.write_text("\n".join(targets) + "\n")
            command = [
                os.environ.get("NUCLEI_BINARY", "nuclei"),
                "-duc", "-ni", "-jsonl", "-silent", "-no-stdin",
                "-timeout", "3", "-retries", "0",
                "-H", f"User-Agent: {USER_AGENT}",
                "-l", str(hosts),
            ]
            for template in TEMPLATES.values():
                command.extend(("-t", str(template)))
            result = subprocess.run(
                command, check=True, capture_output=True, text=True, timeout=300,
            )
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
            count = len(TEMPLATES)
            for server in servers:
                prefix = prefixes[server.server_port]
                self.assertEqual(len(server.requests), 2 * count)
                paths = [request_line.split()[1] for request_line, _ in server.requests]
                self.assertEqual(paths.count(prefix + "/api/version"), count)
                self.assertEqual(paths.count(prefix + "/"), count)
                for request_line, headers in server.requests:
                    self.assertTrue(request_line.startswith("GET "), request_line)
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{name}: {value}" for name, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    for header, value in headers:
                        self.assertNotIn(header.lower(), ("authorization", "cookie"))
                        if header.lower() == "user-agent":
                            self.assertEqual(value, USER_AGENT)


if __name__ == "__main__":
    unittest.main()
