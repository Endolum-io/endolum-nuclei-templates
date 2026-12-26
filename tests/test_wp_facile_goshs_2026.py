"""Exercise the WordPress, facileManager and goshs detectors on loopback HTTP."""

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
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

WP_CASES = [
    dict(cve="CVE-2026-144413", slug="woocommerce-multiple-email-recipients", marker="WooCommerce Multiple Email Recipients", aff="1.2.16", fix="1.3.0", fixed=("1.3.0", "1.5.0"), older=("1.2.16", "1.2.15", "1.2.5")),
    dict(cve="CVE-2026-118520", slug="bookster", marker="Bookster - Appointment Booking Management System", aff="3.3.0", fix="3.4.0", fixed=("3.4.0", "3.5.1"), older=("3.3.0",)),
    dict(cve="CVE-2026-115511", slug="pods", marker="Pods - Custom Content Types and Fields", aff="3.3.9.2", fix="3.3.9.3", fixed=("3.3.9.3", "3.3.9.5"), older=("3.3.9", "3.3.9.1")),
    dict(cve="CVE-2026-97021", slug="pods", marker="Pods - Custom Content Types and Fields", aff="3.3.9.2", fix="3.3.9.3", fixed=("3.3.9.3", "3.3.9.5"), older=("3.3.9", "3.3.9.1")),
    dict(cve="CVE-2026-147727", slug="modula-best-grid-gallery", marker="Modula Image Gallery - Photo Grid & Video Gallery", aff="3.0.22", fix="3.0.23", fixed=("3.0.23", "3.0.27"), older=("3.0.21",)),
    dict(cve="CVE-2026-149718", slug="logtivity", marker="Activity Logs, User Activity Tracking, Multisite Activity Log from PublishPress", aff="3.3.15", fix="3.3.16", fixed=("3.3.16",), older=("3.3.14",)),
    dict(cve="CVE-2026-149704", slug="easy-paypal-events-tickets", marker="Easy PayPal Events & Tickets", aff="1.4.3", fix="1.4.4", fixed=("1.4.4", "1.4.5"), older=("1.4.2",)),
]

FACILE_CVES = ("CVE-2026-159152", "CVE-2026-159443")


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


def resp(body, content_type="text/plain; charset=utf-8", status=200, headers=None):
    return status, content_type, body, headers or {}


def run_servers(test, stack, fixtures):
    targets, expected, names, servers = [], {}, {}, []
    for fixture in fixtures:
        name, path, responses, detect, *fallback = fixture
        server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
        stack.callback(server.server_close)
        server.responses = responses
        server.requests = []
        server.expected_path = path
        server.fallback = fallback[0] if fallback else (404, "text/plain", "not found", {})
        servers.append(server)
        Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        ).start()
        stack.callback(server.shutdown)
        targets.append(f"http://127.0.0.1:{server.server_port}")
        expected[server.server_port] = detect
        names[server.server_port] = name
    return targets, expected, names, servers


def invoke_nuclei(stack, targets, templates):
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
    for template in templates:
        command.extend(("-t", str(template)))
    result = subprocess.run(
        command, check=True, capture_output=True, text=True, timeout=240,
    )
    return result


def assert_safe_requests(test, servers, expected_requests, expected_paths, forbidden=("codex", "openai", "endolum", "customer")):
    for server in servers:
        test.assertEqual(len(server.requests), expected_requests)
        paths = [request_line.split()[1] for request_line, _ in server.requests]
        for path in expected_paths:
            test.assertEqual(paths.count(path), expected_requests // len(expected_paths))
        for request_line, headers in server.requests:
            test.assertTrue(request_line.startswith("GET "), request_line)
            raw = request_line + "\r\n" + "\r\n".join(f"{name}: {value}" for name, value in headers)
            test.assertFalse(any(token in raw.lower() for token in forbidden))
            for header, value in headers:
                test.assertNotIn(header.lower(), ("authorization", "cookie"))
                if header.lower() == "user-agent":
                    test.assertEqual(value, USER_AGENT)


def wp_fixtures(case):
    marker = case["marker"]

    def body(version, custom_marker=None):
        return (
            f"=== {custom_marker or marker} ===\n"
            "Contributors: example\n"
            f"Stable tag: {version}\n"
            "Requires at least: 5.0\n"
            "== Changelog ==\n"
            f"= {version} = \n* Change.\n"
        )

    path = f"/wp-content/plugins/{case['slug']}/readme.txt"
    rows = [("affected " + case["aff"], path, {path: resp(body(case["aff"]))}, True)]
    for version in case["older"]:
        rows.append(("affected " + version, path, {path: resp(body(version))}, True))
    rows.append(("affected bold stable tag", path, {path: resp(body(f"**{case['aff']}**"))}, True))
    for version in case["fixed"]:
        rows.append(("fixed " + version, path, {path: resp(body(version))}, False))
    rows += [
        ("malformed version", path, {path: resp(body("trunk"))}, False),
        ("wrong product marker", path, {path: resp(body(case["aff"], "Other Product"))}, False),
        ("wrong media type", path, {path: resp(body(case["aff"]), "text/html; charset=utf-8")}, False),
        ("wrong status", path, {path: resp(body(case["aff"]), status=404)}, False),
        ("redirect", path, {path: resp(body(case["aff"]), status=302, headers={"Location": "https://example.invalid/"})}, False),
        ("catch all", path, {}, False, resp(f"=== {marker} ===\nStable tag: {case['aff']}\n", "text/html; charset=utf-8")),
    ]
    return rows


def facile_page(version, *, css="login", assets=True, title="facileManager", extra=""):
    links = ""
    if assets:
        links = (
            f'<link rel="stylesheet" href="/fm-modules/facileManager/css/{css}.css?ver={version}" type="text/css" />\n'
            f'<link rel="stylesheet" href="/fm-modules/facileManager/css/themes.css?ver={version}" type="text/css" />\n'
            f'<script src="/fm-modules/facileManager/js/facileManager.php?ver={version}" type="text/javascript"></script>\n'
        )
    return (
        f'<!DOCTYPE html><html><head><title>Login &lsaquo; {title}</title>{links}</head>'
        f'<body><div class="fm-header">{title} login form</div>{extra}</body></html>'
    )


def facile_fixtures():
    path = "/"
    rows = [
        ("affected 6.0.10", path, {path: resp(facile_page("6.0.10"), "text/html; charset=utf-8")}, {"CVE-2026-159152", "CVE-2026-159443"}),
        ("affected 6.0.9", path, {path: resp(facile_page("6.0.9"), "text/html; charset=utf-8")}, {"CVE-2026-159152", "CVE-2026-159443"}),
        ("fixed 6.0.11", path, {path: resp(facile_page("6.0.11"), "text/html; charset=utf-8")}, set()),
        ("fixed 6.1.0", path, {path: resp(facile_page("6.1.0"), "text/html; charset=utf-8")}, set()),
        ("malformed version", path, {path: resp(facile_page("6.0.x"), "text/html; charset=utf-8")}, set()),
        ("no asset version", path, {path: resp(facile_page("6.0.10", assets=False), "text/html; charset=utf-8")}, set()),
        ("wrong product", path, {path: resp(facile_page("6.0.10", assets=False, title="Other Panel"), "text/html; charset=utf-8")}, set()),
        ("wrong media type", path, {path: resp(facile_page("6.0.10"), "text/plain; charset=utf-8")}, set()),
        ("wrong status", path, {path: resp(facile_page("6.0.10"), "text/html; charset=utf-8", 404)}, set()),
        ("redirect", path, {path: resp(facile_page("6.0.10"), "text/html; charset=utf-8", 302, {"Location": "https://example.invalid/"})}, set()),
        ("catch all", path, {}, set(), resp("<html><body>facileManager ?ver=6.0.10</body></html>", "text/html")),
    ]
    return rows


def goshs_page(version, *, title="goshs"):
    return (
        f'<!DOCTYPE html><html><head><title>{title} v{version} &mdash; /</title></head>'
        f'<body><span class="snav-label">v{version}</span></body></html>'
    )


def goshs_fixtures():
    path = "/"
    hit = True
    rows = [
        ("affected 2.0.0", path, {path: resp(goshs_page("2.0.0"), "text/html; charset=utf-8", 200, {"Server": "goshs/v2.0.0 (linux; go1.23)"})}, hit),
        ("affected 2.1.8", path, {path: resp(goshs_page("2.1.8"), "text/html; charset=utf-8", 200, {"Server": "goshs/v2.1.8 (linux; go1.23)"})}, hit),
        ("fixed 2.1.9", path, {path: resp(goshs_page("2.1.9"), "text/html; charset=utf-8", 200, {"Server": "goshs/v2.1.9 (linux; go1.23)"})}, False),
        ("fixed 2.2.0", path, {path: resp(goshs_page("2.2.0"), "text/html; charset=utf-8", 200, {"Server": "goshs/v2.2.0 (linux; go1.23)"})}, False),
        ("below lower bound 1.9.9", path, {path: resp(goshs_page("1.9.9"), "text/html; charset=utf-8")}, False),
        ("auth enforced 401", path, {path: resp(goshs_page("2.1.8"), "text/html; charset=utf-8", 401)}, False),
        ("malformed version", path, {path: resp(goshs_page("2.1"), "text/html; charset=utf-8")}, False),
        ("wrong product", path, {path: resp(goshs_page("2.1.8", title="Other Server"), "text/html; charset=utf-8")}, False),
        ("wrong media type", path, {path: resp(goshs_page("2.1.8"), "text/plain; charset=utf-8")}, False),
        ("wrong status", path, {path: resp(goshs_page("2.1.8"), "text/html; charset=utf-8", 404)}, False),
        ("redirect", path, {path: resp(goshs_page("2.1.8"), "text/html; charset=utf-8", 302, {"Location": "https://example.invalid/"})}, False),
        ("catch all", path, {}, False, resp("<html><body>goshs v2.1.8 command interface</body></html>", "text/html")),
    ]
    return rows


class DetectorTests(unittest.TestCase):
    def test_wordpress_plugin_detectors(self):
        for case in WP_CASES:
            with self.subTest(cve=case["cve"]):
                with ExitStack() as stack:
                    targets, expected, names, servers = run_servers(self, stack, wp_fixtures(case))
                    result = invoke_nuclei(stack, targets, [TEMPLATE_DIR / f"{case['cve']}.yaml"])
                    actual = {port: False for port in expected}
                    for line in result.stdout.splitlines():
                        finding = json.loads(line)
                        port = urlsplit(finding["url"]).port
                        self.assertFalse(actual[port], names[port])
                        actual[port] = True
                        self.assertTrue(finding.get("extracted-results"), names[port])
                    for port, should_match in expected.items():
                        with self.subTest(fixture=names[port]):
                            self.assertEqual(actual[port], should_match)
                    expected_paths = [f"/wp-content/plugins/{case['slug']}/readme.txt"]
                    assert_safe_requests(self, servers, 1, expected_paths)

    def test_facilemanager_detectors(self):
        with ExitStack() as stack:
            targets, expected, names, servers = run_servers(self, stack, facile_fixtures())
            templates = [TEMPLATE_DIR / f"{cve}.yaml" for cve in FACILE_CVES]
            result = invoke_nuclei(stack, targets, templates)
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
            assert_safe_requests(self, servers, 1, ["/"])

    def test_goshs_detector(self):
        with ExitStack() as stack:
            targets, expected, names, servers = run_servers(self, stack, goshs_fixtures())
            result = invoke_nuclei(stack, targets, [TEMPLATE_DIR / "CVE-2026-158987.yaml"])
            actual = {port: False for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                port = urlsplit(finding["url"]).port
                self.assertFalse(actual[port], names[port])
                actual[port] = True
                self.assertTrue(finding.get("extracted-results"), names[port])
            for port, should_match in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], should_match)
            assert_safe_requests(self, servers, 1, ["/"])


if __name__ == "__main__":
    unittest.main()
