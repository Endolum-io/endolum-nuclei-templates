"""Exercise CatDV and Movable Type version detectors on loopback HTTP."""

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
CATDV = {
    cve: TEMPLATE_DIR / f"{cve}.yaml"
    for cve in ("CVE-2026-156441", "CVE-2026-156442")
}
MOVABLE_TYPE = {
    cve: TEMPLATE_DIR / f"{cve}.yaml"
    for cve in ("CVE-2026-125615", "CVE-2026-144980")
}
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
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


def catdv_info(version, api_version=9):
    return json.dumps(
        {
            "version": f"CatDV Server {version}",
            "apiVersion": api_version,
            "apiRevision": 28177,
            "minAPIVersion": 2,
            "time": "2026-12-23T00:00:00Z",
            "edition": "enterprise",
            "jsessionid": "0",
            "serverStatus": "Running",
            "status": "Web Client and Web Services running",
        }
    )


def json_response(body, status=200, content_type="application/json; charset=utf-8"):
    return status, content_type, body


def mt_page(version, *, product="Movable Type", reversed_attrs=False, extra=""):
    if reversed_attrs:
        meta = f'<meta content="{product} {version}" name="generator" />'
    else:
        meta = f'<meta name="generator" content="{product} {version}" />'
    return (
        f"<html><head>{meta}<title>{extra or 'Blog'}</title></head>"
        f"<body><p>{extra or 'Hello'}</p></body></html>"
    )


def mt_feed(version, *, product="Movable Type"):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<feed xmlns="http://www.w3.org/2005/Atom">'
        "<title>Blog</title>"
        '<generator uri="http://www.sixapart.com/movabletype/">'
        f"{product} {version}</generator>"
        "<entry><title>Post</title></entry></feed>"
    )


def html(body, status=200, content_type="text/html; charset=utf-8"):
    return status, content_type, body


def atom(body, status=200):
    return status, "application/atom+xml; charset=utf-8", body


def catdv_fixtures():
    both = {"CVE-2026-156441", "CVE-2026-156442"}
    yield "affected 10.8.0 build", {
        "/catdv/api/info": json_response(catdv_info("10.8.0-28177")),
    }, both, ""
    yield "affected 10.7.9 alternate prefix", {
        "/api/info": json_response(catdv_info("10.7.9-27000")),
    }, both, ""
    yield "affected 10.8.0 boundary", {
        "/catdv/api/info": json_response(catdv_info("10.8.0-99999")),
    }, both, ""
    yield "fixed 10.8.1 build", {
        "/catdv/api/info": json_response(catdv_info("10.8.1-28463", api_version=10)),
    }, set(), ""
    yield "fixed 10.9.0", {
        "/catdv/api/info": json_response(catdv_info("10.9.0-30000", api_version=10)),
    }, set(), ""
    yield "hidden version", {
        "/catdv/api/info": json_response(catdv_info("")),
    }, set(), ""
    yield "malformed version", {
        "/catdv/api/info": json_response(catdv_info("10.8")),
    }, set(), ""
    yield "missing api markers", {
        "/catdv/api/info": json_response('{"version":"CatDV Server 10.8.0-28177"}'),
    }, set(), ""
    yield "unrelated product json", {
        "/catdv/api/info": json_response(
            '{"version":"Other Server 10.8.0","apiVersion":9,"minAPIVersion":2}'
        ),
    }, set(), ""
    yield "wrong media type", {
        "/catdv/api/info": json_response(
            catdv_info("10.8.0-28177"), content_type="text/html"
        ),
    }, set(), ""
    yield "generic catch all html", {}, set(), "", html(
        "<html><body>CatDV Server 10.8.0 apiVersion minAPIVersion</body></html>"
    )


def movable_type_fixtures():
    both = {"CVE-2026-125615", "CVE-2026-144980"}
    later = {"CVE-2026-144980"}
    for version, expected in (
        ("9.3.1", both),
        ("9.3.2", later),
        ("9.3.3", set()),
        ("9.0.11", both),
        ("9.0.12", later),
        ("9.0.13", set()),
        ("9.2.1", both),
        ("9.1.0", both),
        ("8.8.7", both),
        ("8.8.8", later),
        ("8.8.9", set()),
        ("8.4.0", both),
        ("5.1.0", both),
        ("4.0.0", {"CVE-2026-125615"}),
        ("3.3.0", {"CVE-2026-125615"}),
        ("3.2.0", set()),
    ):
        yield f"html {version}", {
            "/": html(mt_page(version)),
        }, expected, ""

    for version, expected in (
        ("2.19", both),
        ("2.20", later),
        ("2.21", set()),
        ("9.3.1", both),
        ("9.3.2", later),
        ("9.3.3", set()),
    ):
        yield f"premium html {version}", {
            "/": html(mt_page(version, product="Movable Type Premium")),
        }, expected, ""

    for version, expected in (
        ("3.3", {"CVE-2026-125615"}),
        ("3.2", set()),
        ("4.0", {"CVE-2026-125615"}),
        ("4.261", {"CVE-2026-125615"}),
        ("5.01", {"CVE-2026-125615"}),
        ("5.1", both),
        ("5.2", both),
        ("5.14", both),
        ("6.1", both),
        ("7.1", both),
    ):
        yield f"old two-part {version}", {
            "/": html(mt_page(version, product="Movable Type Pro")),
        }, expected, ""

    yield "old two-part feed 6.1", {
        "/atom.xml": atom(mt_feed("6.1", product="Movable Type Pro")),
    }, both, ""
    yield "advanced html 9.3.1", {
        "/": html(mt_page("9.3.1", product="Movable Type Advanced")),
    }, both, ""
    yield "pro html 6.1.1", {
        "/": html(mt_page("6.1.1", product="Movable Type Pro")),
    }, both, ""
    yield "pro html fixed 9.3.3", {
        "/": html(mt_page("9.3.3", product="Movable Type Pro")),
    }, set(), ""
    yield "commercial html 8.8.7", {
        "/": html(mt_page("8.8.7", product="Movable Type Commercial")),
    }, both, ""
    yield "reversed meta attributes", {
        "/": html(mt_page("8.8.7", reversed_attrs=True)),
    }, both, ""
    yield "localized page", {
        "/": html(mt_page("9.0.11", extra="ブログ 日本語")),
    }, both, ""
    yield "release suffix", {
        "/": html(mt_page("9.3.1-ja")),
    }, both, ""
    yield "atom feed only", {
        "/": html("<html><head><title>Blog</title></head><body>No meta</body></html>"),
        "/atom.xml": atom(mt_feed("9.3.1")),
    }, both, ""
    yield "fixed atom feed only", {
        "/": html("<html><head><title>Blog</title></head><body>No meta</body></html>"),
        "/atom.xml": atom(mt_feed("9.3.3")),
    }, set(), ""
    yield "hidden generator version", {
        "/": html('<meta name="generator" content="Movable Type" />'),
    }, set(), ""
    yield "malformed generator version", {
        "/": html(mt_page("9.3")),
    }, set(), ""
    yield "unrelated generator", {
        "/": html('<meta name="generator" content="WordPress 6.8.1" />'),
    }, set(), ""
    yield "generic catch all page", {}, set(), "", html(
        "<html><body>Movable Type 9.3.1 atom.xml</body></html>"
    )


class DetectorTests(unittest.TestCase):
    def run_detectors(self, fixtures, templates, expected_requests):
        with ExitStack() as stack:
            targets, expected, names, servers = [], {}, {}, []
            for fixture in fixtures:
                name, responses, detection_set, target_path, *fallback = fixture
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                stack.callback(server.server_close)
                server.responses = responses
                server.requests = []
                server.server_path = target_path
                server.fallback = fallback[0] if fallback else (404, "text/plain", "not found")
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
            for template in templates.values():
                command.extend(("-t", str(template)))
            result = subprocess.run(
                command, check=True, capture_output=True, text=True, timeout=180,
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
            for server in servers:
                self.assertEqual(len(server.requests), expected_requests)
                for request_line, headers in server.requests:
                    self.assertTrue(request_line.startswith("GET "))
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{name}: {value}" for name, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)

    def test_catdv_boundaries_product_proof_and_request_safety(self):
        self.run_detectors(catdv_fixtures(), CATDV, 4)

    def test_movable_type_boundaries_product_proof_and_request_safety(self):
        self.run_detectors(movable_type_fixtures(), MOVABLE_TYPE, 4)


if __name__ == "__main__":
    unittest.main()
