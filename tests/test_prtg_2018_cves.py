"""Exercise the safe PRTG 2018 CVE detectors on loopback HTTP."""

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
TEMPLATES = {
    "CVE-2018-9276": ROOT / "cves" / "auto" / "CVE-2018-9276.yaml",
    "CVE-2018-19410": ROOT / "cves" / "auto" / "CVE-2018-19410.yaml",
}
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
        response = self.server.responses.get(self.path, self.server.fallback)
        status, content_type, server_header, body, *extra_headers = response
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Server", server_header)
        for name, value in extra_headers[0] if extra_headers else ():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_args):
        pass

    def version_string(self):
        return "fixture"


def page(marker="PRTG Network Monitor"):
    return f"<!DOCTYPE html><html><head><title>{marker}</title></head><body>{marker}</body></html>"


def prtg_response(version, *, marker="PRTG Network Monitor", content_type="text/html; charset=UTF-8"):
    return 200, content_type, f"PRTG/{version}", page(marker)


def fixtures():
    for version, detections in (
        ("18.1.37.12158", {"CVE-2018-9276", "CVE-2018-19410"}),
        ("18.2.39.1660", {"CVE-2018-9276", "CVE-2018-19410"}),
        ("18.2.39.1661", {"CVE-2018-19410"}),
        ("18.2.40.1682", {"CVE-2018-19410"}),
        ("18.2.40.1683", set()),
        ("18.2.41.1652", set()),
        ("19.1.0.1", set()),
    ):
        yield version, {"/index.htm": prtg_response(version)}, detections, "", None

    yield "target context path", {
        "/monitor/index.htm": prtg_response("18.2.39.1660")
    }, {"CVE-2018-9276", "CVE-2018-19410"}, "/monitor", None
    yield "common lowercase prefix", {
        "/prtg/index.htm": prtg_response("18.2.39.1661")
    }, {"CVE-2018-19410"}, "", None
    yield "common uppercase prefix", {
        "/PRTG/index.htm": prtg_response("18.1.37.12158")
    }, {"CVE-2018-9276", "CVE-2018-19410"}, "", None
    yield "wrong header product", {
        "/index.htm": (200, "text/html", "Apache", page())
    }, set(), "", None
    yield "wrong body product", {
        "/index.htm": (200, "text/html", "PRTG/18.1.37.12158", page("Example Monitor"))
    }, set(), "", None
    yield "missing version", {
        "/index.htm": (200, "text/html", "PRTG", page())
    }, set(), "", None
    yield "malformed version", {
        "/index.htm": (200, "text/html", "PRTG/current", page())
    }, set(), "", None
    yield "wrong media type", {
        "/index.htm": prtg_response("18.1.37.12158", content_type="text/plain")
    }, set(), "", None
    yield "header confusion", {
        "/index.htm": (*prtg_response("18.1.37.12158", content_type="application/json"), (("X-Example", "text/html"),))
    }, set(), "", None
    yield "off origin redirect", {
        "/index.htm": (302, "text/html", "PRTG/18.1.37.12158", page(), (("Location", "https://example.invalid/index.htm"),))
    }, set(), "", None
    yield "generic catch all", {}, set(), "", (200, "text/html", "Apache", page())


class DetectorTests(unittest.TestCase):
    def test_boundaries_product_routes_and_raw_requests(self):
        with ExitStack() as stack:
            targets = []
            expected = {}
            names = {}
            servers = []
            for name, responses, detections, target_path, fallback in fixtures():
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                stack.callback(server.server_close)
                server.responses = responses
                server.fallback = fallback or (404, "text/plain", "fixture", "not found")
                server.requests = []
                servers.append(server)
                Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
                stack.callback(server.shutdown)
                targets.append(f"http://127.0.0.1:{server.server_port}{target_path}")
                expected[server.server_port] = detections
                names[server.server_port] = name

            temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            hosts = temp / "hosts"
            hosts.write_text("\n".join(targets) + "\n")
            command = [
                os.environ.get("NUCLEI_BINARY", "nuclei"), "-duc", "-ni", "-jsonl", "-silent",
                "-no-stdin", "-timeout", "3", "-retries", "0", "-H", f"User-Agent: {USER_AGENT}",
                "-l", str(hosts),
            ]
            for template in TEMPLATES.values():
                command.extend(["-t", str(template)])
            result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=120)
            actual = {port: set() for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                actual[urlsplit(finding["url"]).port].add(finding["template-id"])

            for port, detections in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], detections)

            forbidden = ("codex", "openai", "endolum", "customer")
            allowed_paths = {"/index.htm", "/monitor/index.htm", "/prtg/index.htm", "/PRTG/index.htm"}
            for server in servers:
                self.assertGreaterEqual(len(server.requests), 1)
                self.assertLessEqual(len(server.requests), 6)
                for request_line, headers in server.requests:
                    self.assertTrue(request_line.startswith("GET "))
                    self.assertIn(request_line.split()[1], allowed_paths)
                    raw = request_line + "\r\n" + "\r\n".join(f"{name}: {value}" for name, value in headers)
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
