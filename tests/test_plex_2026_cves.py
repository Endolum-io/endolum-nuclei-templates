"""Exercise the safe Plex Media Server 2026 version detectors on loopback."""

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
CVES = (
    "CVE-2026-96652",
    "CVE-2026-96654",
    "CVE-2026-96655",
    "CVE-2026-96656",
)
TEMPLATES = {cve: ROOT / "cves" / "auto" / f"{cve}.yaml" for cve in CVES}
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
MACHINE_ID = "0123456789abcdef0123456789abcdef01234567"


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
        status, content_type, body = self.server.responses.get(self.path, self.server.fallback)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_args):
        pass


def identity(version, *, claimed="1", machine=MACHINE_ID, reorder=False):
    if reorder:
        attributes = f'version="{version}" machineIdentifier="{machine}" claimed="{claimed}" size="0"'
    else:
        attributes = f'size="0" claimed="{claimed}" machineIdentifier="{machine}" version="{version}"'
    return f'<?xml version="1.0" encoding="UTF-8"?><MediaContainer {attributes}></MediaContainer>'


def fixtures():
    all_cves = set(CVES)
    for name, version, detections in (
        ("old affected", "1.42.1.10060-4e8b05daf", all_cves),
        ("last affected", "1.43.3.10860-aaaaaaaaa", all_cves),
        ("first fixed", "1.43.3.10861-bbbbbbbbb", set()),
        ("later fixed", "1.43.5.11029-6bf8af3f0", set()),
    ):
        yield name, {"/identity": (200, "application/xml", identity(version))}, detections, ""

    yield "root from target path", {
        "/identity": (200, "text/xml", identity("1.43.3.10860-aaaaaaaaa", reorder=True)),
    }, all_cves, "/web"
    yield "unclaimed affected", {
        "/identity": (200, "application/xml", identity("1.43.2.99999-aaaaaaaaa", claimed="0")),
    }, all_cves, ""
    yield "wrong product", {
        "/identity": (200, "application/xml", '<Server claimed="1" machineIdentifier="' + MACHINE_ID + '" version="1.43.2.1"/>'),
    }, set(), ""
    yield "invalid machine identifier", {
        "/identity": (200, "application/xml", identity("1.43.2.1-aaaaaaaaa", machine="short")),
    }, set(), ""
    yield "missing version", {
        "/identity": (200, "application/xml", f'<MediaContainer size="0" claimed="1" machineIdentifier="{MACHINE_ID}"/>'),
    }, set(), ""
    yield "malformed version", {
        "/identity": (200, "application/xml", identity("current")),
    }, set(), ""
    yield "wrong content type", {
        "/identity": (200, "text/html", identity("1.43.2.1-aaaaaaaaa")),
    }, set(), ""
    yield "generic catch all", {}, set(), "", (
        200,
        "text/html",
        f'<html>MediaContainer claimed="1" machineIdentifier="{MACHINE_ID}" version="1.43.2.1"</html>',
    )


class DetectorTests(unittest.TestCase):
    def test_boundaries_product_routes_and_headers(self):
        with ExitStack() as stack:
            targets, expected, names, servers = [], {}, {}, []
            for fixture in fixtures():
                name, responses, detections, target_path, *fallback = fixture
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                servers.append(server)
                stack.callback(server.server_close)
                server.responses = responses
                server.requests = []
                server.fallback = fallback[0] if fallback else (404, "text/plain", "not found")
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
            versions = {port: set() for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                port = urlsplit(finding["url"]).port
                actual[port].add(finding["template-id"])
                extracted = finding.get("extracted-results") or []
                if extracted:
                    versions[port].add(extracted[0])

            for port, detections in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], detections)
                    if detections:
                        self.assertEqual(len(versions[port]), 1)

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertEqual(len(server.requests), 1)
                for request_line, headers in server.requests:
                    self.assertEqual(request_line.split()[1], "/identity")
                    raw_request = request_line + "\r\n" + "\r\n".join(
                        f"{name}: {value}" for name, value in headers
                    )
                    self.assertFalse(any(token in raw_request.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
