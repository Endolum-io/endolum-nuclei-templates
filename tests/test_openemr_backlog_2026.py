"""Exercise the additional OpenEMR backlog detectors on loopback HTTP."""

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
TEMPLATES = {
    cve: TEMPLATE_DIR / f"{cve}.yaml"
    for cve in (
        "CVE-2026-124445",
        "CVE-2026-124463",
        "CVE-2026-124469",
        "CVE-2026-124490",
        "CVE-2026-126473",
    )
}
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
PATHS = {"/apis/default/api/version": 5, "/apis/default/fhir/metadata": 5}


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


def openemr_version_body(major, minor, patch):
    return {
        "v_major": major,
        "v_minor": minor,
        "v_patch": patch,
        "v_realpatch": 0,
        "v_tag": "",
        "v_database": 541,
        "v_acl": 13,
    }


def openemr_metadata_body(*, product="OpenEMR FHIR API"):
    return json.dumps(
        {
            "resourceType": "CapabilityStatement",
            "status": "active",
            "implementation": {
                "url": "http://127.0.0.1/apis/default/fhir",
                "description": product,
            },
            "software": {"name": "OpenEMR"},
            "fhirVersion": "4.0.1",
        },
        separators=(",", ":"),
    )


def json_response(body, status=200):
    return status, "application/json", body, {}


def openemr_responses(version, *, metadata=None):
    major, minor, patch = (int(part) for part in version.split("."))
    return {
        "/apis/default/api/version": json_response(
            json.dumps(openemr_version_body(major, minor, patch), separators=(",", ":"))
        ),
        "/apis/default/fhir/metadata": metadata
        if metadata is not None
        else (200, "application/json", openemr_metadata_body(), {}),
    }


def detections(*cves):
    return set(cves)


def fixtures():
    older = detections(
        "CVE-2026-124463",
        "CVE-2026-124469",
        "CVE-2026-124490",
        "CVE-2026-126473",
    )
    all_five = older | {"CVE-2026-124445"}
    late = detections("CVE-2026-124445", "CVE-2026-126473")

    for version, expected in (
        ("7.0.0", older),
        ("7.0.1", all_five),
        ("8.2.0", all_five),
        ("8.3.0", late),
        ("8.3.9", late),
        ("8.4.0", set()),
        ("8.4.1", set()),
    ):
        yield version, openemr_responses(version), expected

    yield "wrong product metadata", openemr_responses(
        "8.2.0",
        metadata=(200, "application/json", openemr_metadata_body(product="Other"), {}),
    ), set()
    yield "missing version fields", {
        "/apis/default/api/version": json_response('{"v_major":8,"v_minor":2}'),
        "/apis/default/fhir/metadata": (200, "application/json", openemr_metadata_body(), {}),
    }, set()
    malformed = openemr_responses("8.2.0")
    malformed["/apis/default/api/version"] = json_response(
        '{"v_major":8,"v_minor":2,"v_patch":"x","v_realpatch":0,"v_tag":"","v_database":541,"v_acl":13}'
    )
    yield "malformed patch", malformed, set()
    wrong_type = openemr_responses("8.2.0")
    wrong_type["/apis/default/api/version"] = (
        200,
        "text/html",
        json.dumps(openemr_version_body(8, 2, 0)),
        {},
    )
    yield "wrong media type", wrong_type, set()
    yield "generic catchall", {}, set(), (
        200,
        "text/html",
        "<html><title>Not OpenEMR</title></html>",
        {},
    )


class DetectorTests(unittest.TestCase):
    def test_openemr_backlog_boundaries_and_request_safety(self):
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
            for template in TEMPLATES.values():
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
                self.assertNotIn(template_id, actual[port], names[port])
                actual[port].add(template_id)
                self.assertTrue(finding.get("extracted-results"), names[port])

            for port, detection_set in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], detection_set)

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertEqual(len(server.requests), 10, names[server.server_port])
                request_paths = [
                    request_line.split()[1] for request_line, _ in server.requests
                ]
                for path, count in PATHS.items():
                    self.assertEqual(
                        request_paths.count(path), count, (names[server.server_port], path)
                    )
                for request_line, headers in server.requests:
                    self.assertTrue(request_line.startswith("GET "), request_line)
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{name}: {value}" for name, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
