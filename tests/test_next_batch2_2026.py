"""Exercise the Quay, Airflow, Atomic, Tasmota, Axis2 and SharePoint backlog detectors."""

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
        "CVE-2026-110697",
        "CVE-2026-123710",
        "CVE-2026-101031",
        "CVE-2026-68982",
        "CVE-2026-119756",
        "CVE-2026-120761",
        "CVE-2026-123753",
        "CVE-2026-109454",
        "CVE-2026-120002",
        "CVE-2026-80095",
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


def quay_body(version_number, *, registry_state=True):
    data = {
        "account_recovery_mode": False,
        "config": {},
        "features": {},
        "registry_state": "normal",
        "version_number": version_number,
    }
    if not registry_state:
        data.pop("registry_state")
    return json.dumps(data, separators=(",", ":"))


def quay_fixtures():
    both = {"CVE-2026-110697", "CVE-2026-123710"}
    for version, expected in (
        ("3.9.27", both),
        ("3.9.28", set()),
        ("3.10.0", both),
        ("3.10.28", set()),
        ("3.12.0", both),
        ("3.12.24", set()),
        ("3.13.0", set()),
        ("3.14.0", both),
        ("3.14.10", set()),
        ("3.15.0", both),
        ("3.15.9", set()),
        ("3.16.0", both),
        ("3.16.7", set()),
        ("3.17.0", both),
        ("3.17.7", set()),
        ("3.18.0", both),
        ("3.18.2", both),
        ("3.18.3", set()),
        ("3.19.0", set()),
    ):
        yield version, {
            "/config": resp(quay_body(f"Quay {version}"), "application/json")
        }, expected
    yield "v-prefixed version", {
        "/config": resp(quay_body("Quay v3.18.2"), "application/json")
    }, both
    yield "nightly version", {
        "/config": resp(quay_body("Quay v3.18.2-nightly-20261215"), "application/json")
    }, both
    yield "hosted empty version", {
        "/config": resp(quay_body(""), "application/json")
    }, set()
    yield "missing registry state", {
        "/config": resp(quay_body("Quay 3.18.2", registry_state=False), "application/json")
    }, set()
    yield "malformed version", {
        "/config": resp(quay_body("Quay 3.18"), "application/json")
    }, set()
    yield "wrong media type", {
        "/config": resp(quay_body("Quay 3.18.2"), "text/plain")
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")


def airflow_body(version, *, git_version=True):
    data = {"version": version, "git_version": "abc123"}
    if not git_version:
        data.pop("git_version")
    return json.dumps(data, separators=(",", ":"))


def airflow_fixtures():
    only_celery = {"CVE-2026-68982"}
    both = {"CVE-2026-101031", "CVE-2026-68982"}
    for label, path, version, expected in (
        ("2.11.0 v1", "/api/v1/version", "2.11.0", only_celery),
        ("3.0.4 v2", "/api/v2/version", "3.0.4", only_celery),
        ("3.0.5 v2", "/api/v2/version", "3.0.5", both),
        ("3.3.9 v2", "/api/v2/version", "3.3.9", both),
        ("3.4.0 v2", "/api/v2/version", "3.4.0", set()),
        ("3.4.1 v2", "/api/v2/version", "3.4.1", set()),
    ):
        yield label, {path: resp(airflow_body(version), "application/json")}, expected
    yield "v1 wrong media type", {
        "/api/v1/version": resp(airflow_body("2.11.0"), "text/plain")
    }, set()
    yield "v2 missing git_version", {
        "/api/v2/version": resp(airflow_body("3.0.5", git_version=False), "application/json")
    }, set()
    yield "malformed version", {
        "/api/v2/version": resp(airflow_body("3.0"), "application/json")
    }, set()
    yield "both endpoints 404", {}, set(), resp("<html><title>Other</title></html>", "text/html")


def tasmota_fixtures():
    hit = {"CVE-2026-119756"}
    for version, expected in (
        ("15.9.9", hit),
        ("16.0.0", hit),
        ("16.0.1", set()),
        ("16.1.0", set()),
    ):
        yield version, {
            "/": resp("ok", "text/html", headers={"Server": f"Tasmota/{version} (ESP8266EX)"})
        }, expected
    yield "401 status with header", {
        "/": resp("", "text/html", status=401, headers={"Server": "Tasmota/16.0.0 (ESP32)"})
    }, hit
    yield "wrong server header", {
        "/": resp("ok", "text/html", headers={"Server": "nginx/1.25.0"})
    }, set()
    yield "malformed version", {
        "/": resp("ok", "text/html", headers={"Server": "Tasmota/16.0 (ESP8266EX)"})
    }, set()
    yield "generic catchall", {}, set(), resp("ok", "text/html", headers={"Server": "nginx"})


def axis2_body(version, *, variant="hello", marker=True):
    if not marker:
        return "<response><return>Other service</return></response>"
    if variant == "hi":
        text = f"Hi - the Axis2 version is {version}"
    else:
        text = f"Hello I am Axis2 version service , My version is {version}"
    return (
        '<ns:getVersionResponse xmlns:ns="http://axisversion.sample/xsd">'
        f"<ns:return>{text}</ns:return></ns:getVersionResponse>"
    )


def axis2_fixtures():
    both = {"CVE-2026-120761", "CVE-2026-123753"}
    for version, expected in (
        ("1.3", both),
        ("1.7.9", both),
        ("1.8.2", both),
        ("2.0.0", both),
        ("2.0.1", both),
        ("2.0.2", set()),
        ("2.0.3", set()),
    ):
        yield version, {
            "/axis2/services/Version/getVersion": resp(axis2_body(version), "application/xml;charset=UTF-8")
        }, expected
    yield "hi response variant", {
        "/axis2/services/Version/getVersion": resp(axis2_body("1.8.2", variant="hi"), "application/xml")
    }, both
    yield "missing product marker", {
        "/axis2/services/Version/getVersion": resp(axis2_body("1.8.2", marker=False), "application/xml")
    }, set()
    yield "missing version", {
        "/axis2/services/Version/getVersion": resp("<ns:getVersionResponse><ns:return>Hello I am Axis2 version service</ns:return></ns:getVersionResponse>", "application/xml")
    }, set()
    yield "wrong media type", {
        "/axis2/services/Version/getVersion": resp(axis2_body("1.8.2"), "text/plain")
    }, set()
    yield "wrong status", {
        "/axis2/services/Version/getVersion": resp(axis2_body("1.8.2"), "application/xml", status=404)
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")


def sharepoint_fixtures():
    all_three = {"CVE-2026-109454", "CVE-2026-120002", "CVE-2026-80095"}
    for version, expected in (
        ("15.0.0.5128", set()),
        ("16.0.0.10417", set()),
        ("16.0.10338.12107", set()),
        ("16.0.14326.0", all_three),
        ("16.0.14326.20620", all_three),
        ("16.0.20326.20277", all_three),
        ("16.0.20326.20278", set()),
        ("16.0.20326.20279", set()),
    ):
        yield version, {
            "/": resp(
                "ok",
                "text/html",
                headers={"MicrosoftSharePointTeamServices": version},
            )
        }, expected
    yield "redirect status with header", {
        "/": resp(
            "",
            "text/html",
            status=302,
            headers={"MicrosoftSharePointTeamServices": "16.0.20326.20277"},
        )
    }, all_three
    yield "missing header", {
        "/": resp("ok", "text/html", headers={"Server": "IIS"})
    }, set()
    yield "malformed version", {
        "/": resp("ok", "text/html", headers={"MicrosoftSharePointTeamServices": "16.0.20326"})
    }, set()
    yield "generic catchall", {}, set(), resp("ok", "text/html", headers={"Server": "IIS"})


class DetectorTests(unittest.TestCase):
    def test_quay_backlog_detectors(self):
        run_group(
            self,
            {k: ALL[k] for k in ("CVE-2026-110697", "CVE-2026-123710")},
            quay_fixtures(),
            ("/config",),
        )

    def test_airflow_backlog_detectors(self):
        run_group(
            self,
            {k: ALL[k] for k in ("CVE-2026-101031", "CVE-2026-68982")},
            airflow_fixtures(),
            ("/api/v1/version", "/api/v2/version"),
        )

    def test_tasmota_backlog_detector(self):
        run_group(self, {"CVE-2026-119756": ALL["CVE-2026-119756"]}, tasmota_fixtures(), ("/",))

    def test_axis2_backlog_detectors(self):
        run_group(
            self,
            {k: ALL[k] for k in ("CVE-2026-120761", "CVE-2026-123753")},
            axis2_fixtures(),
            ("/axis2/services/Version/getVersion",),
        )

    def test_sharepoint_backlog_detectors(self):
        run_group(
            self,
            {k: ALL[k] for k in ("CVE-2026-109454", "CVE-2026-120002", "CVE-2026-80095")},
            sharepoint_fixtures(),
            ("/",),
        )


if __name__ == "__main__":
    unittest.main()
