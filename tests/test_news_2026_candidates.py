"""Exercise the safe non-KEV candidate detectors on loopback HTTP."""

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
        "CVE-2026-123270",
        "CVE-2026-123751",
        "CVE-2026-123807",
        "CVE-2026-124450",
        "CVE-2026-73969",
    )
}
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
ALL_PATHS = {
    "/version": 1,
    "/endpoints": 1,
    "/wp-content/plugins/local-sync/README.txt": 1,
    "/signalk": 1,
    "/apis/default/api/version": 1,
    "/apis/default/fhir/metadata": 1,
    "/api/v2/version": 1,
    "/": 1,
}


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


def html(body, content_type="text/html; charset=utf-8", status=200, headers=None):
    return status, content_type, body, headers or {}


def json_response(payload, status=200, headers=None):
    return status, "application/json; charset=utf-8", json.dumps(payload), headers or {}


def text(body, content_type="text/plain; charset=utf-8", status=200, headers=None):
    return status, content_type, body, headers or {}


def redpanda_endpoints(streams=True):
    endpoints = {
        "/endpoints": "Returns this map of endpoints.",
        "/metrics": "Exposes service-wide metrics in the format configured.",
        "/ping": "Ping me.",
        "/ready": "Returns 200 OK if the inputs and outputs of all running streams are connected, otherwise a 503 is returned. If there are no active streams 200 is returned.",
        "/resources/{type}/{id}": "POST: Create or replace a given resource configuration of a specified type. Types supported are `cache`, `input`, `output`, `processor` and `rate_limit`.",
        "/stats": "Exposes service-wide metrics in the format configured.",
        "/version": "Returns the service version.",
    }
    if streams:
        endpoints["/streams"] = "GET: List all streams along with their status and uptimes. POST: Post an object of stream ids to stream configs, all streams will be replaced by this new set."
        endpoints["/streams/{id}"] = "Perform CRUD operations on streams, supporting POST (Create), GET (Read), PUT (Update), PATCH (Patch update) and DELETE (Delete)."
        endpoints["/streams/{id}/stats"] = "GET a structured JSON object containing metrics for the stream."
    rendered = "{" + ",".join(
        f"{json.dumps(key)}:{json.dumps(value)}"
        for key, value in sorted(endpoints.items())
    ) + "}"
    return text(rendered)


def redpanda_responses(version, *, streams=True):
    return {
        "/version": text(f'{{"version":"{version}", "built":"2026-09-17T22:29:44Z"}}'),
        "/endpoints": redpanda_endpoints(streams),
    }


def wp_readme(version, *, header="=== WP Duplicate - WordPress Migration Plugin ==="):
    return text(
        f"{header}\n"
        "Contributors: localsync, dark-prince\n"
        "Stable tag: " + version + "\n"
        "Requires at least: 3.0.1\n"
        "License: GPLv2 or later\n"
    )


def signalk_body(version, *, server_id="signalk-server-node"):
    return json.dumps(
        {
            "endpoints": {
                "v1": {
                    "version": version,
                    "signalk-http": "http://127.0.0.1/signalk/v1/api/",
                    "signalk-ws": "ws://127.0.0.1/signalk/v1/stream",
                }
            },
            "server": {"id": server_id, "version": version},
        },
        separators=(",", ":"),
    )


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


def openemr_responses(version, *, metadata=None):
    major, minor, patch = (int(part) for part in version.split("."))
    return {
        "/apis/default/api/version": json_response(
            openemr_version_body(major, minor, patch)
        ),
        "/apis/default/fhir/metadata": (
            metadata
            if metadata is not None
            else (
                200,
                "application/json",
                openemr_metadata_body(),
                {},
            )
        ),
    }


def ansibleforms_version_body(version):
    return json.dumps(
        {
            "version": version,
            "server": {"gitSha": "dev", "dirty": False, "buildTime": None},
        },
        separators=(",", ":"),
    )


def ansibleforms_page(title="Ansible Forms"):
    return html(
        "<!DOCTYPE html><html lang=\"en\"><head>"
        f"<title>{title}</title>"
        "</head><body><div id=\"app\"></div></body></html>"
    )


def ansibleforms_responses(version, *, title="Ansible Forms"):
    return {
        "/api/v2/version": text(
            ansibleforms_version_body(version),
            content_type="application/json; charset=utf-8",
        ),
        "/": ansibleforms_page(title),
    }


def fixtures():
    redpanda = "/version"
    wp = "/wp-content/plugins/local-sync/README.txt"
    signalk = "/signalk"
    openemr_api = "/apis/default/api/version"
    ansible = "/api/v2/version"

    def only(cve):
        return {cve}

    # CVE-2026-123270 Redpanda Connect streams API
    for version, expected in (
        ("4.38.9", set()),
        ("4.39.0", only("CVE-2026-123270")),
        ("4.110.0", only("CVE-2026-123270")),
        ("4.111.0", set()),
    ):
        yield f"redpanda {version}", redpanda_responses(version), expected
    yield "redpanda 4.110 without streams api", redpanda_responses("4.110.0", streams=False), set()
    yield "redpanda 4.111 with streams advertised", redpanda_responses("4.111.0", streams=True), set()
    yield "redpanda wrong endpoints product", {
        "/version": text('{"version":"4.110.0", "built":"2026-09-17T22:29:44Z"}'),
        "/endpoints": text('{"/version":"something else","/streams":"other"}'),
    }, set()
    yield "redpanda malformed version", {
        "/version": text('{"version":"4.110", "built":"x"}'),
        "/endpoints": redpanda_endpoints(),
    }, set()
    yield "redpanda html media type", {
        "/version": html('{"version":"4.110.0", "built":"x"}'),
        "/endpoints": redpanda_endpoints(),
    }, set()

    # CVE-2026-123751 WP Duplicate plugin readme
    for version, expected in (
        ("1.0.1", only("CVE-2026-123751")),
        ("1.1.9", only("CVE-2026-123751")),
        ("1.1.10", only("CVE-2026-123751")),
        ("1.1.11", only("CVE-2026-123751")),
        ("1.1.12", set()),
        ("1.2.0", set()),
    ):
        yield f"wp duplicate {version}", {wp: wp_readme(version)}, expected
    yield "wp duplicate wrong plugin header", {
        wp: wp_readme("1.1.11", header="=== Other Plugin ===")
    }, set()
    yield "wp duplicate missing stable tag", {
        wp: text("=== WP Duplicate - WordPress Migration Plugin ===\nNo version here\n")
    }, set()
    yield "wp duplicate suffix version", {
        wp: wp_readme("1.1.11-beta")
    }, set()
    yield "wp duplicate html catchall", {
        wp: html("=== WP Duplicate - WordPress Migration Plugin === Stable tag: 1.1.11")
    }, set()

    # CVE-2026-123807 Signal K Server
    for version, expected in (
        ("1.9.9", set()),
        ("2.0.0", only("CVE-2026-123807")),
        ("2.33.0", only("CVE-2026-123807")),
        ("2.33.9", only("CVE-2026-123807")),
        ("2.34.0", set()),
        ("2.34.1", set()),
    ):
        yield f"signalk {version}", {
            signalk: text(signalk_body(version), content_type="application/json; charset=utf-8")
        }, expected
    yield "signalk other server id", {
        signalk: text(
            signalk_body("2.33.0", server_id="other-server"),
            content_type="application/json; charset=utf-8",
        )
    }, set()
    yield "signalk malformed version", {
        signalk: text(signalk_body("2.33"), content_type="application/json; charset=utf-8")
    }, set()
    yield "signalk suffix version", {
        signalk: text(signalk_body("2.33.0-rc1"), content_type="application/json; charset=utf-8")
    }, set()
    yield "signalk wrong media type", {
        signalk: text(signalk_body("2.33.0"), content_type="text/html")
    }, set()
    yield "signalk generic catchall", {}, set(), html(signalk_body("2.33.0"))

    # CVE-2026-124450 OpenEMR
    for version, expected in (
        ("8.0.0", only("CVE-2026-124450")),
        ("8.1.0", only("CVE-2026-124450")),
        ("8.2.0", only("CVE-2026-124450")),
        ("8.2.9", only("CVE-2026-124450")),
        ("8.3.0", set()),
        ("8.4.1", set()),
    ):
        yield f"openemr {version}", openemr_responses(version), expected
    yield "openemr wrong product metadata", openemr_responses(
        "8.2.0",
        metadata=(200, "application/json", openemr_metadata_body(product="Other FHIR API"), {}),
    ), set()
    yield "openemr missing version fields", {
        openemr_api: json_response({"v_major": 8, "v_minor": 2}),
        "/apis/default/fhir/metadata": (200, "application/json", openemr_metadata_body(), {}),
    }, set()
    yield "openemr malformed version", {
        openemr_api: json_response(
            {
                "v_major": 8,
                "v_minor": 2,
                "v_patch": "x",
                "v_realpatch": 0,
                "v_tag": "",
                "v_database": 541,
                "v_acl": 13,
            }
        ),
        "/apis/default/fhir/metadata": (200, "application/json", openemr_metadata_body(), {}),
    }, set()
    yield "openemr wrong media type", {
        openemr_api: html(json.dumps(openemr_version_body(8, 2, 0))),
        "/apis/default/fhir/metadata": (200, "application/json", openemr_metadata_body(), {}),
    }, set()

    # CVE-2026-73969 AnsibleForms
    for version, expected in (
        ("6.1.0", only("CVE-2026-73969")),
        ("6.2.0", only("CVE-2026-73969")),
        ("6.2.1", set()),
        ("6.3.0", set()),
    ):
        yield f"ansibleforms {version}", ansibleforms_responses(version), expected
    yield "ansibleforms 6.1.5 bare string", {
        ansible: text(
            '"6.1.5"',
            content_type="application/json; charset=utf-8",
        ),
        "/": ansibleforms_page(),
    }, only("CVE-2026-73969")
    yield "ansibleforms 6.2.1 bare string", {
        ansible: text(
            '"6.2.1"',
            content_type="application/json; charset=utf-8",
        ),
        "/": ansibleforms_page(),
    }, set()
    yield "ansibleforms wrong page title", ansibleforms_responses("6.2.0", title="Other Product"), set()
    yield "ansibleforms page title without space", ansibleforms_responses("6.2.0", title="AnsibleForms"), set()
    yield "ansibleforms suffix version", {
        ansible: text(
            ansibleforms_version_body("6.2.0-rc1"),
            content_type="application/json; charset=utf-8",
        ),
        "/": ansibleforms_page(),
    }, set()
    yield "ansibleforms wrong media type", {
        ansible: html(ansibleforms_version_body("6.2.0")),
        "/": ansibleforms_page(),
    }, set()
    yield "ansibleforms generic catchall", {}, set(), html("<title>Ansible Forms</title>")


class DetectorTests(unittest.TestCase):
    def test_boundaries_product_proof_and_request_safety(self):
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
                self.assertEqual(len(server.requests), 8, names[server.server_port])
                request_paths = [
                    request_line.split()[1] for request_line, _ in server.requests
                ]
                for path, count in ALL_PATHS.items():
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
