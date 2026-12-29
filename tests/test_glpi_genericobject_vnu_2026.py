"""Exercise the GLPI, GenericObject and Nu Html Checker detectors on loopback."""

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
GLPI = TEMPLATE_DIR / "CVE-2020-15175.yaml"
GENERICOBJECT = TEMPLATE_DIR / "CVE-2026-52728.yaml"
VNU = TEMPLATE_DIR / "CVE-2026-161211.yaml"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
FORBIDDEN = ("codex", "openai", "endolum", "customer")
VNU_REQUEST_BODY = (
    '<!DOCTYPE html><html lang="en"><head><title>x</title></head>'
    "<body><foo></foo></body></html>"
)


class Response(BaseHTTPRequestHandler):
    def handle_request(self):
        body = ""
        if self.command == "POST":
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8", "replace")
        self.server.requests.append(
            (self.command, self.path, tuple(self.headers.items()), body)
        )
        status, content_type, response_body, headers = self.server.responses.get(
            self.path,
            self.server.fallback,
        )
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(response_body.encode())

    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def log_message(self, *_args):
        pass


def resp(body, content_type="text/plain; charset=utf-8", status=200, headers=None):
    return status, content_type, body, headers or {}


def glpi_login_page(
    version,
    branch,
    *,
    title="GLPI - Authentication",
    asset_version=None,
    asset_query=True,
    login_markers=True,
):
    query_version = "" if asset_version is None else asset_version
    suffix = f"?v={query_version}" if asset_query else ""
    if branch == "94":
        assets = (
            f'<link rel="stylesheet" type="text/css" href="/lib/font-awesome/css/all.min.css{suffix}" />\n'
            f'<script type="text/javascript" src="/js/common.js{suffix}"></script>\n'
        )
    elif branch == "min":
        assets = (
            f'<link rel="stylesheet" type="text/css" href="/public/lib/base.min.css{suffix}" />\n'
            f'<script type="text/javascript" src="/public/lib/base.min.js{suffix}"></script>\n'
            f'<script type="text/javascript" src="/js/common.min.js{suffix}"></script>\n'
        )
    else:
        assets = (
            f'<link rel="stylesheet" type="text/css" href="/public/lib/base.css{suffix}" />\n'
            f'<script type="text/javascript" src="/public/lib/base.js{suffix}"></script>\n'
            f'<script type="text/javascript" src="/js/common.js{suffix}"></script>\n'
        )
    markers = ""
    if login_markers:
        markers = (
            "<div id='firstboxlogin'>\n"
            "<div id='boxlogin'>\n"
            "<form action='/front/login.php' method='post'>\n"
            "<input type='text' name='fielda' id='login_name' />\n"
            "<input type='password' name='fieldb' id='login_password' />\n"
            "</form>\n</div>\n</div>\n"
        )
    return (
        "<!DOCTYPE html>\n"
        f"<html lang=\"en\" class='loginpage'>\n<head><title>{title}</title>\n"
        f"{assets}</head>\n<body>\n{markers}<p>GLPI {version}</p>\n</body></html>"
    )


def glpi_fixtures():
    root = "/"
    for version, branch in (("9.5.1", "95"), ("9.5.0", "95"), ("9.4.6", "94"), ("9.3.0", "94")):
        yield f"affected {version}", {
            root: resp(glpi_login_page(version, branch, asset_version=version), "text/html; charset=utf-8"),
        }, True
    yield "affected localized title", {
        root: resp(
            glpi_login_page(
                "9.5.1",
                "95",
                title="GLPI - Anmeldung",
                asset_version="9.5.1",
            ),
            "text/html; charset=utf-8",
        ),
    }, True
    yield "affected fully minified core assets", {
        root: resp(
            glpi_login_page("9.5.1", "min", asset_version="9.5.1"),
            "text/html; charset=utf-8",
        ),
    }, True
    yield "affected with unrelated plugin asset", {
        root: resp(
            glpi_login_page("9.5.1", "95", asset_version="9.5.1")
            + '<link rel="stylesheet" href="/plugins/demo/demo.css?v=1.0.0" />',
            "text/html; charset=utf-8",
        ),
    }, True
    for version in ("9.5.2", "9.5.3", "9.6.0", "10.0.0", "10.1.0"):
        yield f"fixed {version}", {
            root: resp(glpi_login_page(version, "95", asset_version=version), "text/html; charset=utf-8"),
        }, False
    yield "fixed with unrelated plugin asset", {
        root: resp(
            glpi_login_page("9.5.2", "95", asset_version="9.5.2")
            + '<script src="/plugins/demo/demo.js?v=1.2.3"></script>',
            "text/html; charset=utf-8",
        ),
    }, False
    yield "fixed fully minified core assets", {
        root: resp(
            glpi_login_page("9.5.2", "min", asset_version="9.5.2"),
            "text/html; charset=utf-8",
        ),
    }, False
    yield "malformed version", {
        root: resp(glpi_login_page("9.5", "95", asset_version="9.5"), "text/html; charset=utf-8"),
    }, False
    yield "missing version query", {
        root: resp(glpi_login_page("9.5.1", "95", asset_query=False), "text/html; charset=utf-8"),
    }, False
    yield "version only in page text", {
        root: resp(glpi_login_page("9.5.1", "95", asset_query=False), "text/html; charset=utf-8"),
    }, False
    yield "wrong product markers", {
        root: resp(
            glpi_login_page("9.5.1", "95", asset_version="9.5.1", login_markers=False),
            "text/html; charset=utf-8",
        ),
    }, False
    yield "wrong media type", {
        root: resp(glpi_login_page("9.5.1", "95", asset_version="9.5.1"), "text/plain; charset=utf-8"),
    }, False
    yield "wrong status", {
        root: resp(glpi_login_page("9.5.1", "95", asset_version="9.5.1"), "text/html; charset=utf-8", 404),
    }, False
    yield "redirect", {
        root: resp(
            glpi_login_page("9.5.1", "95", asset_version="9.5.1"),
            "text/html; charset=utf-8",
            302,
            {"Location": "https://example.invalid/"},
        ),
    }, False
    yield "catch all", {}, False, resp("<html><body>Welcome</body></html>", "text/html; charset=utf-8")
    yield "common glpi prefix", {
        "/glpi/": resp(
            glpi_login_page("9.5.1", "95", asset_version="9.5.1"),
            "text/html; charset=utf-8",
        ),
    }, True


def genericobject_xml(
    version,
    *,
    key="genericobject",
    name="Generic Objects Management",
    versions=True,
):
    block = ""
    if versions:
        block = (
            "   <versions>\n"
            "      <version>\n"
            f"         <num>{version}</num>\n"
            "         <compatibility>~10.0.0</compatibility>\n"
            "      </version>\n"
            "   </versions>\n"
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<root>\n"
        f"   <name>{name}</name>\n"
        f"   <key>{key}</key>\n"
        f"{block}"
        "</root>\n"
    )


def genericobject_fixtures():
    plugins = "/plugins/genericobject/genericobject.xml"
    marketplace = "/marketplace/genericobject/genericobject.xml"
    for version in ("2.12.0", "2.12.1", "2.13.0", "2.14.0", "2.14.14"):
        yield f"affected {version}", {
            plugins: resp(genericobject_xml(version), "application/xml; charset=utf-8"),
        }, True
    for version in ("2.14.15", "2.15.0", "3.0.0"):
        yield f"fixed {version}", {
            plugins: resp(genericobject_xml(version), "application/xml; charset=utf-8"),
        }, False
    for version in ("2.11.1", "2.11.0", "2.10.0"):
        yield f"below lower bound {version}", {
            plugins: resp(genericobject_xml(version), "text/xml; charset=utf-8"),
        }, False
    yield "affected with rc top entry", {
        plugins: resp(genericobject_xml("2.12.0-rc3"), "application/xml; charset=utf-8"),
    }, False
    yield "affected marketplace path", {
        marketplace: resp(genericobject_xml("2.14.14"), "application/xml; charset=utf-8"),
    }, True
    yield "affected glpi prefix", {
        "/glpi/plugins/genericobject/genericobject.xml": resp(
            genericobject_xml("2.12.0"), "application/xml; charset=utf-8"
        ),
    }, True
    yield "malformed version", {
        plugins: resp(genericobject_xml("2.14"), "application/xml; charset=utf-8"),
    }, False
    yield "missing versions block", {
        plugins: resp(genericobject_xml("2.14.14", versions=False), "application/xml; charset=utf-8"),
    }, False
    yield "wrong key", {
        plugins: resp(genericobject_xml("2.14.14", key="otherplugin"), "application/xml; charset=utf-8"),
    }, False
    yield "wrong name", {
        plugins: resp(genericobject_xml("2.14.14", name="Other Plugin"), "application/xml; charset=utf-8"),
    }, False
    yield "wrong media type", {
        plugins: resp(genericobject_xml("2.14.14"), "text/html; charset=utf-8"),
    }, False
    yield "wrong status", {
        plugins: resp(genericobject_xml("2.14.14"), "application/xml; charset=utf-8", 404),
    }, False
    yield "redirect", {
        plugins: resp(
            genericobject_xml("2.14.14"),
            "application/xml; charset=utf-8",
            302,
            {"Location": "https://example.invalid/"},
        ),
    }, False
    yield "catch all", {}, False, resp("<html><body>Welcome</body></html>", "text/html; charset=utf-8")


def vnu_response(
    version,
    *,
    version_text=None,
    messages=None,
    extra="" ,
):
    payload = {}
    if version is not None:
        payload["version"] = version_text if version_text is not None else version
    if messages is None:
        messages = [
            {
                "type": "error",
                "lastLine": 1,
                "lastColumn": 71,
                "firstColumn": 67,
                "message": "Element \u201cfoo\u201d not allowed as child of element \u201cbody\u201d in this context.",
                "extract": "ead><body><foo></foo>",
                "hiliteStart": 10,
                "hiliteLength": 5,
            }
        ]
    payload["messages"] = messages
    text = json.dumps(payload, separators=(",", ":"))
    if extra:
        text = json.dumps(payload, indent=2)
    return text


def vnu_fixtures():
    root = "/?out=json"
    prefix = "/nu/?out=json"
    for version in ("26.12.12", "26.12.9", "25.12.2", "20.6.30"):
        yield f"affected {version}", {
            root: resp(vnu_response(version), "application/json; charset=utf-8"),
        }, True
    yield "affected with build suffix", {
        root: resp(
            vnu_response("26.12.12", version_text="26.12.12 (deadbee)"),
            "application/json; charset=utf-8",
        ),
    }, True
    yield "affected spaced json", {
        root: resp(
            vnu_response("26.12.12", extra="spaced"),
            "application/json; charset=utf-8",
        ),
    }, True
    yield "affected under nu prefix", {
        prefix: resp(vnu_response("26.12.12"), "application/json; charset=utf-8"),
    }, True
    for version in ("26.12.22", "26.12.23", "27.0.0"):
        yield f"fixed {version}", {
            root: resp(vnu_response(version), "application/json; charset=utf-8"),
        }, False
    yield "fixed with build suffix", {
        root: resp(
            vnu_response("26.12.22", version_text="26.12.22 (f695b15)"),
            "application/json; charset=utf-8",
        ),
    }, False
    yield "malformed version", {
        root: resp(vnu_response("26.12"), "application/json; charset=utf-8"),
    }, False
    yield "unversioned service", {
        root: resp(vnu_response(None, version_text="Living Validator"), "application/json; charset=utf-8"),
    }, False
    yield "missing version", {
        root: resp(vnu_response(None), "application/json; charset=utf-8"),
    }, False
    yield "invalid json", {
        root: resp('{"version":"26.12.12"', "application/json; charset=utf-8"),
    }, False
    yield "valid document response without error fields", {
        root: resp(vnu_response("26.12.12", messages=[]), "application/json; charset=utf-8"),
    }, False
    yield "other json product", {
        root: resp(
            json.dumps(
                {
                    "version": "26.12.12",
                    "messages": [{"type": "error", "line": 1, "column": 2}],
                }
            ),
            "application/json; charset=utf-8",
        ),
    }, False
    yield "wrong media type", {
        root: resp(vnu_response("26.12.12"), "text/html; charset=utf-8"),
    }, False
    yield "wrong status", {
        root: resp(vnu_response("26.12.12"), "application/json; charset=utf-8", 404),
    }, False
    yield "redirect", {
        root: resp(
            vnu_response("26.12.12"),
            "application/json; charset=utf-8",
            302,
            {"Location": "https://example.invalid/"},
        ),
    }, False
    yield "catch all", {}, False, resp("<html><body>Welcome</body></html>", "text/html; charset=utf-8")


def run_fixtures(test, fixtures, template, max_requests, allowed_paths, method, body=None):
    with ExitStack() as stack:
        targets, expected, names, servers = [], {}, {}, []
        for fixture in fixtures:
            name, responses, detect, *fallback = fixture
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
            targets.append(f"http://127.0.0.1:{server.server_port}")
            expected[server.server_port] = detect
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
            "-t", str(template),
        ]
        result = subprocess.run(
            command, check=True, capture_output=True, text=True, timeout=240,
        )
        actual = {port: False for port in expected}
        for line in result.stdout.splitlines():
            finding = json.loads(line)
            port = urlsplit(finding["url"]).port
            test.assertFalse(actual[port], names[port])
            actual[port] = True
            test.assertTrue(finding.get("extracted-results"), names[port])
        for port, should_match in expected.items():
            with test.subTest(fixture=names[port]):
                test.assertEqual(actual[port], should_match)
        for server in servers:
            test.assertGreaterEqual(len(server.requests), 1, names[server.server_port])
            test.assertLessEqual(len(server.requests), max_requests, names[server.server_port])
            for actual_method, path, headers_list, request_body in server.requests:
                test.assertEqual(actual_method, method, path)
                test.assertIn(path, allowed_paths)
                raw = (
                    f"{actual_method} {path} "
                    + "\r\n".join(f"{name}: {value}" for name, value in headers_list)
                    + "\r\n\r\n"
                    + request_body
                )
                test.assertFalse(any(token in raw.lower() for token in FORBIDDEN))
                headers = {name.lower(): value for name, value in headers_list}
                test.assertNotIn("authorization", headers)
                test.assertNotIn("cookie", headers)
                test.assertEqual(headers.get("user-agent"), USER_AGENT)
                if body is not None:
                    test.assertEqual(request_body, body)
                    test.assertIn("text/html", headers.get("content-type", ""))


class DetectorTests(unittest.TestCase):
    def test_glpi_detector(self):
        run_fixtures(self, glpi_fixtures(), GLPI, 2, ["/", "/glpi/"], "GET")

    def test_genericobject_detector(self):
        run_fixtures(
            self,
            genericobject_fixtures(),
            GENERICOBJECT,
            4,
            [
                "/plugins/genericobject/genericobject.xml",
                "/marketplace/genericobject/genericobject.xml",
                "/glpi/plugins/genericobject/genericobject.xml",
                "/glpi/marketplace/genericobject/genericobject.xml",
            ],
            "GET",
        )

    def test_vnu_detector(self):
        run_fixtures(
            self,
            vnu_fixtures(),
            VNU,
            2,
            ["/?out=json", "/nu/?out=json"],
            "POST",
            VNU_REQUEST_BODY,
        )


if __name__ == "__main__":
    unittest.main()
