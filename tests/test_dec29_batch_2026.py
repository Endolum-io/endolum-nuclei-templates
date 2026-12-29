"""Exercise the Movable Type, User Registration and Tunarr detectors on loopback HTTP."""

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
MOVABLE_TYPE = TEMPLATE_DIR / "CVE-2026-139968.yaml"
USER_REGISTRATION = TEMPLATE_DIR / "CVE-2026-11964.yaml"
TUNARR = TEMPLATE_DIR / "CVE-2026-161355.yaml"
OPENCLOUD = TEMPLATE_DIR / "CVE-2026-150156.yaml"
NPMPLUS = TEMPLATE_DIR / "CVE-2026-102738.yaml"
PHPNUXBILL = TEMPLATE_DIR / "CVE-2026-108107.yaml"
SOGO = TEMPLATE_DIR / "CVE-2026-160954.yaml"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
FORBIDDEN = ("codex", "openai", "endolum", "customer")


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


def mt_fixtures():
    path = "/"
    hit = True
    for version in ("9.3.2", "9.3.1", "9.0.12", "8.8.8", "9.1.0", "9.2.1", "8.4.0", "5.1.0"):
        yield f"affected html {version}", {
            path: resp(mt_page(version), "text/html; charset=utf-8"),
        }, hit
    for version, product in (("2.20", "Movable Type Premium"), ("2.21", "Movable Type Premium")):
        yield f"premium {version}", {
            path: resp(mt_page(version, product=product), "text/html; charset=utf-8"),
        }, version == "2.20"
    for version in ("9.3.3", "9.0.13", "8.8.9", "9.4.0", "4.0.0", "3.3.0"):
        yield f"fixed or below lower bound {version}", {
            path: resp(mt_page(version), "text/html; charset=utf-8"),
        }, False
    for version in ("6.1", "5.01"):
        yield f"historical two part {version}", {
            path: resp(mt_page(version, product="Movable Type Pro"), "text/html; charset=utf-8"),
        }, version == "6.1"
    yield "advanced html 9.3.2", {
        path: resp(mt_page("9.3.2", product="Movable Type Advanced"), "text/html; charset=utf-8"),
    }, hit
    yield "reversed meta attributes", {
        path: resp(mt_page("8.8.8", reversed_attrs=True), "text/html; charset=utf-8"),
    }, hit
    yield "localized page", {
        path: resp(mt_page("9.0.12", extra="ブログ 日本語"), "text/html; charset=utf-8"),
    }, hit
    yield "atom feed only", {
        path: resp("<html><head><title>Blog</title></head><body>No meta</body></html>", "text/html; charset=utf-8"),
        "/atom.xml": resp(mt_feed("9.3.2"), "application/atom+xml; charset=utf-8"),
    }, hit
    yield "fixed atom feed only", {
        path: resp("<html><head><title>Blog</title></head><body>No meta</body></html>", "text/html; charset=utf-8"),
        "/atom.xml": resp(mt_feed("9.3.3"), "application/atom+xml; charset=utf-8"),
    }, False
    yield "hidden generator version", {
        path: resp('<meta name="generator" content="Movable Type" />', "text/html; charset=utf-8"),
    }, False
    yield "malformed generator version", {
        path: resp(mt_page("9.3"), "text/html; charset=utf-8"),
    }, False
    yield "unrelated generator", {
        path: resp('<meta name="generator" content="WordPress 6.8.1" />', "text/html; charset=utf-8"),
    }, False
    yield "generic catch all", {}, False


def user_registration_body(
    version,
    marker="User Registration & Membership",
    contributors="WPEverest",
):
    return (
        f"=== {marker} - Free & Paid Memberships ===\n"
        f"Contributors: {contributors}\n"
        f"Stable tag: {version}\n"
        "== Changelog ==\n"
        f"= {version} =\n* Change.\n"
    )


def user_registration_fixtures():
    path = "/wp-content/plugins/user-registration/readme.txt"
    for version in ("5.2.1", "5.2.0", "5.1.0", "4.0.0"):
        yield f"affected {version}", {
            path: resp(user_registration_body(version), "text/plain; charset=utf-8"),
        }, True
    yield "affected older plugin title", {
        path: resp(
            user_registration_body(
                "2.0.0",
                marker="User Registration - Custom Registration Form, Login And User Profile For WordPress",
            ),
            "text/plain; charset=utf-8",
        ),
    }, True
    yield "affected bold stable tag", {
        path: resp(user_registration_body("**5.2.1**"), "text/plain; charset=utf-8"),
    }, True
    for version in ("5.2.2", "5.2.3", "6.0.0"):
        yield f"fixed {version}", {
            path: resp(user_registration_body(version), "text/plain; charset=utf-8"),
        }, False
    yield "malformed version", {
        path: resp(user_registration_body("trunk"), "text/plain; charset=utf-8"),
    }, False
    yield "wrong product marker", {
        path: resp(user_registration_body("5.2.1", "Other Registration Plugin"), "text/plain; charset=utf-8"),
    }, False
    yield "wrong contributor", {
        path: resp(user_registration_body("5.2.1", contributors="Other Author"), "text/plain; charset=utf-8"),
    }, False
    yield "wrong media type", {
        path: resp(user_registration_body("5.2.1"), "text/html; charset=utf-8"),
    }, False
    yield "wrong status", {
        path: resp(user_registration_body("5.2.1"), "text/plain; charset=utf-8", 404),
    }, False
    yield "redirect", {
        path: resp(user_registration_body("5.2.1"), "text/plain; charset=utf-8", 302, {"Location": "https://example.invalid/"}),
    }, False
    yield "catch all", {}, False, resp(user_registration_body("5.2.1"), "text/html; charset=utf-8")


def tunarr_body(version, **extra):
    payload = {"tunarr": version, "ffmpeg": "8.1.2-2+b3", "etvNext": "0.2.11+linux-x64"}
    payload.update(extra)
    return json.dumps(payload)


def tunarr_fixtures():
    path = "/api/version"
    for version in ("2026.12.0", "2026.11.30", "2025.1.0", "1.0.0", "v2026.12.0"):
        yield f"affected {version}", {
            path: resp(tunarr_body(version), "application/json; charset=utf-8"),
        }, True
    for version in ("2026.12.1", "2027.1.0"):
        yield f"fixed {version}", {
            path: resp(tunarr_body(version), "application/json; charset=utf-8"),
        }, False
    yield "malformed version", {
        path: resp(tunarr_body("2026.12"), "application/json; charset=utf-8"),
    }, False
    yield "missing tunarr marker", {
        path: resp(json.dumps({"ffmpeg": "8.1.2", "etvNext": "0.2.11"}), "application/json; charset=utf-8"),
    }, False
    yield "other product", {
        path: resp(json.dumps({"server": "2026.12.0", "ffmpeg": "8.1.2", "etvNext": "0.2.11"}), "application/json; charset=utf-8"),
    }, False
    yield "basic auth required", {
        path: resp("Authentication required", "text/plain; charset=utf-8", 401, {"WWW-Authenticate": 'Basic realm="Tunarr"'}),
    }, False
    yield "wrong media type", {
        path: resp(tunarr_body("2026.12.0"), "text/html; charset=utf-8"),
    }, False
    yield "wrong status", {
        path: resp(tunarr_body("2026.12.0"), "application/json; charset=utf-8", 404),
    }, False
    yield "redirect", {
        path: resp(tunarr_body("2026.12.0"), "application/json; charset=utf-8", 302, {"Location": "https://example.invalid/"}),
    }, False
    yield "catch all", {}, False, resp(tunarr_body("2026.12.0"), "text/html; charset=utf-8")


def opencloud_body(theme="https://localhost:9200/themes/opencloud/theme.json"):
    return json.dumps(
        {
            "server": "https://localhost:9200/",
            "theme": theme,
            "openIdConnect": {
                "metadata_url": "https://localhost:9200/.well-known/openid-configuration",
                "authority": "https://localhost:9200",
                "client_id": "web",
                "response_type": "code",
                "scope": "openid profile email",
            },
            "apps": ["files", "search", "text-editor"],
            "options": {"tokenStorageLocal": True},
        }
    )


def opencloud_fixtures():
    path = "/config.json"
    for version in ("5.0.0", "7.2.6", "7.3.0", "7.5.0", "8.1.0", "9.0.0", "9.1.0", "9.1.1", "9.2.0"):
        yield f"affected {version}", {
            path: resp(
                opencloud_body(),
                "application/json",
                200,
                {"X-WEB-VERSION": version},
            ),
        }, True
    for version in ("4.0.11", "7.2.7", "7.2.8", "9.1.2", "9.1.3", "9.3.0", "9.3.1", "10.0.0"):
        yield f"fixed or below lower bound {version}", {
            path: resp(
                opencloud_body(),
                "application/json",
                200,
                {"X-WEB-VERSION": version},
            ),
        }, False
    yield "malformed header version", {
        path: resp(opencloud_body(), "application/json", 200, {"X-WEB-VERSION": "9.1"}),
    }, False
    yield "missing header", {
        path: resp(opencloud_body(), "application/json"),
    }, False
    yield "other product theme", {
        path: resp(
            opencloud_body("https://localhost:9200/themes/owncloud/theme.json"),
            "application/json",
            200,
            {"X-WEB-VERSION": "9.1.1"},
        ),
    }, False
    yield "missing openid marker", {
        path: resp(
            json.dumps({"theme": "https://localhost:9200/themes/opencloud/theme.json"}),
            "application/json",
            200,
            {"X-WEB-VERSION": "9.1.1"},
        ),
    }, False
    yield "wrong media type", {
        path: resp(opencloud_body(), "text/html", 200, {"X-WEB-VERSION": "9.1.1"}),
    }, False
    yield "wrong status", {
        path: resp(opencloud_body(), "application/json", 404, {"X-WEB-VERSION": "9.1.1"}),
    }, False
    yield "redirect", {
        path: resp(opencloud_body(), "application/json", 302, {"X-WEB-VERSION": "9.1.1", "Location": "https://example.invalid/"}),
    }, False
    yield "catch all", {}, False, resp(opencloud_body(), "text/html", 200, {"X-WEB-VERSION": "9.1.1"})


def npmplus_body(version):
    return json.dumps(
        {
            "status": "OK",
            "setup": True,
            "version": version,
            "password": True,
            "oidc": False,
        },
        indent=2,
    )


def npmplus_fixtures():
    path = "/api"
    for version in (
        "2025-12-29-b1-abc1234-2.13.5",
        "2026-06-17-b1-abc1234-2.14.0",
        "2026-07-22-r1-abc1234-2.15.0",
        "2026-07-23-b1-abc1234-2.15.1",
    ):
        yield f"affected {version}", {
            path: resp(npmplus_body(version), "application/json; charset=utf-8"),
        }, True
    for version in (
        "2025-12-28-b1-abc1234-2.13.4",
        "2026-07-23-r1-abcdef0-2.15.1",
        "2026-12-19-r1-abc1234-2.16.0",
        "2027-01-02-r1-abc1234-2.16.1",
        "0.0.0",
    ):
        yield f"fixed or below lower bound {version}", {
            path: resp(npmplus_body(version), "application/json; charset=utf-8"),
        }, False
    yield "malformed version", {
        path: resp(npmplus_body("2026-07-23-r1-foo"), "application/json; charset=utf-8"),
    }, False
    yield "other product json", {
        path: resp(json.dumps({"status": "OK", "setup": True, "version": "2026-07-23-r1-abc1234-2.15.1"}), "application/json; charset=utf-8"),
    }, False
    yield "wrong media type", {
        path: resp(npmplus_body("2026-06-17-b1-abc1234-2.14.0"), "text/html; charset=utf-8"),
    }, False
    yield "wrong status", {
        path: resp(npmplus_body("2026-06-17-b1-abc1234-2.14.0"), "application/json; charset=utf-8", 404),
    }, False
    yield "redirect", {
        path: resp(npmplus_body("2026-06-17-b1-abc1234-2.14.0"), "application/json; charset=utf-8", 302, {"Location": "https://example.invalid/"}),
    }, False
    yield "catch all", {}, False, resp(npmplus_body("2026-06-17-b1-abc1234-2.14.0"), "text/html; charset=utf-8")


def phpnuxbill_script():
    return (
        "// radio checked - hotspot plan\n"
        "$(document).ready(function () {\n"
        "  $('#Time_Limit').change(function () { $('#Data_Limit').hide(); });\n"
        "});\n"
    )


def phpnuxbill_fixtures():
    vpath, spath = "/version.json", "/ui/ui/scripts/custom.js"
    script = resp(phpnuxbill_script(), "application/javascript; charset=utf-8")
    for version in ("2024.9.13", "2025.3.10", "2025.3.13", "2025.3.20"):
        yield f"affected {version}", {
            vpath: resp(json.dumps({"version": version}), "application/json; charset=utf-8"),
            spath: script,
        }, True
    for version in ("2025.10.25", "2027.1.1.1"):
        yield f"fixed {version}", {
            vpath: resp(json.dumps({"version": version}), "application/json; charset=utf-8"),
            spath: script,
        }, False
    yield "malformed version", {
        vpath: resp(json.dumps({"version": "2025.3.x"}), "application/json; charset=utf-8"),
        spath: script,
    }, False
    yield "wrong media type", {
        vpath: resp(json.dumps({"version": "2025.3.13"}), "text/html; charset=utf-8"),
        spath: script,
    }, False
    yield "wrong status", {
        vpath: resp(json.dumps({"version": "2025.3.13"}), "application/json; charset=utf-8", 404),
        spath: script,
    }, False
    yield "missing product script", {
        vpath: resp(json.dumps({"version": "2025.3.13"}), "application/json; charset=utf-8"),
        spath: resp("// generic script\n", "application/javascript; charset=utf-8"),
    }, False
    yield "wrong product script marker", {
        vpath: resp(json.dumps({"version": "2025.3.13"}), "application/json; charset=utf-8"),
        spath: resp("// Other Billing product\n", "application/javascript; charset=utf-8"),
    }, False
    yield "redirect version json", {
        vpath: resp(json.dumps({"version": "2025.3.13"}), "application/json; charset=utf-8", 302, {"Location": "https://example.invalid/"}),
        spath: script,
    }, False
    yield "catch all", {}, False, resp(json.dumps({"version": "2025.3.13"}), "text/html; charset=utf-8")


def sogo_body(version, *, product="SOGo Web Interface", about=True, legacy=False, extra=""):
    if about and legacy:
        about_box = (
            '<div id="aboutBox" style="display:none;"><div>'
            '<p class="logo"><img alt="SOGo" src="sogo-logo.png"/></p>'
            f'<p>Version {version} <span class="buildDate">(2026-12-08 10:00:00 +0000)</span></p>'
            '<p><a href="http://www.sogo.nu/" target="_new">www.sogo.nu</a></p>'
            "</div></div>"
        )
    elif about:
        about_box = (
            '<script type="text/ng-template" id="aboutBox.html">'
            "<md-dialog><md-dialog-content>"
            '<p><a href="http://sogo.nu/" target="_new">sogo.nu</a></p>'
            f"<p>Version {version} (2026-12-08 10:00:00 +0000)</p>"
            f"</md-dialog-content></md-dialog></script>"
        )
    else:
        about_box = ""
    return (
        f'<!DOCTYPE html><html><head><meta name="description" content="{product}">'
        '<meta name="build" content="2026-12-08"></head>'
        f"<body>{about_box}<div>{extra}</div></body></html>"
    )


def sogo_fixtures():
    path = "/SOGo/"
    for version in ("2.0.0", "2.4.0"):
        yield f"affected legacy {version}", {
            path: resp(sogo_body(version, legacy=True), "text/html; charset=utf-8"),
        }, True
    for version in ("3.2.10", "5.12.12"):
        yield f"affected {version}", {
            path: resp(sogo_body(version), "text/html; charset=utf-8"),
        }, True
    yield "affected localized page", {
        path: resp(sogo_body("5.12.12", extra="localized"), "text/html; charset=utf-8"),
    }, True
    for version in ("1.9.9", "5.12.13", "5.12.14", "6.0.0"):
        yield f"fixed or below lower bound {version}", {
            path: resp(sogo_body(version), "text/html; charset=utf-8"),
        }, False
    yield "malformed version", {
        path: resp(sogo_body("5.12"), "text/html; charset=utf-8"),
    }, False
    yield "missing about box", {
        path: resp(sogo_body("5.12.12", about=False), "text/html; charset=utf-8"),
    }, False
    yield "wrong product marker", {
        path: resp(sogo_body("5.12.12", product="Other Web Interface"), "text/html; charset=utf-8"),
    }, False
    yield "wrong media type", {
        path: resp(sogo_body("5.12.12"), "application/json; charset=utf-8"),
    }, False
    yield "wrong status", {
        path: resp(sogo_body("5.12.12"), "text/html; charset=utf-8", 404),
    }, False
    yield "redirect", {
        path: resp(sogo_body("5.12.12"), "text/html; charset=utf-8", 302, {"Location": "https://example.invalid/"}),
    }, False
    yield "catch all", {}, False, resp(
        "<html><body>SOGo Web Interface aboutBox.html sogo.nu Version 5.12.12</body></html>",
        "text/html; charset=utf-8",
    )


def run_fixtures(test, fixtures, template, expected_requests, expected_paths):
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
            test.assertEqual(len(server.requests), expected_requests)
            paths = [line.split()[1] for line, _ in server.requests]
            for path in expected_paths:
                test.assertEqual(paths.count(path), expected_requests // len(expected_paths))
            for request_line, headers in server.requests:
                test.assertTrue(request_line.startswith("GET "), request_line)
                raw = request_line + "\r\n" + "\r\n".join(
                    f"{name}: {value}" for name, value in headers
                )
                test.assertFalse(any(token in raw.lower() for token in FORBIDDEN))
                for header, value in headers:
                    test.assertNotIn(header.lower(), ("authorization", "cookie"))
                    if header.lower() == "user-agent":
                        test.assertEqual(value, USER_AGENT)


class DetectorTests(unittest.TestCase):
    def test_movable_type_detector(self):
        run_fixtures(self, mt_fixtures(), MOVABLE_TYPE, 2, ["/", "/atom.xml"])

    def test_user_registration_detector(self):
        run_fixtures(
            self,
            user_registration_fixtures(),
            USER_REGISTRATION,
            1,
            ["/wp-content/plugins/user-registration/readme.txt"],
        )

    def test_tunarr_detector(self):
        run_fixtures(self, tunarr_fixtures(), TUNARR, 1, ["/api/version"])

    def test_opencloud_detector(self):
        run_fixtures(self, opencloud_fixtures(), OPENCLOUD, 1, ["/config.json"])

    def test_npmplus_detector(self):
        run_fixtures(self, npmplus_fixtures(), NPMPLUS, 1, ["/api"])

    def test_phpnuxbill_detector(self):
        run_fixtures(self, phpnuxbill_fixtures(), PHPNUXBILL, 2, ["/version.json", "/ui/ui/scripts/custom.js"])

    def test_sogo_detector(self):
        run_fixtures(self, sogo_fixtures(), SOGO, 1, ["/SOGo/"])


if __name__ == "__main__":
    unittest.main()
