"""Exercise the PaperCut, SOGo and VMware vCenter detectors on loopback HTTP."""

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
PAPERCUT = {
    cve: TEMPLATE_DIR / f"{cve}.yaml"
    for cve in (
        "CVE-2026-160616",
        "CVE-2026-160618",
        "CVE-2026-160619",
        "CVE-2026-94182",
    )
}
PAPERCUT_DEC29 = {
    "CVE-2026-160616",
    "CVE-2026-160618",
    "CVE-2026-160619",
}
SOGO = TEMPLATE_DIR / "CVE-2026-162589.yaml"
VCENTER = TEMPLATE_DIR / "CVE-2026-149566.yaml"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
FORBIDDEN = ("codex", "openai", "endolum", "customer")


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.server.bodies.append(self.rfile.read(length).decode(errors="replace"))
        self._handle("POST")

    def _handle(self, method):
        self.server.requests.append(
            (method, self.requestline, tuple(self.headers.items()))
        )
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


def papercut_body(build, *, product="PaperCut MF", title="PaperCut Login for Example", localized=False):
    css = f"/css/style.css?{build}papercut-mf" if build is not None else "/css/style.css"
    page_title = f"PaperCut-Anmeldung" if localized else title
    return (
        "<!DOCTYPE html><html><head>"
        f"<title>{page_title}</title>"
        f'<meta name="description" content="{product} is a print management system. Log in to manage your print quotas."/>'
        f'<link rel="stylesheet" href="{css}"/>'
        "</head><body><h1>Log in</h1><form><input name=\"username\"/>"
        f'<img alt="PaperCut Logo" src="papercut-mf.png"/>'
        "</form></body></html>"
    )


def papercut_fixtures():
    path = "/user"
    html = "text/html; charset=utf-8"
    for build, expected, label in (
        ("70000", PAPERCUT_DEC29 | {"CVE-2026-94182"}, "old build"),
        ("76721", PAPERCUT_DEC29 | {"CVE-2026-94182"}, "24.1.11 NG build"),
        ("77044", PAPERCUT_DEC29 | {"CVE-2026-94182"}, "just below MF 26.0.7"),
        ("77045", set(PAPERCUT_DEC29), "MF 26.0.7 fixed for 94182 only"),
        ("77046", set(PAPERCUT_DEC29), "NG 26.0.7 fixed for 94182 only"),
        ("77097", set(PAPERCUT_DEC29), "MF 25.0.14 fixed for 94182 only"),
        ("77098", set(PAPERCUT_DEC29), "NG 25.0.14 fixed for 94182 only"),
        ("77253", set(PAPERCUT_DEC29), "just below MF 26.0.8"),
        ("77254", set(), "MF 26.0.8 fixed"),
        ("77256", set(), "MF 25.0.15 fixed"),
        ("77257", set(), "NG 26.0.8 fixed"),
        ("77258", set(), "NG 25.0.15 fixed"),
        ("999999", set(), "future build fixed"),
    ):
        yield f"papercut {label}", {
            path: resp(papercut_body(build), html),
        }, expected
    yield "papercut localized page", {
        path: resp(papercut_body("77000", localized=True), html),
    }, PAPERCUT_DEC29 | {"CVE-2026-94182"}
    yield "papercut ng product marker", {
        path: resp(papercut_body("77253", product="PaperCut NG"), html),
    }, set(PAPERCUT_DEC29)
    yield "papercut malformed build", {
        path: resp(papercut_body("abc"), html),
    }, set()
    yield "papercut missing build", {
        path: resp(papercut_body(None), html),
    }, set()
    yield "papercut wrong product", {
        path: resp(
            '<html><title>Other Login</title><body><p>PaperCut is mentioned here.</p>'
            '<link rel="stylesheet" href="/css/style.css?77000other-product"/></body></html>',
            html,
        ),
    }, set()
    yield "papercut wrong media type", {
        path: resp(papercut_body("77000"), "application/json; charset=utf-8"),
    }, set()
    yield "papercut wrong status", {
        path: resp(papercut_body("77000"), html, 404),
    }, set()
    yield "papercut redirect", {
        path: resp(papercut_body("77000"), html, 302, {"Location": "https://example.invalid/"}),
    }, set()
    yield "papercut catch all", {}, set(), resp(
        "<html><body>PaperCut Login generic page</body></html>", html
    )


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
    html = "text/html; charset=utf-8"
    for version in ("2.0.0", "2.4.0"):
        yield f"affected legacy {version}", {
            path: resp(sogo_body(version, legacy=True), html),
        }, True
    for version in ("3.2.10", "5.12.13", "5.12.14"):
        yield f"affected {version}", {
            path: resp(sogo_body(version), html),
        }, True
    yield "affected localized page", {
        path: resp(sogo_body("5.12.14", extra="localized"), html),
    }, True
    yield "affected old version 1.9.9", {
        path: resp(sogo_body("1.9.9"), html),
    }, True
    for version in ("5.12.15", "5.12.16", "6.0.0"):
        yield f"fixed {version}", {
            path: resp(sogo_body(version), html),
        }, False
    yield "malformed version", {
        path: resp(sogo_body("5.12"), html),
    }, False
    yield "missing about box", {
        path: resp(sogo_body("5.12.14", about=False), html),
    }, False
    yield "wrong product marker", {
        path: resp(sogo_body("5.12.14", product="Other Web Interface"), html),
    }, False
    yield "wrong media type", {
        path: resp(sogo_body("5.12.14"), "application/json; charset=utf-8"),
    }, False
    yield "wrong status", {
        path: resp(sogo_body("5.12.14"), html, 404),
    }, False
    yield "redirect", {
        path: resp(sogo_body("5.12.14"), html, 302, {"Location": "https://example.invalid/"}),
    }, False
    yield "catch all", {}, False, resp(
        "<html><body>SOGo Web Interface aboutBox.html sogo.nu Version 5.12.14</body></html>", html
    )


def vcenter_content(
    version,
    build,
    *,
    os_type="linux-x64",
    product_line="vpx",
    api_type="VirtualCenter",
    include_about=True,
):
    about = ""
    if include_about:
        about = f"""
        <about>
          <name>VMware vCenter Server</name>
          <fullName>VMware vCenter Server {version} build-{build}</fullName>
          <vendor>VMware, Inc.</vendor>
          <version>{version}</version>
          <build>{build}</build>
          <localeVersion>INTL</localeVersion>
          <localeBuild>000</localeBuild>
          <osType>{os_type}</osType>
          <productLineId>{product_line}</productLineId>
          <apiType>{api_type}</apiType>
          <apiVersion>{version}</apiVersion>
        </about>"""
    return f"""<?xml version="1.0" encoding="UTF-8"?>
    <soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
      <soapenv:Body>
        <RetrieveServiceContentResponse xmlns="urn:vim25">
          <returnval>
            <rootFolder type="Folder">group-d1</rootFolder>
            {about}
          </returnval>
        </RetrieveServiceContentResponse>
      </soapenv:Body>
    </soapenv:Envelope>"""


def vcenter_fixture(name, version, build, expected, **kwargs):
    content_type = kwargs.pop("content_type", "text/xml; charset=utf-8")
    status = kwargs.pop("status", 200)
    headers = kwargs.pop("headers", {})
    return (
        name,
        {"/sdk/": (status, content_type, vcenter_content(version, build, **kwargs), headers)},
        expected,
    )


def vcenter_fixtures():
    for version, build, label, expected in (
        ("9.1.0.0", "25000000", "9.1 early", True),
        ("9.1.2.0", "25946533", "9.1.2.0 affected", True),
        ("9.1.2.0", "26005977", "9.1 just below fix", True),
        ("9.1.2.0", "26005978", "9.1 exact fix", False),
        ("9.1.2.0100", "26005978", "9.1 four part exact fix", False),
        ("9.0.0.0", "24755230", "9.0 GA", True),
        ("9.0.2.0", "25937208", "9.0.2.0300 affected", True),
        ("9.0.2.0", "26013647", "9.0 just below fix", True),
        ("9.0.2.0", "26013648", "9.0 exact fix", False),
        ("8.0.0", "20519528", "8.0 GA", True),
        ("8.0.1", "22368046", "8.0 U1", True),
        ("8.0.2", "24321652", "8.0 U2", True),
        ("8.0.3", "25934264", "8.0 U3m", True),
        ("8.0.3", "26005924", "8.0 just below fix", True),
        ("8.0.3", "26005925", "8.0 U3n exact fix", False),
        ("7.0.3", "19480865", "7.0 out of advisory scope", False),
        ("6.7.0", "18831048", "6.7 out of advisory scope", False),
    ):
        yield vcenter_fixture(label, version, build, expected)
    yield vcenter_fixture(
        "ESXi host", "8.0.3", "25934264", False,
        product_line="embeddedEsx", api_type="HostAgent",
    )
    yield vcenter_fixture("product identity mismatch", "8.0.3", "25934264", False, product_line="esx")
    yield vcenter_fixture("malformed build", "9.1.2.0", "not-a-build", False)
    yield vcenter_fixture("wrong media type", "9.1.2.0", "25946533", False, content_type="text/plain")
    yield vcenter_fixture("wrong status", "9.1.2.0", "25946533", False, status=404)
    yield vcenter_fixture("missing AboutInfo", "9.1.2.0", "25946533", False, include_about=False)
    yield vcenter_fixture(
        "content type header confusion", "9.1.2.0", "25946533", False,
        content_type="text/plain", headers={"X-Example": "text/xml"},
    )
    yield vcenter_fixture(
        "redirect", "9.1.2.0", "25946533", False,
        status=302, headers={"Location": "https://example.invalid/"},
    )


def run_get_fixtures(test, fixtures, templates):
    with ExitStack() as stack:
        targets, expected, names, servers = [], {}, {}, []
        for fixture in fixtures:
            name, responses, detect, *fallback = fixture
            expected_set = detect if isinstance(detect, set) else ({next(iter(templates))} if detect else set())
            server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
            stack.callback(server.server_close)
            server.responses = responses
            server.requests = []
            server.bodies = []
            server.fallback = fallback[0] if fallback else (404, "text/plain", "not found", {})
            servers.append(server)
            Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.02},
                daemon=True,
            ).start()
            stack.callback(server.shutdown)
            targets.append(f"http://127.0.0.1:{server.server_port}")
            expected[server.server_port] = expected_set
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
            command, check=True, capture_output=True, text=True, timeout=240,
        )
        actual = {port: set() for port in expected}
        for line in result.stdout.splitlines():
            finding = json.loads(line)
            port = urlsplit(finding["url"]).port
            actual[port].add(finding["template-id"])
            test.assertTrue(finding.get("extracted-results"), names[port])
        for port, should_match in expected.items():
            with test.subTest(fixture=names[port]):
                test.assertEqual(actual[port], should_match)
        for server in servers:
            test.assertGreaterEqual(len(server.requests), 1)
            test.assertLessEqual(len(server.requests), len(templates))
            for method, line, headers in server.requests:
                test.assertEqual(method, "GET")
                test.assertEqual(line.split()[1], "/user" if templates is PAPERCUT else "/SOGo/")
                raw = line + "\r\n" + "\r\n".join(f"{k}: {v}" for k, v in headers)
                test.assertFalse(any(token in raw.lower() for token in FORBIDDEN))
                for header, value in headers:
                    test.assertNotIn(header.lower(), ("authorization", "cookie"))
                    if header.lower() == "user-agent":
                        test.assertEqual(value, USER_AGENT)


class DetectorTests(unittest.TestCase):
    def test_papercut_detectors(self):
        run_get_fixtures(self, papercut_fixtures(), PAPERCUT)

    def test_sogo_detector(self):
        run_get_fixtures(self, sogo_fixtures(), {SOGO.stem: SOGO})

    def test_vcenter_detector(self):
        with ExitStack() as stack:
            targets, expected, names, servers = [], {}, {}, []
            for name, responses, detect in vcenter_fixtures():
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                stack.callback(server.server_close)
                server.responses = responses
                server.requests = []
                server.bodies = []
                server.fallback = resp("<html>VMware vCenter Server</html>", "text/html")
                servers.append(server)
                Thread(
                    target=server.serve_forever,
                    kwargs={"poll_interval": 0.02},
                    daemon=True,
                ).start()
                stack.callback(server.shutdown)
                targets.append(f"http://127.0.0.1:{server.server_port}")
                expected[server.server_port] = {VCENTER.stem} if detect else set()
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
                "-t", str(VCENTER),
            ]
            result = subprocess.run(
                command, check=True, capture_output=True, text=True, timeout=240,
            )
            actual = {port: set() for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                port = urlsplit(finding["url"]).port
                actual[port].add(finding["template-id"])
                test = self
                test.assertTrue(finding.get("extracted-results"), names[port])
            for port, should_match in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], should_match)
            for server in servers:
                self.assertEqual(len(server.requests), 1)
                for method, line, headers in server.requests:
                    self.assertEqual(method, "POST")
                    self.assertEqual(line.split()[1], "/sdk/")
                    self.assertEqual(len(server.bodies), 1)
                    self.assertIn("RetrieveServiceContent", server.bodies[0])
                    raw = line + "\r\n" + "\r\n".join(f"{k}: {v}" for k, v in headers)
                    self.assertFalse(any(token in raw.lower() for token in FORBIDDEN))
                    for header, value in headers:
                        self.assertNotIn(header.lower(), ("authorization", "cookie"))
                        if header.lower() == "user-agent":
                            self.assertEqual(value, USER_AGENT)


if __name__ == "__main__":
    unittest.main()
