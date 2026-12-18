"""Exercise the safe 2026 KEV version detectors on loopback HTTP."""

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
TEMPLATE_DIR = ROOT / "cves"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
FORBIDDEN = ("codex", "openai", "endolum", "customer")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def _handle(self):
        self.server.requests.append((self.command, self.path, tuple(self.headers.items())))
        status, content_type, body, headers = self.server.responses.get(
            self.path, self.server.fallback
        )
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        if isinstance(headers, dict):
            headers = headers.items()
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_args):
        pass


def mk(name, target, responses, expected, *, fallback=None, target_path=""):
    return {
        "name": name,
        "target_path": target_path,
        "responses": {target: responses},
        "fallback": fallback or (404, "text/plain", "not found", ()),
        "expected": set(expected),
    }


def ok(body, content_type="text/html; charset=utf-8", headers=(), status=200):
    return status, content_type, body, tuple(headers)


def run_fixtures(case, templates, cases):
    with ExitStack() as stack:
        targets, expected, names, servers = [], {}, {}, []
        for fixture in cases:
            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            servers.append(server)
            stack.callback(server.server_close)
            server.responses = fixture["responses"]
            server.fallback = fixture["fallback"]
            server.requests = []
            Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.02},
                daemon=True,
            ).start()
            stack.callback(server.shutdown)
            targets.append(
                f"http://127.0.0.1:{server.server_port}{fixture['target_path']}"
            )
            expected[server.server_port] = fixture["expected"]
            names[server.server_port] = fixture["name"]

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
            command, check=True, capture_output=True, text=True, timeout=240
        )

        actual = {port: set() for port in expected}
        extracted = {port: [] for port in expected}
        for line in result.stdout.splitlines():
            finding = json.loads(line)
            port = urlsplit(finding["url"]).port
            actual[port].add(finding["template-id"])
            extracted[port].append(finding.get("extracted-results") or [])

        for port, findings in expected.items():
            with case.subTest(fixture=names[port]):
                case.assertEqual(actual[port], findings)
                if findings:
                    case.assertTrue(all(extracted[port]))

        for server in servers:
            case.assertGreaterEqual(len(server.requests), 1)
            case.assertLessEqual(len(server.requests), 12)
            for method, path, headers in server.requests:
                case.assertEqual(method, "GET")
                header_map = {name.lower(): value for name, value in headers}
                case.assertNotIn("authorization", header_map)
                case.assertEqual(header_map.get("user-agent"), USER_AGENT)
                raw = path + "\r\n" + "\r\n".join(
                    f"{name}: {value}" for name, value in headers
                )
                case.assertFalse(any(token in raw.lower() for token in FORBIDDEN))


def html_page(body, title="Login", headers=()):
    return ok(
        f"<!doctype html><html><head><title>{title}</title></head>"
        f"<body>{body}</body></html>",
        headers=headers,
    )


class BatchTests(unittest.TestCase):
    def test_fortimail_boundaries_and_request_safety(self):
        template = TEMPLATE_DIR / "CVE-2026-104286.yaml"
        cases = []
        for version, matched in (
            ("8.0.0", True), ("8.0.1", True), ("8.0.2", False),
            ("7.6.0", True), ("7.6.6", True), ("7.6.7", False),
            ("7.4.0", True), ("7.4.8", True), ("7.4.9", False),
            ("7.2.0", True), ("7.2.9", True), ("7.2.10", False),
            ("7.0.0", True), ("7.0.9", True), ("7.0.10", False),
            ("6.4.0", False),
        ):
            body = (
                f"<html><head><title>FortiMail</title></head>"
                f"<body>FortiMail {version} Administrator Login</body></html>"
            )
            cases.append(mk(f"FortiMail {version}", "/m/",
                            html_page(body, "FortiMail"),
                            {"CVE-2026-104286"} if matched else ()))
        cases += [
            mk("unrelated FortiGate", "/m/",
               html_page("FortiGate 8.0.1"), ()),
            mk("malformed version", "/m/",
               html_page("FortiMail 8.0"), ()),
            mk("missing version", "/m/",
               html_page("FortiMail Administrator Login"), ()),
            mk("content type confusion", "/m/",
               ok("<html>FortiMail 8.0.1</html>", "application/json",
                  headers=(("X-Example", "text/html; charset=utf-8"),)), ()),
            mk("generic catch all", "/m/",
               html_page("Welcome"), ()),
        ]
        run_fixtures(self, {"CVE-2026-104286": template}, cases)

    def test_teamcity_boundaries_and_request_safety(self):
        template = TEMPLATE_DIR / "CVE-2026-136858.yaml"
        cases = []
        for version, matched in (
            ("2025.11.1", True), ("2026.1.0", True), ("2026.1.6", True),
            ("2026.1.7", False), ("2026.2.0", True), ("2026.2.2", True),
            ("2026.2.3", False), ("2026.3.0", False), ("2026.1.10", False),
        ):
            body = (
                "<html><head><title>TeamCity</title></head><body>"
                "<span class=\"greyNote version\"><span class=\"vWord\">"
                f"Version</span> {version}</span></body></html>"
            )
            cases.append(mk(f"TeamCity {version}", "/login.html",
                            html_page(body, "TeamCity"),
                            {"CVE-2026-136858"} if matched else ()))
        cases += [
            mk("unrelated product", "/login.html",
               html_page("Version</span> 2026.1.6", "Other"), ()),
            mk("malformed version", "/login.html",
               html_page("TeamCity Version</span> 2026"), ()),
            mk("missing version", "/login.html",
               html_page("TeamCity Version</span>", "TeamCity"), ()),
            mk("generic catch all", "/login.html",
               html_page("Welcome", "Welcome"), ()),
        ]
        run_fixtures(self, {"CVE-2026-136858": template}, cases)

    def test_simplehelp_boundaries_and_request_safety(self):
        template = TEMPLATE_DIR / "CVE-2026-48558.yaml"
        cases = []
        for version, matched in (
            ("5.5.0", True), ("5.5.1", True), ("5.5.15", True),
            ("5.5.16", False), ("5.4.9", False), ("6.0", True),
            ("6.0 RC1", True), ("6.0 RC2", False), ("6.0 RC3", False),
            ("6.1.0", False),
        ):
            body = (
                "<html><body><pre>SH Version:        "
                f"SSuite-5-2-20200319-154226\nVisual Version:     {version}\n"
                "</pre></body></html>"
            )
            cases.append(mk(f"SimpleHelp {version}", "/allversions",
                            ok(body, "text/plain; charset=utf-8"),
                            {"CVE-2026-48558"} if matched else ()))
        cases += [
            mk("unrelated product", "/allversions",
               ok("Other Version: 5.5.1\nVisual Version: 5.5.1", "text/plain"), ()),
            mk("missing version", "/allversions",
               ok("SH Version: SSuite\nVisual Version: unknown", "text/plain"), ()),
            mk("generic catch all", "/allversions",
               ok("<html>Welcome</html>"), ()),
        ]
        run_fixtures(self, {"CVE-2026-48558": template}, cases)

    def test_zimbra_boundaries_and_request_safety(self):
        template = TEMPLATE_DIR / "CVE-2026-73570.yaml"
        cases = []
        for version, matched in (
            ("8.8.15", True), ("9.0.0", True), ("10.1.0", True),
            ("10.1.19", True), ("10.1.20", False), ("10.2.0", False),
        ):
            body = f"""/* Zimbra Collaboration Suite Web Client */
this.registerSetting("CLIENT_VERSION", {{type:ZmSetting.T_CONFIG, defaultValue:"{version}"}});
this.registerSetting("CLIENT_RELEASE", {{type:ZmSetting.T_CONFIG, defaultValue:"20260101"}});
"""
            cases.append(mk(f"Zimbra {version}",
                            "/js/zimbraMail/share/model/ZmSettings.js",
                            ok(body, "application/x-javascript"),
                            {"CVE-2026-73570"} if matched else ()))
        cases += [
            mk("unrelated script", "/js/zimbraMail/share/model/ZmSettings.js",
               ok("CLIENT_VERSION defaultValue:\"10.1.19\"", "application/x-javascript"), ()),
            mk("malformed version", "/js/zimbraMail/share/model/ZmSettings.js",
               ok("Zimbra Collaboration Suite Web Client CLIENT_VERSION defaultValue:\"10.1\"", "application/x-javascript"), ()),
            mk("missing version", "/js/zimbraMail/share/model/ZmSettings.js",
               ok("Zimbra Collaboration Suite Web Client CLIENT_VERSION", "application/x-javascript"), ()),
            mk("generic catch all", "/js/zimbraMail/share/model/ZmSettings.js",
               ok("<html>Welcome</html>"), ()),
        ]
        run_fixtures(self, {"CVE-2026-73570": template}, cases)

    def test_mirth_connect_boundaries_and_request_safety(self):
        template = TEMPLATE_DIR / "CVE-2023-43208.yaml"
        cases = []
        for version, matched in (
            ("3.12.0", True), ("4.4.0", True), ("4.4.1", False),
            ("4.5.0", False), ("4.4.0.1", False),
        ):
            responses = {
                "/api/server/version": ok(version, "text/plain; charset=utf-8"),
                "/": html_page("<h2>Mirth Connect Administrator</h2>", "Mirth Connect"),
            }
            case = {
                "name": f"Mirth Connect {version}",
                "target_path": "",
                "responses": responses,
                "fallback": (404, "text/plain", "not found", ()),
                "expected": {"CVE-2023-43208"} if matched else set(),
            }
            cases.append(case)
        base_page = html_page("<h2>Mirth Connect Administrator</h2>", "Mirth Connect")
        cases += [
            mk("unrelated product", "/api/server/version",
               ok("4.4.0", "text/plain"), ()),
            mk("malformed version", "/api/server/version",
               ok("4.4", "text/plain"), ()),
            mk("missing version", "/api/server/version",
               ok("unknown", "text/plain"), ()),
            mk("generic catch all", "/api/server/version",
               ok("<html>Welcome</html>"), ()),
        ]
        run_fixtures(self, {"CVE-2023-43208": template}, cases)
        # Product page control: version endpoint alone is not enough.
        control = [{
            "name": "mirth version without product marker",
            "target_path": "",
            "responses": {
                "/api/server/version": ok("4.4.0", "text/plain; charset=utf-8"),
                "/": html_page("<h2>Other product</h2>", "Other"),
            },
            "fallback": (404, "text/plain", "not found", ()),
            "expected": set(),
        }]
        run_fixtures(self, {"CVE-2023-43208": template}, control)
        self.assertTrue(base_page)

    def test_gogs_novi_and_crushftp_boundaries(self):
        gogs = TEMPLATE_DIR / "CVE-2025-8110.yaml"
        gogs_cases = []
        for version, matched in (
            ("0.12.0", True), ("0.13.3", True), ("0.13.4", False),
            ("0.14.0", False),
        ):
            body = (
                f"<html><head><title>Sign In - Gogs: Go Git Service</title></head>"
                f"<body>Gogs Version: {version}</body></html>"
            )
            gogs_cases.append(mk(f"Gogs {version}", "/user/login",
                                 html_page(body, "Sign In - Gogs"), 
                                 {"CVE-2025-8110"} if matched else ()))
        gogs_cases += [
            mk("Gogs unrelated", "/user/login", html_page("Gogs Version: 0.13.3", "Other"), ()),
            mk("Gogs malformed", "/user/login", html_page("Sign In - Gogs: Go Git Service Gogs Version: 0.13", "Gogs"), ()),
            mk("Gogs catch all", "/user/login", html_page("Welcome"), ()),
        ]
        run_fixtures(self, {"CVE-2025-8110": gogs}, gogs_cases)

        novi = TEMPLATE_DIR / "CVE-2023-29492.yaml"
        novi_cases = []
        for version, matched in (
            ("8.9.43675", True), ("8.9.43676", False), ("8.8.0", True),
            ("9.0.0", False),
        ):
            body = (
                f"<html><head><title>Novi Survey</title>"
                f"<script src=\"/NoviSurvey-{version}.js\"></script>"
                "</head><body>NoviSurvey</body></html>"
            )
            novi_cases.append(mk(f"Novi {version}", "/",
                                 ok(body), {"CVE-2023-29492"} if matched else ()))
        novi_cases += [
            mk("Novi unrelated", "/", ok("<html><title>Novi Survey</title>NoviSurvey</html>"), ()),
            mk("Novi malformed", "/", ok("<html>NoviSurvey NoviSurvey-8.9.js</html>"), ()),
            mk("Novi catch all", "/", ok("<html>Welcome</html>"), ()),
        ]
        run_fixtures(self, {"CVE-2023-29492": novi}, novi_cases)

        crush31161 = TEMPLATE_DIR / "CVE-2025-31161.yaml"
        crush54309 = TEMPLATE_DIR / "CVE-2025-54309.yaml"
        crush_cases = []
        for version, expected in (
            ("10.0.0", {"CVE-2025-31161", "CVE-2025-54309"}),
            ("10.8.3", {"CVE-2025-31161", "CVE-2025-54309"}),
            ("10.8.4", {"CVE-2025-54309"}),
            ("10.8.5", set()),
            ("11.0.0", {"CVE-2025-31161", "CVE-2025-54309"}),
            ("11.3.0", {"CVE-2025-31161", "CVE-2025-54309"}),
            ("11.3.1", {"CVE-2025-54309"}),
            ("11.3.4_22", {"CVE-2025-54309"}),
            ("11.3.4_23", set()),
            ("11.3.5", set()),
        ):
            body = (
                "<html><head><title>CrushFTP WebInterface</title></head>"
                f"<body>CrushFTP WebInterface<br>CrushFTP {version}</body></html>"
            )
            crush_cases.append(mk(f"CrushFTP {version}", "/WebInterface/login.html",
                                  html_page(body, "CrushFTP WebInterface"), expected))
        crush_cases += [
            mk("CrushFTP unrelated", "/WebInterface/login.html",
               html_page("Other file server CrushFTP 11.3.0", "Other"), ()),
            mk("CrushFTP malformed", "/WebInterface/login.html",
               html_page("CrushFTP WebInterface CrushFTP 11.3", "CrushFTP WebInterface"), ()),
            mk("CrushFTP catch all", "/WebInterface/login.html",
               html_page("Welcome"), ()),
        ]
        run_fixtures(self, {
            "CVE-2025-31161": crush31161,
            "CVE-2025-54309": crush54309,
        }, crush_cases)

    def test_smartermail_artifactory_and_gitlab_boundaries(self):
        sm_templates = {
            cve: TEMPLATE_DIR / f"{cve}.yaml"
            for cve in ("CVE-2025-52691", "CVE-2026-23760", "CVE-2026-24423")
        }
        sm_cases = []
        for version, build, expected in (
            ("16.0.9406", "9406", {"CVE-2025-52691", "CVE-2026-23760", "CVE-2026-24423"}),
            ("100.0.9483", "9483", {"CVE-2026-23760", "CVE-2026-24423"}),
            ("100.0.9504", "9504", {"CVE-2026-23760", "CVE-2026-24423"}),
            ("100.0.9511", "9511", set()),
            ("100.0.9600", "9600", set()),
        ):
            body = (
                '<html ng-app="smartermail"><head><title>SmarterMail</title></head>'
                f'<body><script>var stProductVersion = "{version}"; '
                f'var stProductBuild = "{build} (Jan 1, 2026)";</script></body></html>'
            )
            sm_cases.append(mk(f"SmarterMail {version} build {build}",
                               "/interface/root", html_page(body, "SmarterMail"), expected))
        sm_cases += [
            mk("SmarterMail unrelated", "/interface/root",
               html_page('var stProductVersion = "100.0.9483"; var stProductBuild = "9483";'), ()),
            mk("SmarterMail malformed", "/interface/root",
               html_page('ng-app="smartermail" stProductVersion = "100.0" stProductBuild = "9500"'), ()),
            mk("SmarterMail catch all", "/interface/root", html_page("Welcome"), ()),
        ]
        run_fixtures(self, sm_templates, sm_cases)

        art_templates = {
            cve: TEMPLATE_DIR / f"{cve}.yaml"
            for cve in ("CVE-2026-42016", "CVE-2026-42018", "CVE-2026-82329")
        }
        art_cases = []
        for version, expected in (
            ("7.110.0", {"CVE-2026-42016", "CVE-2026-42018", "CVE-2026-82329"}),
            ("7.111.4", {"CVE-2026-42016", "CVE-2026-42018", "CVE-2026-82329"}),
            ("7.111.19", {"CVE-2026-42016", "CVE-2026-42018", "CVE-2026-82329"}),
            ("7.111.20", {"CVE-2026-42016", "CVE-2026-82329"}),
            ("7.111.21", {"CVE-2026-42016"}),
            ("7.117.26", {"CVE-2026-42016", "CVE-2026-42018", "CVE-2026-82329"}),
            ("7.117.27", {"CVE-2026-42016", "CVE-2026-82329"}),
            ("7.117.28", {"CVE-2026-42016"}),
            ("7.125.18", {"CVE-2026-42016", "CVE-2026-42018", "CVE-2026-82329"}),
            ("7.125.19", {"CVE-2026-42016", "CVE-2026-82329"}),
            ("7.125.20", {"CVE-2026-42016"}),
            ("7.133.10", {"CVE-2026-42016", "CVE-2026-42018", "CVE-2026-82329"}),
            ("7.133.11", {"CVE-2026-42018", "CVE-2026-82329"}),
            ("7.133.27", {"CVE-2026-42018", "CVE-2026-82329"}),
            ("7.133.28", {"CVE-2026-82329"}),
            ("7.133.29", set()),
            ("7.146.7", {"CVE-2026-42018", "CVE-2026-82329"}),
            ("7.146.8", {"CVE-2026-82329"}),
            ("7.146.37", {"CVE-2026-82329"}),
            ("7.146.38", set()),
            ("7.161.19", {"CVE-2026-82329"}),
            ("7.161.20", set()),
            ("7.161.21", set()),
            ("8.0.0", set()),
        ):
            headers = (("X-JFrog-Version", f"Artifactory/{version} 123456789"),)
            art_cases.append(mk(f"Artifactory {version}", "/artifactory/api/system/ping",
                                ok("OK", "text/plain; charset=utf-8", headers), expected))
        art_cases += [
            mk("Artifactory Access header", "/artifactory/api/system/ping",
               ok("OK", "text/plain", (("X-JFrog-Version", "JFrog Access/7.189.5"),)), ()),
            mk("Artifactory malformed", "/artifactory/api/system/ping",
               ok("OK", "text/plain", (("X-JFrog-Version", "Artifactory/7.146"),)), ()),
            mk("Artifactory catch all", "/artifactory/api/system/ping",
               html_page("Welcome"), ()),
        ]
        run_fixtures(self, art_templates, art_cases)

        gl_templates = {
            cve: TEMPLATE_DIR / f"{cve}.yaml"
            for cve in ("CVE-2026-97229", "CVE-2026-85706")
        }
        gl_cases = []
        for version, expected in (
            ("18.6.9", set()), ("18.7.0", {"CVE-2026-85706"}),
            ("18.11.11", {"CVE-2026-85706"}), ("18.11.12", set()),
            ("19.0.0", {"CVE-2026-85706"}), ("19.0.8", {"CVE-2026-85706"}),
            ("19.0.9", set()), ("19.1.0", {"CVE-2026-85706"}),
            ("19.1.7", {"CVE-2026-85706"}), ("19.1.8", set()),
            ("19.2.0", {"CVE-2026-85706", "CVE-2026-97229"}),
            ("19.2.5", {"CVE-2026-85706", "CVE-2026-97229"}),
            ("19.2.6", {"CVE-2026-97229"}),
            ("19.2.7", {"CVE-2026-97229"}), ("19.2.8", set()),
            ("19.3.0", {"CVE-2026-85706", "CVE-2026-97229"}),
            ("19.3.1", {"CVE-2026-85706", "CVE-2026-97229"}),
            ("19.3.2", {"CVE-2026-97229"}),
            ("19.3.4", {"CVE-2026-97229"}), ("19.3.5", set()),
            ("19.4.0", {"CVE-2026-97229"}), ("19.4.1", {"CVE-2026-97229"}),
            ("19.4.2", set()), ("19.5.0", set()),
        ):
            body = (
                "<html><head><title>Sign in · GitLab</title></head><body>"
                f"<script>gon.gitlab_version = '{version}';</script>"
                "</body></html>"
            )
            gl_cases.append(mk(f"GitLab {version}", "/users/sign_in",
                               html_page(body, "Sign in · GitLab"), expected))
        gl_cases += [
            mk("GitLab unrelated", "/users/sign_in",
               html_page("other_version = '19.2.0';", "Other"), ()),
            mk("GitLab malformed", "/users/sign_in",
               html_page("GitLab gon.gitlab_version = '19.2';", "GitLab"), ()),
            mk("GitLab catch all", "/users/sign_in", html_page("Welcome"), ()),
        ]
        run_fixtures(self, gl_templates, gl_cases)

    def test_geoserver_kestra_wazuh_ivanti_pingam_and_exchange(self):
        geo = TEMPLATE_DIR / "CVE-2025-58360.yaml"
        geo_cases = []
        for version, matched in (
            ("2.25.0", True), ("2.25.5", True), ("2.25.6", False),
            ("2.26.0", True), ("2.26.1", True), ("2.26.2", False),
            ("2.27.0", False),
        ):
            body = (
                "<html><head><title>GeoServer: Welcome</title></head><body>"
                f"<p>This GeoServer instance is running version <strong>{version}</strong>.</p>"
                "</body></html>"
            )
            geo_cases.append(mk(f"GeoServer {version}", "/geoserver/web/",
                                html_page(body, "GeoServer: Welcome"),
                                {"CVE-2025-58360"} if matched else ()))
        geo_cases.append(mk(
            "GeoServer alternate /web prefix", "/web/",
            html_page("<p>GeoServer This GeoServer instance is running version <strong>2.26.1</strong>.</p>", "GeoServer: Welcome"),
            {"CVE-2025-58360"},
            fallback=(404, "text/plain", "not found", ()),
        ))
        geo_cases += [
            mk("GeoServer unrelated", "/geoserver/web/",
               html_page("Other map server running version <strong>2.26.1</strong>", "Other"), ()),
            mk("GeoServer malformed", "/geoserver/web/",
               html_page("GeoServer This GeoServer instance is running version <strong>2.26</strong>", "GeoServer"), ()),
            mk("GeoServer catch all", "/geoserver/web/", html_page("Welcome"), ()),
        ]
        run_fixtures(self, {"CVE-2025-58360": geo}, geo_cases)

        kestra = TEMPLATE_DIR / "CVE-2026-49869.yaml"
        kestra_cases = []
        for version, edition, matched in (
            ("1.0.44", "OSS", True), ("1.0.45", "OSS", False),
            ("1.1.0", "OSS", True), ("1.3.20", "OSS", True),
            ("1.3.21", "OSS", False), ("1.4.0", "OSS", False),
            ("1.3.20", "ENTERPRISE", False),
        ):
            body = json.dumps({"edition": edition, "isBasicAuthInitialized": True,
                               "version": version}, separators=(",", ":"))
            kestra_cases.append(mk(f"Kestra {version} {edition}", "/api/v1/configs",
                                   ok(body, "application/json"),
                                   {"CVE-2026-49869"} if matched else ()))
        kestra_cases += [
            mk("Kestra unrelated JSON", "/api/v1/configs",
               ok('{"edition":"ENTERPRISE","isBasicAuthInitialized":true,"version":"1.3.20"}', "application/json"), ()),
            mk("Kestra malformed", "/api/v1/configs",
               ok('{"edition":"OSS","isBasicAuthInitialized":true,"version":"1.3"}', "application/json"), ()),
            mk("Kestra catch all", "/api/v1/configs", html_page("Welcome"), ()),
        ]
        run_fixtures(self, {"CVE-2026-49869": kestra}, kestra_cases)

        wazuh = TEMPLATE_DIR / "CVE-2025-24016.yaml"
        wazuh_cases = []
        for version, matched in (
            ("4.4.0", True), ("4.9.0", True), ("4.9.1", False), ("5.0.0", False),
        ):
            body = json.dumps({"title": "Wazuh API REST", "api_version": version,
                               "revision": 1}, separators=(",", ":"))
            wazuh_cases.append(mk(f"Wazuh {version}", "/",
                                  ok(body, "application/json"),
                                  {"CVE-2025-24016"} if matched else ()))
        wazuh_cases += [
            mk("Wazuh unrelated", "/", ok('{"title":"Other API","api_version":"4.4.0"}', "application/json"), ()),
            mk("Wazuh malformed", "/", ok('{"title":"Wazuh API REST","api_version":"4.9"}', "application/json"), ()),
            mk("Wazuh catch all", "/", html_page("Welcome"), ()),
        ]
        run_fixtures(self, {"CVE-2025-24016": wazuh}, wazuh_cases)

        ivanti = TEMPLATE_DIR / "CVE-2024-7593.yaml"
        ivanti_cases = []
        for version, matched in (
            ("22.2", True), ("22.2R0", True), ("22.2R1", False),
            ("22.3", True), ("22.3R2", True), ("22.3R3", False),
            ("22.5R1", True), ("22.5R2", False),
            ("22.6R1", True), ("22.6R2", False),
            ("22.7R1", True), ("22.7R2", False),
        ):
            body = (
                "<html><head><title>Ivanti vTM</title></head><body>"
                "<form action=\"/apps/zxtm/login.cgi\">"
                f"<div>Software: Virtual Traffic Manager Appliance {version}</div>"
                "</form></body></html>"
            )
            ivanti_cases.append(mk(f"vTM {version}", "/apps/zxtm/login.cgi",
                                   html_page(body, "Ivanti vTM"),
                                   {"CVE-2024-7593"} if matched else ()))
        ivanti_cases += [
            mk("vTM unrelated", "/apps/zxtm/login.cgi",
               html_page("Other appliance login.cgi Software: Other Appliance 22.7R1", "Other"), ()),
            mk("vTM malformed", "/apps/zxtm/login.cgi",
               html_page("Virtual Traffic Manager login.cgi Software: Virtual Traffic Manager Appliance 22.7", "Virtual Traffic Manager"), ()),
            mk("vTM catch all", "/apps/zxtm/login.cgi", html_page("Welcome"), ()),
        ]
        run_fixtures(self, {"CVE-2024-7593": ivanti}, ivanti_cases)

        pingam = TEMPLATE_DIR / "CVE-2026-133146.yaml"
        pingam_cases = []
        for version, selfreg, matched in (
            ("7.0.0", True, True), ("7.0.2", True, True),
            ("7.0.3", True, False), ("7.1.4", True, True),
            ("7.1.5", True, False), ("7.2.2", True, True),
            ("7.3.3", True, True), ("7.4.2", True, True),
            ("7.5.3", True, True), ("8.0.2", True, True),
            ("8.0.3", True, False), ("8.1.1", True, True),
            ("8.1.2", True, False), ("8.1.1", False, False),
        ):
            responses = {
                "/am/json/serverinfo/*": ok(json.dumps(
                    {"_id": "*", "cookieName": "iPlanetDirectoryPro",
                     "selfRegistration": "true" if selfreg else "false"},
                    separators=(",", ":")), "application/json"),
                "/am/json/serverinfo/version": ok(json.dumps(
                    {"_id": "*", "version": version,
                     "fullVersion": f"PingAM {version} Build fixture"},
                    separators=(",", ":")), "application/json"),
            }
            pingam_cases.append({
                "name": f"PingAM {version} selfreg={selfreg}",
                "target_path": "",
                "responses": responses,
                "fallback": (404, "text/plain", "not found", ()),
                "expected": {"CVE-2026-133146"} if matched else set(),
            })
        pingam_cases += [
            {
                "name": "PingAM openam prefix",
                "target_path": "",
                "responses": {
                    "/openam/json/serverinfo/*": ok('{"cookieName":"iPlanetDirectoryPro","selfRegistration":"true"}', "application/json"),
                    "/openam/json/serverinfo/version": ok('{"version":"8.1.1","fullVersion":"ForgeRock Access Management 8.1.1"}', "application/json"),
                },
                "fallback": (404, "text/plain", "not found", ()),
                "expected": {"CVE-2026-133146"},
            },
            {
                "name": "PingAM missing selfRegistration",
                "target_path": "",
                "responses": {
                    "/am/json/serverinfo/*": ok('{"cookieName":"iPlanetDirectoryPro"}', "application/json"),
                    "/am/json/serverinfo/version": ok('{"version":"8.1.1","fullVersion":"PingAM 8.1.1"}', "application/json"),
                },
                "fallback": (404, "text/plain", "not found", ()),
                "expected": set(),
            },
            {
                "name": "PingAM catch all",
                "target_path": "",
                "responses": {},
                "fallback": html_page("Welcome"),
                "expected": set(),
            },
        ]
        run_fixtures(self, {"CVE-2026-133146": pingam}, pingam_cases)

        exchange = TEMPLATE_DIR / "CVE-2026-42897.yaml"
        def owa_body(asset_version=None, identity=True):
            asset = (f'<link rel="stylesheet" href="/owa/auth/{asset_version}/themes/resources/logon.css">'
                     if asset_version else '<link rel="stylesheet" href="/owa/auth/logon.css">')
            if not identity:
                return "<html><body>Outlook Web App</body></html>"
            return (f'<!doctype html><html><head>{asset}</head><body>'
                    '<form id="logonForm" action="/owa/auth.owa" method="post"></form>'
                    '</body></html>')

        exch_cases = []
        for version, matched, source in (
            ("15.1.0.0", True, "header"), ("15.1.2507.68", True, "header"),
            ("15.1.2507.69", False, "header"),
            ("15.2.1544.0", True, "header"), ("15.2.1544.40", True, "header"),
            ("15.2.1544.41", False, "header"),
            ("15.2.1748.0", True, "header"), ("15.2.1748.45", True, "header"),
            ("15.2.1748.46", False, "header"),
            ("15.2.2562.0", True, "header"), ("15.2.2562.42", True, "header"),
            ("15.2.2562.43", False, "header"),
            ("15.2.1748.45", True, "asset"), ("15.2.1748.46", False, "asset"),
            ("15.2.1118.7", False, "header"),
        ):
            headers = (("X-OWA-Version", version),) if source == "header" else ()
            body = owa_body(version if source == "asset" else None)
            exch_cases.append(mk(f"Exchange {version} {source}", "/owa/auth/logon.aspx",
                                 ok(body, "text/html; charset=utf-8", headers),
                                 {"CVE-2026-42897"} if matched else ()))
        exch_cases += [
            mk("Exchange missing form", "/owa/auth/logon.aspx",
               ok(owa_body(identity=False), "text/html", (("X-OWA-Version", "15.2.1544.40"),)), ()),
            mk("Exchange malformed", "/owa/auth/logon.aspx",
               ok(owa_body(), "text/html", (("X-OWA-Version", "15.2.1544"),)), ()),
            mk("Exchange catch all", "/owa/auth/logon.aspx",
               html_page("Welcome"), ()),
        ]
        run_fixtures(self, {"CVE-2026-42897": exchange}, exch_cases)

    def test_wordpress_boundaries(self):
        wp87902 = TEMPLATE_DIR / "CVE-2026-87902.yaml"
        wp119977 = TEMPLATE_DIR / "CVE-2026-119977.yaml"
        branches87902 = [
            ("4.7", "4.7.37"), ("4.8", "4.8.32"), ("4.9", "4.9.33"),
            ("5.0", "5.0.29"), ("5.1", "5.1.26"), ("5.2", "5.2.28"),
            ("5.3", "5.3.25"), ("5.4", "5.4.23"), ("5.5", "5.5.22"),
            ("5.6", "5.6.21"), ("5.7", "5.7.19"), ("5.8", "5.8.17"),
            ("5.9", "5.9.18"), ("6.0", "6.0.16"), ("6.1", "6.1.14"),
            ("6.2", "6.2.13"), ("6.3", "6.3.12"), ("6.4", "6.4.12"),
            ("6.5", "6.5.12"), ("6.6", "6.6.9"), ("6.7", "6.7.9"),
            ("6.8", "6.8.10"), ("6.9", "6.9.9"), ("7.0", "7.0.6"),
            ("7.1", "7.1.2"),
        ]
        branches119977 = [
            ("4.7", "4.7.39"), ("4.8", "4.8.34"), ("4.9", "4.9.35"),
            ("5.0", "5.0.31"), ("5.1", "5.1.28"), ("5.2", "5.2.30"),
            ("5.3", "5.3.27"), ("5.4", "5.4.25"), ("5.5", "5.5.24"),
            ("5.6", "5.6.23"), ("5.7", "5.7.21"), ("5.8", "5.8.19"),
            ("5.9", "5.9.20"), ("6.0", "6.0.18"), ("6.1", "6.1.16"),
            ("6.2", "6.2.15"), ("6.3", "6.3.14"), ("6.4", "6.4.14"),
            ("6.5", "6.5.14"), ("6.6", "6.6.11"), ("6.7", "6.7.11"),
            ("6.8", "6.8.12"), ("6.9", "6.9.11"), ("7.0", "7.0.8"),
            ("7.1", "7.1.4"),
        ]
        # The two ranges are close but differ on the ends of many branches.
        def parse(v):
            return tuple(int(x) for x in v.split("."))
        def in_range(version, start, fixed):
            return parse(start + ".0") <= parse(version) < parse(fixed)

        cases = []
        versions = set()
        for start, fixed in branches87902 + branches119977:
            start_ver = next(v for v in branches87902 if v[0] == start)[0] + ".0"
            fix_parts = fixed.split(".")
            before_fix = ".".join(fix_parts[:-1] + [str(int(fix_parts[-1]) - 1)])
            versions.update((start_ver, before_fix, fixed))
        for version in sorted(versions, key=parse):
            expected = set()
            for start, fixed in branches87902:
                if in_range(version, start, fixed):
                    expected.add("CVE-2026-87902")
            for start, fixed in branches119977:
                if in_range(version, start, fixed):
                    expected.add("CVE-2026-119977")
            body = (
                '<?xml version="1.0"?><rss version="2.0"><channel>'
                '<title>Example site</title>'
                f'<generator>https://wordpress.org/?v={version}</generator>'
                '</channel></rss>'
            )
            cases.append(mk(f"WordPress {version}", "/feed/",
                            ok(body, "application/rss+xml; charset=UTF-8"), expected))
        cases += [
            mk("WordPress unrelated XML", "/feed/",
               ok('<rss><channel><generator>https://example.invalid/?v=7.1.0</generator></channel></rss>',
                  "application/rss+xml"), ()),
            mk("WordPress malformed", "/feed/",
               ok('<rss><generator>https://wordpress.org/?v=7.1</generator></rss>',
                  "application/rss+xml"), ()),
            mk("WordPress HTML catch all", "/feed/", html_page("Welcome"), ()),
        ]
        run_fixtures(self, {
            "CVE-2026-87902": wp87902,
            "CVE-2026-119977": wp119977,
        }, cases)


if __name__ == "__main__":
    unittest.main()
