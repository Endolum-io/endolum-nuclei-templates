"""Exercise the next backlog detectors on loopback HTTP."""

import hashlib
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
        "CVE-2026-130369",
        "CVE-2026-130371",
        "CVE-2026-127111",
        "CVE-2026-127131",
        "CVE-2026-126777",
        "CVE-2026-126752",
        "CVE-2026-65840",
        "CVE-2026-130870",
        "CVE-2026-130754",
        "CVE-2026-129952",
        "CVE-2026-129955",
        "CVE-2026-68548",
        "CVE-2026-129167",
        "CVE-2026-129110",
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


def phpfaq_meta(version, order="content_first"):
    if order == "name_first":
        return f'<meta name="application-name" content="phpMyFAQ {version}" />'
    return f'<meta content="phpMyFAQ {version}" name="application-name">'


def phpfaq_fixtures():
    both = {"CVE-2026-130369", "CVE-2026-130371"}
    only_install = {"CVE-2026-130371"}
    for version, expected in (
        ("3.1.6", only_install),
        ("4.0.8", only_install),
        ("4.1.8", only_install),
        ("4.1.9", both),
        ("4.1.10", both),
        ("4.1.11", both),
        ("4.1.12", set()),
        ("4.1.13", set()),
        ("4.2.0-alpha", both),
        ("4.2.0-alpha.2", both),
        ("4.2.0-beta.3", both),
        ("4.2.0-RC.1", both),
        ("4.2.0-RC.2", set()),
        ("4.2.0-RC.3", set()),
        ("4.2.0", set()),
    ):
        yield version, {
            "/": resp(
                f"<html><head>{phpfaq_meta(version)}</head><body>phpMyFAQ {version}</body></html>",
                "text/html; charset=UTF-8",
            )
        }, expected
    yield "reversed meta attributes", {
        "/": resp(
            f"<html><head>{phpfaq_meta('4.1.10', 'name_first')}</head><body></body></html>",
            "text/html",
        )
    }, both
    yield "comment only version", {
        "/": resp(
            '<html><head><meta content="Other" name="application-name"></head>'
            "<body><!-- phpMyFAQ 4.1.10 --></body></html>",
            "text/html",
        )
    }, set()
    yield "missing version", {
        "/": resp(
            '<html><head><meta content="phpMyFAQ" name="application-name"></head></html>',
            "text/html",
        )
    }, set()
    yield "wrong media type", {
        "/": resp(
            f"<html><head>{phpfaq_meta('4.1.10')}</head></html>",
            "text/plain",
        )
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")


def sogo_html(version, marker=True, license_link=True):
    text = f"<html><head><title>SOGo</title></head><body>"
    if marker:
        text += "SOGo Web Interface"
    if license_link:
        text += '<a href="http://sogo.nu/">sogo.nu</a>'
    text += f"<p>Version {version} (@sogo-build.example 202601010000)</p></body></html>"
    return text


def sogo_fixtures():
    both = {"CVE-2026-127111", "CVE-2026-127131"}
    for version, expected in (
        ("5.12.12", both),
        ("5.12.13", set()),
        ("5.12.14", set()),
        ("5.13.0", set()),
    ):
        yield version, {"/SOGo/": resp(sogo_html(version), "text/html; charset=UTF-8")}, expected
    yield "missing product marker", {
        "/SOGo/": resp(sogo_html("5.12.12", marker=False, license_link=False), "text/html")
    }, set()
    yield "missing version line", {
        "/SOGo/": resp("<html><title>SOGo</title><body>SOGo sogo.nu</body></html>", "text/html")
    }, set()
    yield "wrong media type", {
        "/SOGo/": resp(sogo_html("5.12.12"), "text/plain")
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")


def traccar_server_body(version, *, fields=True):
    data = {
        "id": 1,
        "version": version,
        "registration": True,
        "readonly": False,
        "deviceReadonly": False,
        "forceSettings": False,
    }
    if not fields:
        data.pop("forceSettings")
    return json.dumps(data, separators=(",", ":"))


def traccar_fixtures():
    hit = {"CVE-2026-126777"}
    for version, expected in (
        ("3.14.0", set()),
        ("3.15.0", hit),
        ("6.16.0", hit),
        ("6.17.0", set()),
        ("6.18.1", set()),
    ):
        yield version, {
            "/": resp("<html><head><title>Traccar</title></head><body>Traccar GPS Tracking System</body></html>", "text/html"),
            "/api/server": resp(traccar_server_body(version), "application/json"),
        }, expected
    for version in ("3.15", "4.0", "6.6", "6.16"):
        yield f"{version} short", {
            "/": resp("<html><title>Traccar</title></html>", "text/html"),
            "/api/server": resp(traccar_server_body(version), "application/json"),
        }, hit
    yield "v-prefixed version", {
        "/": resp("<html><title>Traccar</title></html>", "text/html"),
        "/api/server": resp(traccar_server_body("v6.16.0"), "application/json"),
    }, set()
    yield "wrong root marker", {
        "/": resp("<html><title>Other</title></html>", "text/html"),
        "/api/server": resp(traccar_server_body("6.16.0"), "application/json"),
    }, set()
    yield "missing api field", {
        "/": resp("<html><title>Traccar</title></html>", "text/html"),
        "/api/server": resp(traccar_server_body("6.16.0", fields=False), "application/json"),
    }, set()
    yield "wrong api media type", {
        "/": resp("<html><title>Traccar</title></html>", "text/html"),
        "/api/server": resp(traccar_server_body("6.16.0"), "text/plain"),
    }, set()
    yield "malformed version", {
        "/": resp("<html><title>Traccar</title></html>", "text/html"),
        "/api/server": resp(traccar_server_body("6"), "application/json"),
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")


def dagu_body(version, *, status="healthy", fields=True):
    data = {
        "status": status,
        "version": version,
        "uptime": 42,
        "timestamp": "2026-12-21T00:00:00Z",
    }
    if not fields:
        data.pop("uptime")
    return json.dumps(data, separators=(",", ":"))


def dagu_fixtures():
    hit = {"CVE-2026-126752"}
    for version, expected in (
        ("1.22.9", set()),
        ("1.23.0", hit),
        ("1.24.11", hit),
        ("1.99.0", hit),
        ("2.0.0", set()),
        ("0.0.0", set()),
        ("dev", set()),
        ("v1.23.0-20240101", hit),
    ):
        yield version, {
            "/api/v1/health": resp(dagu_body(version), "application/json")
        }, expected
    yield "unhealthy status", {
        "/api/v1/health": resp(dagu_body("1.23.0", status="unhealthy"), "application/json")
    }, set()
    yield "missing uptime", {
        "/api/v1/health": resp(dagu_body("1.23.0", fields=False), "application/json")
    }, set()
    yield "wrong media type", {
        "/api/v1/health": resp(dagu_body("1.23.0"), "text/plain")
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")


def fider_body(version, *, marker=True, settings=True):
    title = "Feedback · Fider" if marker else "Feedback · Other"
    data = {"settings": {"version": version}} if settings else {"other": {}}
    return (
        f"<html><head><title>{title}</title></head><body><script>"
        f"window.__data = {json.dumps(data, separators=(',', ':'))};"
        "</script></body></html>"
    )


def fider_fixtures():
    hit = {"CVE-2026-65840"}
    for version, expected in (
        ("0.35.9", hit),
        ("0.36.0", set()),
        ("v0.35.0-abc123", hit),
        ("v0.36.0-abc123", set()),
        ("dev-3824fb", set()),
    ):
        yield version, {"/": resp(fider_body(version), "text/html; charset=utf-8")}, expected
    yield "custom tenant title", {
        "/": resp(
            '<html><head><title>Game of Thrones</title>'
            '<meta property="og:image" content="https://login.fider.io/static/assets/logo.png">'
            '</head><body><script>window.__data = {"settings":{"version":"0.35.9"}};</script></body></html>',
            "text/html",
        )
    }, hit
    yield "missing product marker", {
        "/": resp(fider_body("0.35.9", marker=False), "text/html")
    }, set()
    yield "missing settings object", {
        "/": resp(fider_body("0.35.9", settings=False), "text/html")
    }, set()
    yield "wrong media type", {
        "/": resp(fider_body("0.35.9"), "text/plain")
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")


def clearflask_version_body(version, *, git_branch=True):
    head = '{\n    "git.branch": "master"\n}\n' if git_branch else "{\n}\n"
    return head + f"20261215153920-{version}"


def clearflask_fixtures():
    hit = {"CVE-2026-130870"}
    for version, expected in (
        ("2.7.2", hit),
        ("2.7.3", set()),
        ("2.7.5-SNAPSHOT", set()),
        ("2.7.2-SNAPSHOT", hit),
    ):
        yield version, {
            "/": resp('<html powered-by="ClearFlask" lang="en"></html>', "text/html"),
            "/api/version": resp(clearflask_version_body(version), "text/plain"),
        }, expected
    yield "docker git describe", {
        "/": resp('<html powered-by="ClearFlask"></html>', "text/html"),
        "/api/version": resp(
            '{\n    "git.branch": "master",\n    "git.commit.id.describe-short": "v2.7.2"\n}',
            "text/plain",
        ),
    }, hit
    yield "missing root marker", {
        "/": resp('<html powered-by="Other" lang="en"></html>', "text/html"),
        "/api/version": resp(clearflask_version_body("2.7.2"), "text/plain"),
    }, set()
    yield "missing git branch marker", {
        "/": resp('<html powered-by="ClearFlask"></html>', "text/html"),
        "/api/version": resp(clearflask_version_body("2.7.2", git_branch=False), "text/plain"),
    }, set()
    yield "malformed version line", {
        "/": resp('<html powered-by="ClearFlask"></html>', "text/html"),
        "/api/version": resp("2.7.2", "text/plain"),
    }, set()
    yield "wrong version media type", {
        "/": resp('<html powered-by="ClearFlask"></html>', "text/html"),
        "/api/version": resp(clearflask_version_body("2.7.2"), "application/json"),
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")


def lara_body(version, *, status="ok", fields=True):
    data = {
        "status": status,
        "version": version,
        "release_date": "2026-11-17",
        "name": "Lara Dashboard",
        "demo_mode": False,
        "environment": "production",
        "module_count": 4,
        "timestamp": "2026-12-21T00:00:00+00:00",
    }
    if not fields:
        data.pop("module_count")
    return json.dumps(data, separators=(",", ":"))


def lara_fixtures():
    hit = {"CVE-2026-130754"}
    for version, expected in (
        ("1.5.3", hit),
        ("1.5.4", hit),
        ("1.5.5", set()),
        ("1.6.0", set()),
        ("1.6.1", set()),
    ):
        yield version, {"/api/health": resp(lara_body(version), "application/json")}, expected
    yield "missing field", {
        "/api/health": resp(lara_body("1.5.4", fields=False), "application/json")
    }, set()
    yield "wrong status", {
        "/api/health": resp(lara_body("1.5.4", status="error"), "application/json")
    }, set()
    yield "wrong media type", {
        "/api/health": resp(lara_body("1.5.4"), "text/plain")
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")


def nodepress_body(version, *, name="nodepress", repo="https://github.com/surmon-china/nodepress.git"):
    return json.dumps(
        {
            "name": name,
            "version": version,
            "author": "Surmon",
            "homepage": "https://github.com/surmon-china/nodepress#readme",
            "documentation": "https://github.surmon.me/nodepress",
            "repository": repo,
        },
        separators=(",", ":"),
    )


def nodepress_fixtures():
    both = {"CVE-2026-129952", "CVE-2026-129955"}
    for version, expected in (
        ("8.5.0", both),
        ("8.5.1", both),
        ("8.5.2", set()),
    ):
        yield version, {"/": resp(nodepress_body(version), "application/json")}, expected
    yield "wrong name", {
        "/": resp(nodepress_body("8.5.1", name="other"), "application/json")
    }, set()
    yield "wrong repository", {
        "/": resp(nodepress_body("8.5.1", repo="https://example.invalid/other"), "application/json")
    }, set()
    yield "wrong media type", {
        "/": resp(nodepress_body("8.5.1"), "text/plain")
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")


def algernon_fixtures():
    hit = {"CVE-2026-68548"}
    for header, expected in (
        ("Algernon 1.17.9", hit),
        ("Algernon 1.17.10", set()),
        ("Algernon 1.18.0", set()),
        ("nginx/1.25.0", set()),
    ):
        yield header, {"/": resp("ok", "text/html", headers={"Server": header})}, expected
    yield "wrong status", {
        "/": resp("ok", "text/html", status=404, headers={"Server": "Algernon 1.17.9"})
    }, set()
    yield "generic catchall", {}, set(), resp("ok", "text/html", headers={"Server": "nginx"})


def seadoc_body(version, *, marker=True):
    if not marker:
        return f"Welcome to other-server. The current version is {version}"
    return f"Welcome to sdoc-server. The current version is {version}"


def seadoc_fixtures():
    hit = {"CVE-2026-129167"}
    for version, expected in (
        ("1.0.5", set()),
        ("2.0.3", set()),
        ("2.0.4", hit),
        ("2.0.10", hit),
        ("2.0.11", set()),
        ("3.0.0", hit),
        ("3.0.7", hit),
        ("3.0.8", set()),
        ("3.0.11", set()),
    ):
        yield version, {"/": resp(seadoc_body(version), "text/html; charset=utf-8")}, expected
    yield "sdoc-server subpath", {
        "/sdoc-server/": resp(seadoc_body("2.0.4"), "text/html; charset=utf-8")
    }, hit
    yield "wrong marker", {
        "/": resp(seadoc_body("2.0.4", marker=False), "text/html")
    }, set()
    yield "malformed version", {
        "/": resp("Welcome to sdoc-server. The current version is 2.0", "text/html")
    }, set()
    yield "wrong status", {
        "/": resp(seadoc_body("2.0.4"), "text/html", status=404)
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")


def syspass_hash(version, build):
    normalized = "".join(str(x) for x in version) + "." + str(build)
    return hashlib.md5(normalized.encode()).hexdigest()


def syspass_body(version_hash, *, version_text="3.2", marker=True):
    name = "sysPass" if marker else "Other"
    return (
        f"<html><head><title>{name}</title></head><body>"
        f"<header><a>{name} {version_text}</a></header>"
        f"<footer><a>{name} {version_text}</a></footer>"
        f'<script src="/index.php?r=resource/js&amp;_v={version_hash}"></script>'
        "</body></html>"
    )


def syspass_fixtures():
    hit = {"CVE-2026-129110"}
    affected = [
        ("3.0.1", [3, 0, 1], 19012002, "3.0"),
        ("3.1.2", [3, 1, 2], 20030701, "3.1"),
        ("3.2.11", [3, 2, 11], 22070201, "3.2"),
    ]
    for label, version, build, text in affected:
        yield label, {
            "/": resp(syspass_body(syspass_hash(version, build), version_text=text), "text/html")
        }, hit
    for label, version, build, text in (
        ("3.0.0", [3, 0, 0], 18122601, "3.0"),
        ("4.0.0", [4, 0, 0], 26120201, "4.0"),
        ("unknown", [3, 2, 12], 22070301, "3.2"),
    ):
        yield label, {
            "/": resp(syspass_body(syspass_hash(version, build), version_text=text), "text/html")
        }, set()
    yield "missing product marker", {
        "/": resp(
            syspass_body(syspass_hash([3, 2, 11], 22070201), marker=False),
            "text/html",
        )
    }, set()
    yield "missing hash", {
        "/": resp("<html><body>sysPass 3.2</body></html>", "text/html")
    }, set()
    yield "wrong media type", {
        "/": resp(syspass_body(syspass_hash([3, 2, 11], 22070201)), "text/plain")
    }, set()
    yield "generic catchall", {}, set(), resp("<html><title>Other</title></html>", "text/html")


class DetectorTests(unittest.TestCase):
    def test_phpmyfaq_backlog_detectors(self):
        run_group(
            self,
            {k: ALL[k] for k in ("CVE-2026-130369", "CVE-2026-130371")},
            phpfaq_fixtures(),
            ("/",),
        )

    def test_sogo_backlog_detectors(self):
        run_group(
            self,
            {k: ALL[k] for k in ("CVE-2026-127111", "CVE-2026-127131")},
            sogo_fixtures(),
            ("/SOGo/",),
        )

    def test_traccar_backlog_detector(self):
        run_group(self, {"CVE-2026-126777": ALL["CVE-2026-126777"]}, traccar_fixtures(), ("/", "/api/server"))

    def test_dagu_backlog_detector(self):
        run_group(self, {"CVE-2026-126752": ALL["CVE-2026-126752"]}, dagu_fixtures(), ("/api/v1/health",))

    def test_fider_backlog_detector(self):
        run_group(self, {"CVE-2026-65840": ALL["CVE-2026-65840"]}, fider_fixtures(), ("/",))

    def test_clearflask_backlog_detector(self):
        run_group(
            self,
            {"CVE-2026-130870": ALL["CVE-2026-130870"]},
            clearflask_fixtures(),
            ("/", "/api/version"),
        )

    def test_laradashboard_backlog_detector(self):
        run_group(self, {"CVE-2026-130754": ALL["CVE-2026-130754"]}, lara_fixtures(), ("/api/health",))

    def test_nodepress_backlog_detectors(self):
        run_group(
            self,
            {k: ALL[k] for k in ("CVE-2026-129952", "CVE-2026-129955")},
            nodepress_fixtures(),
            ("/",),
        )

    def test_algernon_backlog_detector(self):
        run_group(self, {"CVE-2026-68548": ALL["CVE-2026-68548"]}, algernon_fixtures(), ("/",))

    def test_seadoc_backlog_detector(self):
        run_group(self, {"CVE-2026-129167": ALL["CVE-2026-129167"]}, seadoc_fixtures(), ("/", "/sdoc-server/"))

    def test_syspass_backlog_detector(self):
        run_group(self, {"CVE-2026-129110": ALL["CVE-2026-129110"]}, syspass_fixtures(), ("/",))


if __name__ == "__main__":
    unittest.main()
