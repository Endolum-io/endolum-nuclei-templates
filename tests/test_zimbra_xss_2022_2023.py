"""Exercise the genuine-artifact Zimbra XSS build detectors on loopback."""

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
    cve: ROOT / "cves" / f"{cve}.yaml"
    for cve in ("CVE-2022-24682", "CVE-2023-34192", "CVE-2023-37580")
}
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
        status, content_type, body = self.server.responses.get(
            self.path, (404, "text/plain", "not found")
        )
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_args):
        pass


def settings(version, release, *, product=True, include_version=True, include_release=True):
    name = (
        "Zimbra Collaboration Suite Web Client"
        if product else "Other Web Client"
    )
    lines = [f"/* {name} */"]
    if include_release:
        lines.append(
            'this.registerSetting("CLIENT_RELEASE", '
            f'{{type:ZmSetting.T_CONFIG, defaultValue:"{release}"}});'
        )
    if include_version:
        lines.append(
            'this.registerSetting("CLIENT_VERSION", '
            f'{{type:ZmSetting.T_CONFIG, defaultValue:"{version}"}});'
        )
    return "\n".join(lines) + "\n"


def page(name):
    return (
        f"<html><head><title>{name}</title></head>"
        f"<body>Zimbra Collaboration Suite {name}</body></html>"
    )


def case(name, version, release, expected, *, product=True, js_ctype="application/x-javascript",
         include_version=True, include_release=True, with_h=True, with_m=True,
         js_only_html=False):
    responses = {
        "/js/zimbraMail/share/model/ZmSettings.js": (
            200,
            "text/html" if js_only_html else js_ctype,
            settings(version, release, product=product,
                     include_version=include_version, include_release=include_release),
        ),
    }
    if with_h:
        responses["/h/"] = (200, "text/html; charset=UTF-8", page("Classic"))
    if with_m:
        responses["/m/"] = (200, "text/html; charset=UTF-8", page("Mobile"))
    return name, responses, set(expected)


def fixtures():
    yield case("P29 genuine pair", "8.8.15_GA_4203", "20220120235027",
               {"CVE-2022-24682", "CVE-2023-34192", "CVE-2023-37580"})
    yield case("reissued P30 fixes 24682", "8.8.15_GA_4232", "20220204072400",
               {"CVE-2023-34192", "CVE-2023-37580"})
    yield case("P39 genuine pair", "8.8.15_GA_4527", "20230406102601",
               {"CVE-2023-34192", "CVE-2023-37580"})
    yield case("P40 fixes 34192", "8.8.15_GA_4545", "20230516032547",
               {"CVE-2023-37580"})
    yield case("P41 fixes 37580", "8.8.15_GA_4562", "20230707032631", set())
    yield case("P46 later fixed", "8.8.15_GA_4652", "20240816013251", set())
    yield case("other Zimbra base version", "9.0.0_GA_4620", "20220120235027", set())
    yield case("malformed release", "8.8.15_GA_4203", "2022012023502", set())
    yield case("malformed version", "8.8.15", "20220120235027", set())
    yield case("unrelated product marker", "8.8.15_GA_4203", "20220120235027", set(),
               product=False)
    yield case("missing CLIENT_RELEASE", "8.8.15_GA_4203", "20220120235027", set(),
               include_release=False)
    yield case("missing CLIENT_VERSION", "8.8.15_GA_4203", "20220120235027", set(),
               include_version=False)
    yield case("wrong JavaScript content type", "8.8.15_GA_4203", "20220120235027", set(),
               js_only_html=True)
    yield case("missing Classic route", "8.8.15_GA_4527", "20230406102601",
               {"CVE-2023-37580"}, with_h=False)
    yield case("missing mobile route", "8.8.15_GA_4527", "20230406102601",
               {"CVE-2023-34192"}, with_m=False)
    yield (
        "generic catch all",
        {
            "/js/zimbraMail/share/model/ZmSettings.js": (
                200, "text/html", "<html><title>Welcome</title></html>"
            ),
            "/h/": (200, "text/html", "<html><title>Welcome</title></html>"),
            "/m/": (200, "text/html", "<html><title>Welcome</title></html>"),
        },
        set(),
    )


class DetectorTests(unittest.TestCase):
    def test_artifact_pairs_boundaries_routes_and_request_safety(self):
        with ExitStack() as stack:
            targets, expected, names, servers = [], {}, {}, []
            for name, responses, findings in fixtures():
                server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
                servers.append(server)
                stack.callback(server.server_close)
                server.responses = responses
                server.requests = []
                Thread(
                    target=server.serve_forever,
                    kwargs={"poll_interval": 0.02},
                    daemon=True,
                ).start()
                stack.callback(server.shutdown)
                targets.append(f"http://127.0.0.1:{server.server_port}")
                expected[server.server_port] = findings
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
            for template in TEMPLATES.values():
                command.extend(("-t", str(template)))
            result = subprocess.run(
                command, check=True, capture_output=True, text=True, timeout=180
            )

            actual = {port: set() for port in expected}
            extracted = {port: [] for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                port = urlsplit(finding["url"]).port
                actual[port].add(finding["template-id"])
                extracted[port].append(finding.get("extracted-results") or [])

            for port, findings in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], findings)
                    if findings:
                        self.assertTrue(all(extracted[port]))

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertGreaterEqual(len(server.requests), 1)
                self.assertLessEqual(len(server.requests), 6)
                for request_line, headers in server.requests:
                    self.assertTrue(request_line.startswith("GET "))
                    path = request_line.split()[1]
                    self.assertIn(path, {
                        "/js/zimbraMail/share/model/ZmSettings.js", "/h/", "/m/"
                    })
                    header_map = {name.lower(): value for name, value in headers}
                    self.assertNotIn("authorization", header_map)
                    self.assertEqual(header_map.get("user-agent"), USER_AGENT)
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{name}: {value}" for name, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))


if __name__ == "__main__":
    unittest.main()
