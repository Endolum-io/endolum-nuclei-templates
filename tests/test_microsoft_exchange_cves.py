"""Exercise safe Microsoft Exchange OWA build detectors on loopback."""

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
    for cve in ("CVE-2022-41080", "CVE-2023-21529")
}
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
        status, content_type, body, extra_headers = self.server.response
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for name, value in extra_headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_args):
        pass


def owa_body(asset_version=None, *, identity=True):
    if not identity:
        return "<html><body>Outlook Web App</body></html>"
    asset = (
        f'<link rel="stylesheet" href="/owa/auth/{asset_version}/themes/resources/logon.css">'
        if asset_version
        else '<link rel="stylesheet" href="/owa/auth/logon.css">'
    )
    return f"""<!doctype html>
    <html><head>{asset}</head><body>
      <form id="logonForm" action="/owa/auth.owa" method="post">
        <input type="hidden" name="destination" value="https://mail.example/owa/">
      </form>
    </body></html>"""


def fixture(
    name,
    version,
    expected,
    *,
    source="header",
    status=200,
    content_type="text/html; charset=utf-8",
    identity=True,
    extra_headers=(),
):
    headers = list(extra_headers)
    asset_version = None
    if source in ("header", "both") and version is not None:
        headers.append(("X-OWA-Version", version))
    if source in ("asset", "both"):
        asset_version = version
    return (
        name,
        (status, content_type, owa_body(asset_version, identity=identity), headers),
        set(expected),
    )


def fixtures():
    c22 = "CVE-2022-41080"
    c23 = "CVE-2023-21529"

    yield fixture("2013 CU23 base", "15.0.1497.2", {c22, c23})
    yield fixture("2013 before November fix", "15.0.1497.43", {c22, c23})
    yield fixture("2013 exact November fix", "15.0.1497.44", {c23})
    yield fixture("2013 before February fix", "15.0.1497.46", {c23})
    yield fixture("2013 exact February fix", "15.0.1497.47", set())
    yield fixture("2013 prior CU excluded", "15.0.1496.99", set())

    yield fixture("2016 CU22 base", "15.1.2375.7", {c22})
    yield fixture("2016 CU22 before fix", "15.1.2375.36", {c22})
    yield fixture("2016 CU22 exact fix", "15.1.2375.37", set())
    yield fixture("2016 unlisted CU excluded", "15.1.2400.1", set())

    yield fixture("2016 CU23 base", "15.1.2507.6", {c22, c23})
    yield fixture("2016 CU23 before November fix", "15.1.2507.15", {c22, c23})
    yield fixture("2016 CU23 exact November fix", "15.1.2507.16", {c23})
    yield fixture("2016 CU23 before February fix", "15.1.2507.20", {c23})
    yield fixture("2016 CU23 exact February fix", "15.1.2507.21", set())

    yield fixture("2019 CU11 base", "15.2.986.5", {c22, c23})
    yield fixture("2019 CU11 before November fix", "15.2.986.35", {c22, c23})
    yield fixture("2019 CU11 exact November fix", "15.2.986.36", {c23})
    yield fixture("2019 CU11 before February fix", "15.2.986.40", {c23})
    yield fixture("2019 CU11 exact February fix", "15.2.986.41", set())

    yield fixture("2019 CU12 base", "15.2.1118.7", {c22, c23}, source="asset")
    yield fixture(
        "2019 CU12 before November fix",
        "15.2.1118.19",
        {c22, c23},
        source="asset",
    )
    yield fixture(
        "2019 CU12 exact November fix", "15.2.1118.20", {c23}, source="asset"
    )
    yield fixture(
        "2019 CU12 before February fix", "15.2.1118.24", {c23}, source="both"
    )
    yield fixture(
        "2019 CU12 exact February fix", "15.2.1118.25", set(), source="asset"
    )

    yield fixture("partial header build rejected", "15.2.1118", set())
    yield fixture("partial asset build rejected", "15.2.1118", set(), source="asset")
    yield fixture("missing version rejected", None, set())
    yield fixture(
        "missing Exchange form rejected", "15.2.1118.19", set(), identity=False
    )
    yield fixture(
        "content type header confusion",
        "15.2.1118.19",
        set(),
        content_type="text/plain",
        extra_headers=(("X-Example", "text/html"),),
    )
    yield (
        "generic catch all",
        (200, "text/html", "<html>Microsoft Exchange 15.2.1118.19</html>", ()),
        set(),
    )


class DetectorTests(unittest.TestCase):
    def test_exact_build_sources_boundaries_identity_and_request_safety(self):
        with ExitStack() as stack:
            targets, expected, names, servers = [], {}, {}, []
            for name, response, findings in fixtures():
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                servers.append(server)
                stack.callback(server.server_close)
                server.response = response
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
                command, check=True, capture_output=True, text=True, timeout=120
            )

            actual = {port: set() for port in expected}
            extracted = {port: {} for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                port = urlsplit(finding["url"]).port
                cve = finding["template-id"]
                actual[port].add(cve)
                extracted[port][cve] = finding.get("extracted-results") or []

            for port, findings in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], findings)
                    for cve in findings:
                        self.assertTrue(extracted[port][cve])

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertLessEqual(len(server.requests), len(TEMPLATES))
                for request_line, headers in server.requests:
                    self.assertEqual(request_line.split()[0], "GET")
                    self.assertEqual(request_line.split()[1], "/owa/auth/logon.aspx")
                    self.assertNotIn("Authorization", dict(headers))
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{key}: {value}" for key, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
