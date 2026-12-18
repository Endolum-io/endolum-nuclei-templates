"""Exercise the safe GLPI CVE-2022-35914 artifact detector on loopback."""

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


TEMPLATE = (
    Path(__file__).resolve().parents[1]
    / "cves"
    / "CVE-2022-35914.yaml"
)
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
ARTIFACT = (
    '<html><head><title>htmLawed (1.2.9) test</title></head><body>'
    '<form id="testform" name="testform" action="htmLawedTest.php" '
    'method="post"><textarea id="text" name="text"></textarea></form>'
    "</body></html>"
)


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
        status, content_type, body, *extra_headers = self.server.responses.get(
            self.path, self.server.fallback
        )
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for name, value in extra_headers[0] if extra_headers else ():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_args):
        pass


def fixtures():
    path = "/vendor/htmlawed/htmlawed/htmLawedTest.php"
    glpi_path = "/glpi/vendor/htmlawed/htmlawed/htmLawedTest.php"
    yield "GLPI 9.5.8 artifact", {path: (200, "text/html", ARTIFACT)}, True, ""
    yield "GLPI 10.0.2 artifact", {path: (200, "text/html; charset=UTF-8", ARTIFACT)}, True, ""
    yield "GLPI 9.5.9 removed", {}, False, ""
    yield "GLPI 10.0.3 removed", {}, False, ""
    yield "common prefix", {glpi_path: (200, "text/html", ARTIFACT)}, True, ""
    yield "target path", {glpi_path: (200, "text/html", ARTIFACT)}, True, "/glpi"
    yield "missing exact form", {
        path: (200, "text/html", "<title>htmLawed (1.2.9) test</title>")
    }, False, ""
    yield "wrong content type", {path: (200, "text/plain", ARTIFACT)}, False, ""
    yield "content type header confusion", {
        path: (200, "application/json", ARTIFACT, (("X-Example", "text/html"),))
    }, False, ""
    yield "generic catch all", {}, False, "", (200, "text/html", "<html>Welcome</html>")


class DetectorTests(unittest.TestCase):
    def test_affected_fixed_artifacts_routes_and_headers(self):
        with ExitStack() as stack:
            targets, expected, names, servers = [], {}, {}, []
            for fixture in fixtures():
                name, responses, detection, target_path, *fallback = fixture
                server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                servers.append(server)
                stack.callback(server.server_close)
                server.responses = responses
                server.requests = []
                server.fallback = fallback[0] if fallback else (
                    404,
                    "text/plain",
                    "not found",
                )
                Thread(
                    target=server.serve_forever,
                    kwargs={"poll_interval": 0.02},
                    daemon=True,
                ).start()
                stack.callback(server.shutdown)
                targets.append(f"http://127.0.0.1:{server.server_port}{target_path}")
                expected[server.server_port] = detection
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
                "-t",
                str(TEMPLATE),
            ]
            result = subprocess.run(
                command, check=True, capture_output=True, text=True, timeout=120
            )
            actual = {port: False for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                actual[urlsplit(finding["url"]).port] = True

            for port, detection in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], detection)

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertLessEqual(len(server.requests), 2)
                for request_line, headers in server.requests:
                    self.assertEqual(request_line.split()[0], "GET")
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{key}: {value}" for key, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
