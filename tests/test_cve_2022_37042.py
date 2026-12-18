"""Exercise the inert Zimbra CVE-2022-37042 handler detector on loopback."""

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


TEMPLATE = Path(__file__).resolve().parents[1] / "cves" / "CVE-2022-37042.yaml"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
        status, content_type, body = self.server.response
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_args):
        pass


def body(title, detail, marker=""):
    return (
        f"<html><head><title>{title}</title></head>"
        f"<body>{detail}{marker}</body></html>"
    )


def fixtures():
    yield "affected 8.8.15 or 9.0 handler", (
        500,
        "text/html; charset=UTF-8",
        body("Error 500 Server Error", "Error 500 Server Error",
             " /service/extension/backup/mboximport"),
    ), True
    yield "fixed P33 or P26 handler", (
        500,
        "text/html; charset=UTF-8",
        body("Error 500 Server Error",
             "HTTP GET requests are not supported by ExtensionDispatcherServlet",
             " /service/extension/backup/mboximport"),
    ), False
    yield "fixed handler without generic title", (
        500,
        "text/html; charset=UTF-8",
        body("Error", "HTTP GET requests are not supported by ExtensionDispatcherServlet",
             " /service/extension/backup/mboximport"),
    ), False
    yield "403 route mitigation", (
        403,
        "text/html; charset=UTF-8",
        body("Error 500 Server Error", "mboximport"),
    ), False
    yield "404 route mitigation", (
        404,
        "text/html; charset=UTF-8",
        body("Error 500 Server Error", "mboximport"),
    ), False
    yield "generic catch all", (
        200,
        "text/html; charset=UTF-8",
        body("Welcome", "Nothing here"),
    ), False


class DetectorTests(unittest.TestCase):
    def test_boundaries_mitigations_and_request_safety(self):
        with ExitStack() as stack:
            targets, expected, names, servers = [], {}, {}, []
            for name, response, matched in fixtures():
                server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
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
                expected[server.server_port] = matched
                names[server.server_port] = name

            temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            hosts = temp / "hosts"
            hosts.write_text("\n".join(targets) + "\n")
            result = subprocess.run(
                [
                    os.environ.get("NUCLEI_BINARY", "nuclei"),
                    "-duc", "-ni", "-jsonl", "-silent", "-no-stdin",
                    "-timeout", "3", "-retries", "0",
                    "-H", f"User-Agent: {USER_AGENT}",
                    "-l", str(hosts), "-t", str(TEMPLATE),
                ],
                check=True, capture_output=True, text=True, timeout=120,
            )
            actual = {port: False for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                port = urlsplit(finding["url"]).port
                actual[port] = True
            for port, matched in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], matched)

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertEqual(len(server.requests), 1)
                request_line, headers = server.requests[0]
                self.assertTrue(request_line.startswith("GET "))
                self.assertEqual(
                    request_line.split()[1],
                    "/service/extension/backup/mboximport",
                )
                raw = request_line + "\r\n" + "\r\n".join(
                    f"{name}: {value}" for name, value in headers
                )
                self.assertFalse(any(token in raw.lower() for token in forbidden))
                self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
