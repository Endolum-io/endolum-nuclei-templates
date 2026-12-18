"""Exercise the safe XWiki CVE-2025-24893 detector on loopback."""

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
TEMPLATE = ROOT / "cves" / "CVE-2025-24893.yaml"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
VULNERABLE_SOURCE = """#set ($discard = $response.setContentType('application/rss+xml'))
$xwiki.feed.getFeedOutput($feed, 'rss_2.0')"""
FIXED_SOURCE = """#rawResponse($xwiki.feed.getFeedOutput($feed, 'rss_2.0'), 'application/rss+xml')"""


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


def xwiki(version, prefix="", *, source=VULNERABLE_SOURCE, namespace="http://www.xwiki.org", page="Main.SolrSearchMacros"):
    root = f'<xwiki xmlns="{namespace}"><version>{version}</version></xwiki>'
    page_body = (
        f'<page xmlns="{namespace}"><fullName>{page}</fullName>'
        f'<content>{{{{velocity}}}}{source}{{{{/velocity}}}}</content></page>'
    )
    return {
        f"{prefix}/rest/": (200, "application/xml; charset=utf-8", root),
        f"{prefix}/rest/wikis/xwiki/spaces/Main/pages/{page.split('.')[-1]}": (
            200,
            "application/xml; charset=utf-8",
            page_body,
        ),
    }


def fixtures():
    for version, detected in (
        ("5.2.4", False),
        ("5.3-milestone-1", False),
        ("5.3-milestone-2", True),
        ("5.3-rc-1", True),
        ("5.3.0", True),
        ("14.10.22", True),
        ("15.10.10", True),
        ("15.10.11-rc-1", True),
        ("15.10.11", False),
        ("16.0.0-rc-1", True),
        ("16.0.0", True),
        ("16.4.0", True),
        ("16.4.1-rc-1", True),
        ("16.4.1", False),
        ("16.5.0-rc-1", False),
        ("17.0.0", False),
    ):
        page_name = "Main.SolrSearch" if version.startswith("5.") else "Main.SolrSearchMacros"
        yield version, xwiki(version, page=page_name), detected, ""

    yield "default context", xwiki("15.10.10", "/xwiki"), True, ""
    yield "target context", xwiki("16.4.0", "/custom"), True, "/custom"
    yield "vendor workaround", xwiki("15.10.10", source=FIXED_SOURCE), False, ""
    yield "wrong page", xwiki("15.10.10", page="Main.OtherPage"), False, ""
    yield "wrong namespace", xwiki("15.10.10", namespace="http://example.invalid"), False, ""
    yield "malformed version", xwiki("current"), False, ""
    confused = xwiki("15.10.10")
    status, _content_type, body = confused["/rest/"]
    confused["/rest/"] = (
        status,
        "text/html",
        body,
        (("X-Example", "application/xml"),),
    )
    yield "header confusion", confused, False, ""
    yield "off origin redirect", {
        "/rest/": (
            302,
            "application/xml",
            '<xwiki xmlns="http://www.xwiki.org"><version>15.10.10</version></xwiki>',
            (("Location", "https://example.invalid/rest/"),),
        )
    }, False, ""
    yield "catch all", {}, False, "", (
        200,
        "text/html",
        "<html><body>XWiki 15.10.10 Main.SolrSearchMacros</body></html>",
    )


class DetectorTests(unittest.TestCase):
    def test_boundaries_routes_patch_state_and_headers(self):
        with ExitStack() as stack:
            targets, expected, names, servers = [], {}, {}, []
            for fixture in fixtures():
                name, responses, detected, target_path, *fallback = fixture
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
                expected[server.server_port] = detected
                names[server.server_port] = name

            temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            hosts = temp / "hosts"
            hosts.write_text("\n".join(targets) + "\n")
            result = subprocess.run(
                [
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
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=120,
            )
            findings = {port: [] for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                findings[urlsplit(finding["url"]).port].append(finding)

            for port, detected in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(bool(findings[port]), detected)
                    if detected:
                        self.assertEqual(len(findings[port]), 1)
                        self.assertEqual(len(findings[port][0].get("extracted-results") or []), 1)

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertLessEqual(len(server.requests), 9)
                for request_line, headers in server.requests:
                    self.assertEqual(request_line.split()[0], "GET")
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{name}: {value}" for name, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
