"""Exercise the safe Bitbucket CVE-2022-36804 detector on loopback."""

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
    / "CVE-2022-36804.yaml"
)
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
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


def bitbucket(version, prefix="", *, public_repos=1, properties=None):
    props = properties or {
        "version": version,
        "buildNumber": version.replace(".", "") + "001",
        "buildDate": "1660000000000",
        "displayName": "Bitbucket",
    }
    repos = {
        "size": public_repos,
        "limit": 1,
        "isLastPage": True,
        "values": (
            [{"slug": "public", "project": {"key": "PUB"}}]
            if public_repos
            else []
        ),
    }
    return {
        f"{prefix}/rest/api/1.0/application-properties": (
            200,
            "application/json",
            json.dumps(props),
        ),
        f"{prefix}/rest/api/latest/repos?limit=1": (
            200,
            "application/json",
            json.dumps(repos),
        ),
    }


def fixtures():
    for version, affected in (
        ("6.10.17", False),
        ("7.0.0", True),
        ("7.6.16", True),
        ("7.6.17", False),
        ("7.7.0", True),
        ("7.17.9", True),
        ("7.17.10", False),
        ("7.18.0", True),
        ("7.21.3", True),
        ("7.21.4", False),
        ("8.0.2", True),
        ("8.0.3", False),
        ("8.1.2", True),
        ("8.1.3", False),
        ("8.2.1", True),
        ("8.2.2", False),
        ("8.3.0", True),
        ("8.3.1", False),
        ("8.4.0", False),
    ):
        yield f"Bitbucket {version}", bitbucket(version), affected, ""

    yield "no public repository", bitbucket("7.21.3", public_repos=0), False, ""
    yield "missing product proof", bitbucket(
        "7.21.3",
        properties={"version": "7.21.3", "displayName": "Bitbucket"},
    ), False, ""
    yield "common prefix", bitbucket("8.3.0", "/bitbucket"), True, ""
    yield "target path", bitbucket("8.3.0", "/bitbucket"), True, "/bitbucket"
    confused = bitbucket("8.3.0")
    status, _content_type, body = confused["/rest/api/1.0/application-properties"]
    confused["/rest/api/1.0/application-properties"] = (
        status,
        "text/plain",
        body,
        (("X-Example", "application/json"),),
    )
    yield "content type header confusion", confused, False, ""
    yield "generic catch all", {}, False, "", (
        200,
        "text/html",
        "<html>Bitbucket</html>",
    )


class DetectorTests(unittest.TestCase):
    def test_boundaries_prerequisite_routes_and_headers(self):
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
            versions = {port: set() for port in expected}
            for line in result.stdout.splitlines():
                finding = json.loads(line)
                port = urlsplit(finding["url"]).port
                actual[port] = True
                versions[port].update(finding.get("extracted-results") or [])

            for port, detection in expected.items():
                with self.subTest(fixture=names[port]):
                    self.assertEqual(actual[port], detection)
                    if detection:
                        self.assertEqual(len(versions[port]), 1)

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertLessEqual(len(server.requests), 4)
                for request_line, headers in server.requests:
                    self.assertEqual(request_line.split()[0], "GET")
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{key}: {value}" for key, value in headers
                    )
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
