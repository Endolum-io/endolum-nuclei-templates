"""Exercise safe VMware vCenter build detectors on loopback."""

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
    for cve in (
        "CVE-2022-22948",
        "CVE-2023-34048",
        "CVE-2024-37079",
        "CVE-2024-38812",
        "CVE-2024-38813",
    )
}
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class Response(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode(errors="replace")
        self.server.requests.append(
            (self.requestline, tuple(self.headers.items()), body)
        )
        status, content_type, response, extra_headers = self.server.response
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for name, value in extra_headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(response.encode())

    def log_message(self, *_args):
        pass


def service_content(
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


def fixture(name, version, build, expected, **kwargs):
    content_type = kwargs.pop("content_type", "text/xml; charset=utf-8")
    extra_headers = kwargs.pop("extra_headers", ())
    return (
        name,
        (200, content_type, service_content(version, build, **kwargs), extra_headers),
        set(expected),
    )


def fixtures():
    c22 = "CVE-2022-22948"
    c23 = "CVE-2023-34048"
    c79 = "CVE-2024-37079"
    c12 = "CVE-2024-38812"
    c13 = "CVE-2024-38813"

    yield fixture("6.5 before 2022 fix", "6.5.0", "18711280", {c22, c23})
    yield fixture("6.5 exact 2022 fix", "6.5.0", "18711281", {c23})
    yield fixture(
        "6.5 Windows excluded only from 2022",
        "6.5.0",
        "18711280",
        {c23},
        os_type="win32-x86",
    )
    yield fixture("6.5 before 2023 fix", "6.5.0", "22499742", {c23})
    yield fixture("6.5 exact 2023 fix", "6.5.0", "22499743", set())
    yield fixture("6.7 before 2022 fix", "6.7.0", "18831048", {c22, c23})
    yield fixture("6.7 exact 2022 fix", "6.7.0", "18831049", {c23})
    yield fixture(
        "6.7 Windows excluded only from 2022",
        "6.7.0",
        "18831048",
        {c23},
        os_type="win32-x86",
    )
    yield fixture("6.7 before 2023 fix", "6.7.0", "22509750", {c23})
    yield fixture("6.7 exact 2023 fix", "6.7.0", "22509751", set())
    yield fixture(
        "7.0 before 2022 fix", "7.0.3", "19480865", {c22, c23, c79, c12, c13}
    )
    yield fixture(
        "7.0 exact 2022 fix", "7.0.3", "19480866", {c23, c79, c12, c13}
    )
    yield fixture(
        "7.0 before 2023 fix", "7.0.3", "22357612", {c23, c79, c12, c13}
    )
    yield fixture("7.0 exact 2023 fix", "7.0.3", "22357613", {c79, c12, c13})
    yield fixture("7.0 before June 2024 fix", "7.0.3", "24026614", {c79, c12, c13})
    yield fixture("7.0 exact June 2024 fix", "7.0.3", "24026615", {c12, c13})
    yield fixture("7.0 before October 2024 fix", "7.0.3", "24322017", {c12, c13})
    yield fixture("7.0 exact October 2024 fix", "7.0.3", "24322018", set())
    yield fixture("8.0 GA", "8.0.0", "20519528", {c23, c79, c12, c13})
    yield fixture("8.0 U1 before 2023 fix", "8.0.1", "22368046", {c23, c79, c12, c13})
    yield fixture("8.0 U1 exact 2023 fix", "8.0.1", "22368047", {c79, c12, c13})
    yield fixture("8.0 U1 before June fix", "8.0.1", "24005164", {c79, c12, c13})
    yield fixture("8.0 U1 exact June fix", "8.0.1", "24005165", {c12, c13})
    yield fixture("8.0 U2 before June fix", "8.0.2", "23929135", {c79, c12, c13})
    yield fixture("8.0 U2 exact June fix", "8.0.2", "23929136", {c12, c13})
    yield fixture("8.0 U2 before October fix", "8.0.2", "24321652", {c12, c13})
    yield fixture("8.0 U2 exact October fix", "8.0.2", "24321653", set())
    yield fixture("8.0 U3 before October fix", "8.0.3", "24322830", {c12, c13})
    yield fixture("8.0 U3 exact October fix", "8.0.3", "24322831", set())
    yield fixture(
        "ESXi host",
        "7.0.3",
        "19480865",
        set(),
        product_line="embeddedEsx",
        api_type="HostAgent",
    )
    yield fixture(
        "product identity mismatch",
        "7.0.3",
        "19480865",
        set(),
        product_line="esx",
    )
    yield fixture("malformed build", "7.0.3", "not-a-build", set())
    yield fixture(
        "content type header confusion",
        "7.0.3",
        "19480865",
        set(),
        content_type="text/plain",
        extra_headers=(("X-Example", "text/xml"),),
    )
    yield fixture(
        "missing AboutInfo",
        "7.0.3",
        "19480865",
        set(),
        include_about=False,
    )
    yield (
        "generic catch all",
        (200, "text/html", "<html>VMware vCenter Server</html>", ()),
        set(),
    )


class DetectorTests(unittest.TestCase):
    def test_build_boundaries_identity_headers_and_request_safety(self):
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
                        self.assertEqual(len(extracted[port][cve]), 1)

            forbidden = ("codex", "openai", "endolum", "customer")
            for server in servers:
                self.assertLessEqual(len(server.requests), len(TEMPLATES))
                for request_line, headers, body in server.requests:
                    self.assertEqual(request_line.split()[0], "POST")
                    self.assertEqual(request_line.split()[1], "/sdk/")
                    self.assertIn("RetrieveServiceContent", body)
                    self.assertNotIn("Authorization", dict(headers))
                    raw = request_line + "\r\n" + "\r\n".join(
                        f"{key}: {value}" for key, value in headers
                    ) + body
                    self.assertFalse(any(token in raw.lower() for token in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
