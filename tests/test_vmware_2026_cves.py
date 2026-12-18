"""Exercise safe VMware vCenter/ESXi 2026 build detectors on loopback."""

import json, os, subprocess, tempfile, unittest
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = {c: ROOT / "cves" / f"{c}.yaml" for c in (
    "CVE-2026-123903", "CVE-2026-123890", "CVE-2026-41709")}
USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
ALL = set(TEMPLATES)
VC = {"CVE-2026-123903", "CVE-2026-123890"}

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n).decode(errors="replace")
        self.server.requests.append((self.requestline, tuple(self.headers.items()), body))
        status, ctype, response, headers = self.server.response
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        for k, v in headers: self.send_header(k, v)
        self.end_headers(); self.wfile.write(response.encode())
    def log_message(self, *_): pass

def service(version, build, *, product="vcenter", include_about=True, os_type="linux-x64"):
    if product == "vcenter":
        name = "VMware vCenter Server"; line = "vpx"; api = "VirtualCenter"
        full = f"VMware vCenter Server {version} build-{build}"
    else:
        name = "VMware ESXi"; line = "embeddedEsx"; api = "HostAgent"
        full = f"VMware ESXi {version} build-{build}"
    about = "" if not include_about else f"""
        <about><name>{name}</name><fullName>{full}</fullName>
        <vendor>VMware, Inc.</vendor><version>{version}</version>
        <build>{build}</build><osType>{os_type}</osType>
        <productLineId>{line}</productLineId><apiType>{api}</apiType>
        <apiVersion>{version}</apiVersion></about>"""
    return f"""<?xml version="1.0" encoding="UTF-8"?>
    <soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
      <soapenv:Body><RetrieveServiceContentResponse xmlns="urn:vim25">
      <returnval><rootFolder type="Folder">group-d1</rootFolder>{about}</returnval>
      </RetrieveServiceContentResponse></soapenv:Body></soapenv:Envelope>"""

def fixture(name, version, build, expected, **kw):
    ctype = kw.pop("content_type", "text/xml; charset=utf-8")
    headers = kw.pop("headers", ())
    return name, (200, ctype, service(version, build, **kw), headers), set(expected)

def fixtures():
    c1, c2, esx = "CVE-2026-123903", "CVE-2026-123890", "CVE-2026-41709"
    yield fixture("vCenter 9.1.0 before both", "9.1.0", "25000000", {c1, c2})
    yield fixture("vCenter 9.1.1.0200 fixes 123890", "9.1.1", "25901347", {c1})
    yield fixture("vCenter 9.1.2 fixes both", "9.1.2", "25946533", set())
    yield fixture("vCenter 9.0.2.0200 fixes 123890", "9.0.2", "25901331", {c1})
    yield fixture("vCenter 9.0.2.0300 fixes both", "9.0.2", "25937208", set())
    yield fixture("vCenter 9.0.2 one below", "9.0.2", "25901330", {c1, c2})
    yield fixture("vCenter 8.0 before U3m", "8.0.3", "25934263", {c1, c2})
    yield fixture("vCenter 8.0 U3m fixes both", "8.0.3", "25934264", set())
    yield fixture("vCenter 8.0 older", "8.0.2", "23929135", {c1, c2})
    yield fixture("ESXi 9.1 before fix", "9.1.0", "25370932", {esx}, product="esxi")
    yield fixture("ESXi 9.1 exact fix", "9.1.0", "25370933", set(), product="esxi")
    yield fixture("ESXi 9.0 before fix", "9.0.2", "25595024", {esx}, product="esxi")
    yield fixture("ESXi 9.0 exact fix", "9.0.2", "25595025", set(), product="esxi")
    yield fixture("ESXi 8.0 before fix", "8.0.3", "25429388", {esx}, product="esxi")
    yield fixture("ESXi 8.0 exact fix", "8.0.3", "25429389", set(), product="esxi")
    yield fixture("ESXi 7.0 outside branches", "7.0.3", "22000000", set(), product="esxi")
    yield fixture("ESXi not matched by vCenter templates", "9.1.0", "25000000", {esx}, product="esxi")
    yield fixture("vCenter not matched by ESXi template", "9.1.0", "25000000", {c1, c2})
    yield fixture("malformed build", "9.1.0", "not-a-build", set())
    yield fixture("missing about", "9.1.0", "25000000", set(), include_about=False)
    yield fixture("content type confusion", "9.1.0", "25000000", set(),
                  content_type="text/plain", headers=(("X-Example", "text/xml"),))
    yield ("generic catch all", (200, "text/html", "<html>VMware vCenter Server</html>", ()), set())

class Tests(unittest.TestCase):
    def test_boundaries_product_and_request_safety(self):
        with ExitStack() as stack:
            targets, expected, names, servers = [], {}, {}, []
            for name, response, findings in fixtures():
                s = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
                servers.append(s); stack.callback(s.server_close)
                s.response = response; s.requests = []
                Thread(target=s.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
                stack.callback(s.shutdown)
                targets.append(f"http://127.0.0.1:{s.server_port}")
                expected[s.server_port] = findings; names[s.server_port] = name
            temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            hosts = temp / "hosts"; hosts.write_text("\n".join(targets) + "\n")
            cmd = [os.environ.get("NUCLEI_BINARY", "nuclei"), "-duc", "-ni", "-jsonl",
                   "-silent", "-no-stdin", "-timeout", "3", "-retries", "0",
                   "-H", f"User-Agent: {USER_AGENT}", "-l", str(hosts)]
            for t in TEMPLATES.values(): cmd.extend(("-t", str(t)))
            result = subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=180)
            actual = {p: set() for p in expected}; extracted = {p: [] for p in expected}
            for line in result.stdout.splitlines():
                f = json.loads(line); p = urlsplit(f["url"]).port
                actual[p].add(f["template-id"]); extracted[p].append(f.get("extracted-results") or [])
            for p, findings in expected.items():
                with self.subTest(fixture=names[p]):
                    self.assertEqual(actual[p], findings)
                    if findings: self.assertTrue(all(extracted[p]))
            forbidden = ("codex", "openai", "endolum", "customer")
            for s in servers:
                self.assertGreaterEqual(len(s.requests), 0)
                self.assertLessEqual(len(s.requests), len(TEMPLATES))
                for request_line, headers, body in s.requests:
                    self.assertTrue(request_line.startswith("POST /sdk/ "))
                    self.assertNotIn("Authorization", {k for k, _ in headers})
                    self.assertIn("RetrieveServiceContent", body)
                    raw = request_line + "\r\n" + "\r\n".join(f"{k}: {v}" for k, v in headers)
                    self.assertFalse(any(tok in raw.lower() for tok in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)

if __name__ == "__main__":
    unittest.main()
