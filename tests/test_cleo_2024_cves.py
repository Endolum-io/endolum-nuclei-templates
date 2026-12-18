"""Exercise the safe Cleo 2024 version detectors on loopback."""

import json, os, subprocess, tempfile, unittest
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

TEMPLATE_DIR = Path(__file__).resolve().parents[1] / "cves"
TEMPLATES = {c: TEMPLATE_DIR / f"{c}.yaml" for c in ("CVE-2024-50623", "CVE-2024-55956")}
USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
        status, content_type, body, headers = self.server.response
        self.send_response(status)
        if content_type: self.send_header("Content-Type", content_type)
        for k, v in headers: self.send_header(k, v)
        self.end_headers(); self.wfile.write(body.encode())
    def log_message(self, *_): pass

def fixtures():
    for version, expected in (
        ("5.8.0.20", {"CVE-2024-50623", "CVE-2024-55956"}),
        ("5.8.0.21", {"CVE-2024-55956"}),
        ("5.8.0.23", {"CVE-2024-55956"}),
        ("5.8.0.24", set()),
        ("5.9.0.0", set()),
        ("5.7.9.9", {"CVE-2024-50623", "CVE-2024-55956"}),
    ):
        yield f"Cleo {version}", (200, "text/html",
            "", (("Server", f"Cleo Harmony/{version}"),)), expected
    yield "VLTrader product", (200, "text/html", "", (("Server", "Cleo VLTrader/5.8.0.20"),)), {"CVE-2024-50623", "CVE-2024-55956"}
    yield "LexiCom product", (200, "text/plain", "", (("Server", "Cleo LexiCom/5.8.0.23"),)), {"CVE-2024-55956"}
    yield "unrelated Cleo header", (200, "text/html", "", (("Server", "Cleo Other/5.8.0.20"),)), set()
    yield "unrelated product", (200, "text/html", "", (("Server", "OtherServer/5.8.0.20"),)), set()
    yield "malformed", (200, "text/html", "", (("Server", "Cleo Harmony/5.8"),)), set()
    yield "missing", (200, "text/html", "", ()), set()
    yield "catch all", (200, "text/html", "<html>Welcome</html>", ()), set()

class Tests(unittest.TestCase):
    def test_boundaries_product_and_safety(self):
        with ExitStack() as stack:
            targets, expected, names, servers = [], {}, {}, []
            for name, resp, exp in fixtures():
                s = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
                servers.append(s); stack.callback(s.server_close)
                s.response = resp; s.requests = []
                Thread(target=s.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
                stack.callback(s.shutdown)
                targets.append(f"http://127.0.0.1:{s.server_port}")
                expected[s.server_port] = set(exp); names[s.server_port] = name
            temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            hosts = temp / "hosts"; hosts.write_text("\n".join(targets) + "\n")
            cmd = [os.environ.get("NUCLEI_BINARY", "nuclei"), "-duc", "-ni", "-jsonl", "-silent",
                   "-no-stdin", "-timeout", "3", "-retries", "0",
                   "-H", f"User-Agent: {USER_AGENT}", "-l", str(hosts)]
            for t in TEMPLATES.values(): cmd.extend(("-t", str(t)))
            result = subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=120)
            actual = {p: set() for p in expected}; extracted = {p: [] for p in expected}
            for line in result.stdout.splitlines():
                f = json.loads(line); p = urlsplit(f["url"]).port
                actual[p].add(f["template-id"]); extracted[p].append(f.get("extracted-results") or [])
            for p, exp in expected.items():
                with self.subTest(fixture=names[p]):
                    self.assertEqual(actual[p], exp)
                    if exp: self.assertTrue(all(extracted[p]))
            forbidden = ("codex", "openai", "endolum", "customer")
            for s in servers:
                self.assertGreaterEqual(len(s.requests), 1)
                self.assertLessEqual(len(s.requests), len(TEMPLATES))
                for line, headers in s.requests:
                    self.assertTrue(line.startswith("GET /Synchronization "))
                    self.assertNotIn("VLSync", {k for k, _ in headers})
                    raw = line + "\r\n" + "\r\n".join(f"{k}: {v}" for k, v in headers)
                    self.assertFalse(any(tok in raw.lower() for tok in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)

if __name__ == "__main__":
    unittest.main()
