"""Exercise safe HugeGraph and Apache Roller detectors on loopback."""

import json, os, subprocess, tempfile, unittest
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = {
    "CVE-2024-27348": ROOT / "cves" / "CVE-2024-27348.yaml",
    "CVE-2026-129448": ROOT / "cves" / "CVE-2026-129448.yaml",
}
USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
        status, ctype, body = self.server.responses.get(self.path, (404, "text/plain", "not found"))
        self.send_response(status); self.send_header("Content-Type", ctype); self.end_headers()
        self.wfile.write(body.encode())
    def log_message(self, *_): pass

def versions_body(core):
    return json.dumps({"versions": {"version": "v1", "core": core,
                                   "gremlin": "3.5.1", "api": "0.71.0.0"}},
                      separators=(",", ":"))

def hg_case(name, core, expected, *, status2=404, body2='{"exception":"class jakarta.ws.rs.NotFoundException","message":"HTTP 404 Not Found","cause":""}',
            ctype2="application/json", product_ok=True):
    body1 = versions_body(core) if product_ok else '{"versions":{"version":"v1","core":"1.0.0","other":"x"}}'
    return name, {
        "/versions": (200, "application/json;charset=UTF-8", body1),
        "/no-such-path": (status2, ctype2, body2),
    }, set(expected)

def roller_case(name, version, expected, *, path="/", footer="frontpage", product_ok=True):
    if not product_ok:
        body = "<html><body>Powered by <a href=\"http://example.invalid\">Other</a> 6.1.4</body></html>"
    elif footer == "frontpage":
        body = ("<html><body><div id=\"footer\">Powered by <a href=\"http://roller.apache.org\">"
                f"Apache Roller</a> {version}</div></body></html>")
    else:
        body = ("<html><body>Powered by <a href=\"http://roller.apache.org\">"
                f"Apache Roller Weblogger</a> Version {version} (r12345)</body></html>")
    return name, {path: (200, "text/html; charset=UTF-8", body)}, set(expected)

def fixtures():
    yield hg_case("HugeGraph 1.0.0 affected", "1.0.0", {"CVE-2024-27348"})
    yield hg_case("HugeGraph 1.2.0 affected", "1.2.0", {"CVE-2024-27348"})
    yield hg_case("HugeGraph 1.3.0 fixed", "1.3.0", set())
    yield hg_case("HugeGraph 0.12.0 before range", "0.12.0", set())
    yield hg_case("HugeGraph 2.0.0 after range", "2.0.0", set())
    yield hg_case("HugeGraph auth enabled 401", "1.2.0", set(), status2=401,
                  body2='{"exception":"class jakarta.ws.rs.NotAuthorizedException","message":"Authentication credentials are required","cause":""}')
    yield hg_case("HugeGraph missing version", "", set(), product_ok=False)
    yield hg_case("HugeGraph malformed version", "1.2", set())
    yield hg_case("HugeGraph wrong 404 product", "1.2.0", set(),
                  body2='{"exception":"class other.NotFoundException","message":"HTTP 404 Not Found","cause":""}')
    yield hg_case("HugeGraph catch all 200", "1.2.0", set(), status2=200,
                  body2="<html>Welcome</html>", ctype2="text/html")
    yield roller_case("Roller 4.0.0 affected", "4.0.0", {"CVE-2026-129448"})
    yield roller_case("Roller 6.1.4 affected", "6.1.4", {"CVE-2026-129448"})
    yield roller_case("Roller 6.1.5 fixed", "6.1.5", set())
    yield roller_case("Roller 6.1.6 later fixed", "6.1.6", set())
    yield roller_case("Roller 3.9.9 before range", "3.9.9", set())
    yield roller_case("Roller Weblogger footer affected", "6.1.4", {"CVE-2026-129448"}, footer="weblogger")
    yield roller_case("Roller /roller/ prefix affected", "6.1.4", {"CVE-2026-129448"}, path="/roller/")
    yield roller_case("Roller unrelated product", "6.1.4", set(), product_ok=False)
    yield roller_case("Roller malformed version", "6.1", set())
    yield ("Roller generic catch all", {"/": (200, "text/html", "<html>Welcome</html>")}, set())

class Tests(unittest.TestCase):
    def test_boundaries_product_and_safety(self):
        with ExitStack() as stack:
            targets, expected, names, servers = [], {}, {}, []
            for name, responses, exp in fixtures():
                s = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
                servers.append(s); stack.callback(s.server_close)
                s.responses = responses; s.requests = []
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
            result = subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=180)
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
                self.assertLessEqual(len(s.requests), 4)
                for line, headers in s.requests:
                    self.assertTrue(line.startswith("GET "))
                    self.assertNotIn("Authorization", {k for k, _ in headers})
                    raw = line + "\r\n" + "\r\n".join(f"{k}: {v}" for k, v in headers)
                    self.assertFalse(any(tok in raw.lower() for tok in forbidden))
                    self.assertIn(("User-Agent", USER_AGENT), headers)

if __name__ == "__main__":
    unittest.main()
