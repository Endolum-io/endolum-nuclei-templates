"""Exercise the WordPress backlog candidate detectors on loopback HTTP."""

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


TEMPLATE_DIR = Path(__file__).resolve().parents[1] / "cves"
CASES = [{'cve': 'CVE-2026-109900', 'slug': 'melapress-role-editor', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Melapress Role Editor', 'aff': '1.3.0', 'fix': '1.4.0', 'low': None}, {'cve': 'CVE-2026-110009', 'slug': 'unzer-payments', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Unzer Payments', 'aff': '2.2.1', 'fix': '2.2.2', 'low': None}, {'cve': 'CVE-2026-110811', 'slug': 'trust-payments-gateway-3ds2', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Trust Payments Gateway for WooCommerce (JavaScript Library)', 'aff': '1.3.8', 'fix': '1.3.9', 'low': None}, {'cve': 'CVE-2026-110960', 'slug': 'auth-armor-passwordless-login', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Auth Armor – Passwordless Login', 'aff': '1.0.3', 'fix': '1.0.4', 'low': None}, {'cve': 'CVE-2026-110963', 'slug': 'userplace-member-subscription-restriction-payments', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Userplace - Member Subscription, Restriction & Payments', 'aff': '1.2.0', 'fix': '1.2.1', 'low': None}, {'cve': 'CVE-2026-114432', 'slug': 'contact-form-7', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Contact Form 7', 'aff': '6.2.3', 'fix': '6.2.4', 'low': '6.1.9'}, {'cve': 'CVE-2026-115213', 'slug': 'node-wpapi-auth', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'EASY-JS-WPAPI Client HANDLE for the WordPress REST-API', 'aff': '2.0', 'fix': '2.1', 'low': None}, {'cve': 'CVE-2026-115237', 'slug': 'grand-job', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Grand Job', 'aff': '1.2.1', 'fix': '1.2.2', 'low': None}, {'cve': 'CVE-2026-115252', 'slug': 'confection', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Confection WordPress Cable', 'aff': '0.4.7', 'fix': '0.4.8', 'low': '0.3.9'}, {'cve': 'CVE-2026-115733', 'slug': 'printaura-woocommerce-api', 'kind': 'plugin', 'file': 'README.txt', 'marker': 'Printaura-Woocommerce', 'aff': '4.0.2', 'fix': '4.0.3', 'low': None}, {'cve': 'CVE-2026-115734', 'slug': 'pay-with-a-tweet', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Pay with a tweet', 'aff': '1.0.5', 'fix': '1.0.6', 'low': None}, {'cve': 'CVE-2026-115735', 'slug': 'somatic-framework', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Somatic Framework', 'aff': '1.8.14', 'fix': '1.8.15', 'low': None}, {'cve': 'CVE-2026-116528', 'slug': 'chargely-free-subscriptions-for-woocommerce', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Chargely Free Subscriptions For Woocommernce', 'aff': '1.0', 'fix': '1.1', 'low': None}, {'cve': 'CVE-2026-119077', 'slug': 'elex-helpdesk-customer-support-ticket-system', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'ELEX WordPress HelpDesk & Customer Ticketing System', 'aff': '3.3.9', 'fix': '3.4.0', 'low': None}, {'cve': 'CVE-2026-119506', 'slug': 'acf-frontend-form-element', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'ACF Frontend Admin by DynamiApps', 'aff': '3.30.1', 'fix': '3.30.2', 'low': None}, {'cve': 'CVE-2026-120522', 'slug': 'cloud-storage-manager', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Cloud Storage Manager for Fluent Forms – Google Drive, Dropbox, OneDrive, S3 Uploads', 'aff': '1.2.0', 'fix': '1.2.5', 'low': None}, {'cve': 'CVE-2026-121497', 'slug': 'askany', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'AskAny – AI Chatbot with RAG, Live Agent and Order Tracking', 'aff': '2.1.1', 'fix': '2.2.0', 'low': None}, {'cve': 'CVE-2026-123695', 'slug': 'ultimate-security-for-woocommerce', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Security For WooCommerce', 'aff': '1.0.16', 'fix': '1.0.17', 'low': None}, {'cve': 'CVE-2026-124415', 'slug': 'alex-reservations', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Alex Reservations – Restaurant Reservations, Tables & White-Label Booking System', 'aff': '2.4.8', 'fix': '2.4.9', 'low': None}, {'cve': 'CVE-2026-124763', 'slug': 'am-wishlist', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Wishlist for Woocommerce', 'aff': '1.1.0', 'fix': '1.1.1', 'low': None}, {'cve': 'CVE-2026-124814', 'slug': 'ultimate-addons-for-elementor-forms', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Ultimate Addons for Elementor Forms', 'aff': '1.0.7', 'fix': '1.0.8', 'low': None}, {'cve': 'CVE-2026-124815', 'slug': 'clockify-lite', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Clockinator Lite', 'aff': '1.0.9', 'fix': '1.1.0', 'low': None}, {'cve': 'CVE-2026-124822', 'slug': 'easy-file-uploader', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Easy DragDrop File Uploader', 'aff': '1.1.9', 'fix': '1.1.10', 'low': None}, {'cve': 'CVE-2026-124833', 'slug': 'ahime-image-printer', 'kind': 'plugin', 'file': 'README.txt', 'marker': 'Ahime Image Printer', 'aff': '1.0.0', 'fix': '1.0.1', 'low': None}, {'cve': 'CVE-2026-124970', 'slug': 'wp-base-booking-of-appointments-services-and-events', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'WP BASE Booking of Appointments, Services and Events', 'aff': '6.5.2', 'fix': '6.6.1', 'low': None}, {'cve': 'CVE-2026-124990', 'slug': 'learning-management-system', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Masteriyo LMS – LMS Course Builder, Quizzes & Certificates', 'aff': '3.5.1', 'fix': '3.5.2', 'low': None}, {'cve': 'CVE-2026-125055', 'slug': 'chatterbug-forms', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Chatterbug Forms – Fast, Flexible WordPress Form Builder', 'aff': '1.0.2', 'fix': '1.1', 'low': None}, {'cve': 'CVE-2026-125769', 'slug': 'advanced-form-integration', 'kind': 'plugin', 'file': 'README.txt', 'marker': 'Advanced Form Integration — Connect Forms to 300+ Apps', 'aff': '2.11.3', 'fix': '2.11.5', 'low': None}, {'cve': 'CVE-2026-125795', 'slug': 'estatik', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Estatik Real Estate Plugin', 'aff': '4.3.6', 'fix': '4.3.7', 'low': None}, {'cve': 'CVE-2026-125851', 'slug': 'hotel-booking-lite', 'kind': 'theme', 'file': 'style.css', 'marker': 'Theme Name: Hotel Booking Lite', 'aff': '2.5.2', 'fix': '2.5.3', 'low': None}, {'cve': 'CVE-2026-125855', 'slug': 'elex-helpdesk-customer-support-ticket-system', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'ELEX WordPress HelpDesk & Customer Ticketing System', 'aff': '3.3.9', 'fix': '3.4.0', 'low': None}, {'cve': 'CVE-2026-127021', 'slug': 'flamix-bitrix24-and-woo-products-sync', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Flamix: Bitrix24 and WooCommerce Products Sync', 'aff': '1.6.9', 'fix': '1.7.0', 'low': None}, {'cve': 'CVE-2026-127048', 'slug': 'lazy-blocks', 'kind': 'plugin', 'file': 'readme.md', 'marker': 'Custom Blocks Constructor - Lazy Blocks', 'aff': '2.5.3', 'fix': '3.0.0', 'low': None}, {'cve': 'CVE-2026-128851', 'slug': 'probono-form-basic', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Probono Form Basic', 'aff': '1.3.2', 'fix': '1.3.3', 'low': None}, {'cve': 'CVE-2026-129048', 'slug': 'wp-photo-album-plus', 'kind': 'plugin', 'file': 'changelog.txt', 'marker': 'WP Photo Album Plus Changelog', 'aff': '9.3.06', 'fix': '9.3.07', 'low': None}, {'cve': 'CVE-2026-19907', 'slug': 'shipo', 'kind': 'plugin', 'file': 'readme.txt', 'marker': 'Shipo', 'aff': '1.8.0', 'fix': '1.8.1', 'low': '1.5.9'}, {'cve': 'CVE-2026-78287', 'slug': 'staggs', 'kind': 'plugin', 'file': 'README.txt', 'marker': 'STAGGS - Product Configurator Toolkit', 'aff': '3.3.0', 'fix': '3.4.0', 'low': None}]
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
OLD_MARKERS = {
    "CVE-2026-110811": "Trust Payments Gateway (3DS2)",
    "CVE-2026-110963": "Userplace - Membership Subscription, Restriction & Payments",
    "CVE-2026-115213": "JAVASCRIPT CLIENT HANDLE for the WP REST-API",
    "CVE-2026-119077": "ELEX HelpDesk & Customer Ticketing System",
    "CVE-2026-119506": "Frontend Admin by DynamiApps",
    "CVE-2026-120522": "Cloud Storage Manager for Fluent Forms",
    "CVE-2026-121497": "AskAny - AI-Powered Chat Assistant",
    "CVE-2026-124415": "Alex Reservations: Smart Restaurant Booking",
    "CVE-2026-124815": "Clockify Lite",
    "CVE-2026-124990": (
        "Best WordPress Learning Management System (LMS) & Online Course Builder - Masteriyo"
    ),
    "CVE-2026-125769": "AFI - The Easiest Integration Plugin",
    "CVE-2026-125795": "Estatik",
    "CVE-2026-125855": "ELEX HelpDesk & Customer Ticketing System",
    "CVE-2026-127048": "Lazy Blocks - Gutenberg Blocks Constructor",
    "CVE-2026-78287": "Staggs - Product configurator for WooCommerce",
}


class Response(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.requestline, tuple(self.headers.items())))
        self.send_response(self.server.status)
        self.send_header("Content-Type", self.server.content_type)
        for name, value in self.server.extra_headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(self.server.body.encode())

    def log_message(self, *_args):
        pass


def readme_body(case, version, marker=None):
    marker = marker or case["marker"]
    cve = case["cve"]
    if cve == "CVE-2026-125795":
        return (
            f"==={marker}===\n"
            "Stable tag: trunk\n\n"
            f"= {version} (January 1, 2026) =\n"
        )
    if cve == "CVE-2026-129048":
        return (
            f"{marker}\n\n"
            f"= {version} =\n\n"
            "* Security fix.\n"
        )
    if case["kind"] == "theme":
        return (
            "@charset \"UTF-8\";\n"
            f"{marker}\n"
            f"Version: {version}\n"
        )
    if case["file"].endswith(".md"):
        return f"# {marker}\n\n* Stable tag: {version}\n"
    return f"=== {marker} ===\nContributors: example\nStable tag: {version}\nLicense: GPLv2\n"


def fixtures(case):
    malformed = "trunk"
    if case["cve"] == "CVE-2026-125795":
        malformed = "4.3.x"
    elif case["cve"] == "CVE-2026-129048":
        malformed = "9.3.x"
    elif case["kind"] == "theme":
        malformed = "x.y"
    ctype = "text/css" if case["kind"] == "theme" else "text/plain; charset=utf-8"
    rows = [
        ("affected", 200, ctype, readme_body(case, case["aff"]), (), True),
        ("fixed", 200, ctype, readme_body(case, case["fix"]), (), False),
        ("malformed version", 200, ctype, readme_body(case, malformed), (), False),
        ("wrong product marker", 200, ctype, readme_body(case, case["aff"], marker="Other Product"), (), False),
        ("wrong media type", 200, "text/html; charset=utf-8", readme_body(case, case["aff"]), (), False),
        ("wrong status", 404, ctype, readme_body(case, case["aff"]), (), False),
        ("off origin redirect", 302, ctype, readme_body(case, case["aff"]), (("Location", "https://example.invalid/"),), False),
    ]
    if case["low"]:
        rows.insert(1, ("below lower bound", 200, ctype, readme_body(case, case["low"]), (), False))
    if case["cve"] in OLD_MARKERS:
        rows.insert(
            1,
            (
                "older title variant",
                200,
                ctype,
                readme_body(case, case["aff"], marker=OLD_MARKERS[case["cve"]]),
                (),
                True,
            ),
        )
    return rows


def request_path(case):
    if case["kind"] == "theme":
        return f"/wp-content/themes/{case['slug']}/{case['file']}"
    return f"/wp-content/plugins/{case['slug']}/{case['file']}"


class DetectorTests(unittest.TestCase):
    def test_wordpress_backlog_detectors(self):
        for case in CASES:
            with self.subTest(cve=case["cve"]):
                template = TEMPLATE_DIR / f"{case['cve']}.yaml"
                with ExitStack() as stack:
                    targets = []
                    expected = {}
                    names = {}
                    servers = []
                    for name, status, ctype, body, headers, detect in fixtures(case):
                        server = ThreadingHTTPServer(("127.0.0.1", 0), Response)
                        stack.callback(server.server_close)
                        server.status = status
                        server.content_type = ctype
                        server.body = body
                        server.extra_headers = headers
                        server.requests = []
                        servers.append(server)
                        Thread(
                            target=server.serve_forever,
                            kwargs={"poll_interval": 0.02},
                            daemon=True,
                        ).start()
                        stack.callback(server.shutdown)
                        targets.append(f"http://127.0.0.1:{server.server_port}")
                        expected[server.server_port] = detect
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
                        str(template),
                    ]
                    result = subprocess.run(
                        command,
                        check=True,
                        capture_output=True,
                        text=True,
                        timeout=120,
                    )
                    actual = {port: False for port in expected}
                    for line in result.stdout.splitlines():
                        finding = json.loads(line)
                        port = urlsplit(finding["url"]).port
                        self.assertFalse(actual[port], (case["cve"], names[port]))
                        actual[port] = True
                        self.assertTrue(finding.get("extracted-results"), (case["cve"], names[port]))

                    for port, detect in expected.items():
                        self.assertEqual(actual[port], detect, (case["cve"], names[port]))

                    path = request_path(case)
                    forbidden = ("codex", "openai", "endolum")
                    for server in servers:
                        self.assertEqual(len(server.requests), 1, (case["cve"], names[server.server_port]))
                        request_line, headers = server.requests[0]
                        self.assertEqual(request_line, f"GET {path} HTTP/1.1")
                        raw = "\r\n".join(
                            f"{name}: {value}" for name, value in headers
                        )
                        self.assertFalse(any(token in raw.lower() for token in forbidden))
                        self.assertIn(("User-Agent", USER_AGENT), headers)


if __name__ == "__main__":
    unittest.main()
