"""Check the local NFS audit against procfs and dpkg fixtures."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml


TEMPLATE = Path(__file__).resolve().parents[1] / "host-audits/CVE-2026-99362.yaml"
DOCUMENT = yaml.safe_load(TEMPLATE.read_text())
SOURCE = DOCUMENT["code"][0]["source"]


def fixture(root, *, suite="trixie", version="6.12.113-1", running=None,
            release=None, source="linux-signed-amd64",
            status="install ok installed", threads="8", versions="+3 +4.1 +4.2",
            ports="tcp 2049\ntcp6 2049", tainted="0", distro="debian", unsigned=False):
    if release is None:
        if distro == "ubuntu":
            release = version.rsplit(".", 1)[0] + "-generic"
        else:
            release = version.split("-")[0] + "+deb13-amd64"
    package = "linux-image-" + release
    if unsigned:
        package = "linux-image-unsigned-" + release if distro == "ubuntu" else package + "-unsigned"
    files = {
        "etc/os-release": f"ID={distro}\nVERSION_CODENAME={suite}",
        "proc/fs/nfsd/threads": threads,
        "proc/fs/nfsd/versions": versions,
        "proc/fs/nfsd/portlist": ports,
        "proc/sys/kernel/tainted": tainted,
        "proc/sys/kernel/osrelease": release,
        "proc/sys/kernel/version": f"#1 SMP PREEMPT_DYNAMIC Debian {running or version} (2026-11-01)",
        "proc/version_signature": f"Ubuntu {running or version}-generic 7.0.0",
        "var/lib/dpkg/status": (
            f"Package: {package}\nStatus: {status}\nArchitecture: amd64\n"
            f"Source: {source}\nVersion: {version}\nMaintainer: Debian Kernel Team\n"
            "Description: Kernel image for this fixture\n"
        ),
    }
    for name, contents in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents + "\n")


class NfsAuditTests(unittest.TestCase):
    def test_host_evidence(self):
        namespace = {"__name__": "fixture"}
        exec(compile(SOURCE, str(TEMPLATE), "exec"), namespace)
        bookworm = dict(suite="bookworm", release="6.1.0-50-amd64")
        lts = dict(suite="bookworm", release="6.12.113+deb12-amd64", source="linux-signed-6.12-amd64")
        ubuntu = dict(distro="ubuntu", suite="resolute", source="linux-signed", version="7.0.0-29.29")
        cases = [
            ("affected trixie", {}, True),
            ("unsigned vendor image", {"source": "linux", "unsigned": True}, True),
            ("v4.2 only and custom TCP port", {"versions": "-4.1 +4.2", "ports": "tcp6 12049"}, True),
            ("fixed trixie", {"version": "6.12.117-1"}, False),
            ("later trixie", {"version": "6.12.118-1"}, False),
            ("affected bookworm default kernel", dict(bookworm, version="6.1.192-2"), True),
            ("unmapped bookworm revision", dict(bookworm, version="6.1.192-3"), False),
            ("affected bookworm 6.12", dict(lts, version="6.12.113-1~deb12u1"), True),
            ("exact bookworm fix", dict(lts, version="6.12.117-1~deb12u1"), False),
            ("unsupported distribution", {"distro": "fedora"}, False),
            ("foreign source", {"source": "custom-kernel"}, False),
            ("ambiguous local version", {"version": "6.12.113-1+custom"}, False),
            ("removed package", {"status": "deinstall ok config-files"}, False),
            ("running package mismatch", {"running": "6.12.112-1"}, False),
            ("live patched", {"tainted": str(1 << 15)}, False),
            ("external module", {"tainted": str(1 << 12)}, False),
            ("inactive server", {"threads": "0"}, False),
            ("older NFS", {"versions": "+3 +4 +4.0 -4.1 -4.2"}, False),
            ("only UDP", {"ports": "udp 2049"}, False),
            ("invalid TCP port", {"ports": "tcp 0"}, False),
            ("ubuntu fleet kernel", ubuntu, True),
            ("ubuntu unsigned image", dict(ubuntu, source="linux", unsigned=True), True),
            ("ubuntu last confirmed GA build", dict(ubuntu, version="7.0.0-44.44"), True),
            ("ubuntu unassessed newer build", dict(ubuntu, version="7.0.0-45.45"), False),
            ("ubuntu package differs from booted build", dict(ubuntu, running="7.0.0-30.30"), False),
            ("ubuntu cloud kernel", dict(ubuntu, source="linux-aws"), False),
            ("ubuntu different release", dict(ubuntu, suite="noble"), False),
            ("ubuntu jammy GA", dict(ubuntu, suite="jammy", version="5.15.0-204.214"), True),
            ("ubuntu noble GA", dict(ubuntu, suite="noble", version="6.8.0-151.151"), True),
            ("ubuntu stonking GA", dict(ubuntu, suite="stonking", version="7.3.0-11.12"), True),
        ]
        for name, options, expected in cases:
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                fixture(root, **options)
                self.assertEqual(bool(namespace["audit"](root)), expected)

    def test_nuclei_finding(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            root = work / "host"
            key, cert = work / "test.key", work / "test.crt"
            subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey",
                            "-noout", "-out", str(key)], check=True)
            subprocess.run(["openssl", "req", "-new", "-x509", "-days", "1", "-key",
                            str(key), "-subj", "/CN=local-fixture", "-out", str(cert)], check=True)
            env = {**os.environ, "NUCLEI_USER_PRIVATE_KEY": str(key), "NUCLEI_USER_CERTIFICATE": str(cert)}
            path = work / "audit.yaml"
            cmd = ["nuclei", "-duc", "-ni", "-nc", "-t", str(path)]
            def run(*args):
                p = subprocess.run(cmd + list(args), capture_output=True, text=True, timeout=45, env=env)
                self.assertEqual(p.returncode, 0, p.stderr)
                return p

            # Validate the exact release source, then direct the same audit to the fixture.
            original = TEMPLATE.read_text()
            path.write_text(original)
            run("-sign")
            run("-validate", "-code", "-esc")
            self.assertEqual(original.count('audit(Path("/"))'), 1)
            path.write_text(original.replace('audit(Path("/"))', f"audit(Path({str(root)!r}))"))
            run("-sign")
            for name, options, expected in [
                ("affected", {}, True),
                ("affected Ubuntu", dict(distro="ubuntu", suite="resolute", source="linux-signed",
                                         version="7.0.0-30.30"), True),
                ("patched", {"version": "6.12.117-1"}, False),
                ("inactive", {"threads": "0"}, False),
                ("malformed threads", {"threads": "unknown"}, False),
                ("missing kernel evidence", {}, False),
            ]:
                with self.subTest(name):
                    fixture(root, **options)
                    if name == "missing kernel evidence":
                        (root / "proc/sys/kernel/version").unlink()
                    run_result = run("-code", "-esc", "-itags", "local", "-jsonl")
                    matches = [json.loads(line) for line in run_result.stdout.splitlines()]
                    self.assertEqual([m["template-id"] for m in matches], ["CVE-2026-99362"] if expected else [])
                    if expected:
                        self.assertIn("TCP 2049", matches[0]["extracted-results"][0])


if __name__ == "__main__":
    unittest.main()
