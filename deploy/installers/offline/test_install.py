"""Offline unit tests for deploy/installers/offline/install.sh validation logic.

Uses a temporary bundle directory and a stub `id` binary returning 0 so input validation
is tested without root privileges, package installation or network access.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
INSTALL_SH = ROOT / "install.sh"


def find_bash4() -> str | None:
    candidates = [
        "/opt/homebrew/bin/bash",
        "/usr/local/bin/bash",
        shutil.which("bash") or "/bin/bash",
    ]
    seen: set[str] = set()
    for candidate in candidates:
        if not candidate or candidate in seen or not os.path.isfile(candidate):
            continue
        seen.add(candidate)
        probe = subprocess.run(
            [candidate, "-c", "echo ${BASH_VERSINFO[0]}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if probe.returncode == 0 and probe.stdout.strip().isdigit() and int(probe.stdout.strip()) >= 4:
            return candidate
    return None


class OfflineInstallerValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bash = find_bash4()
        if self.bash is None:
            self.skipTest("Bash 4+ is required for deploy/installers/offline/install.sh")
        self.temp_dir = Path(tempfile.mkdtemp(prefix="bower-offline-install-test-"))
        self.addCleanup(lambda: shutil.rmtree(self.temp_dir, ignore_errors=True))

        self.stub_bin = self.temp_dir / "bin"
        self.stub_bin.mkdir()
        id_stub = self.stub_bin / "id"
        id_stub.write_text("#!/bin/sh\necho 0\n", encoding="utf-8")
        id_stub.chmod(id_stub.stat().st_mode | stat.S_IXUSR)

        self.bundle = self.temp_dir / "bundle"
        self.seed = self.bundle / "seed"
        self.seed.mkdir(parents=True)
        shutil.copy2(INSTALL_SH, self.bundle / "install.sh")

    def run_install(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PATH"] = f"{self.stub_bin}:{env.get('PATH', '')}"
        return subprocess.run(
            [self.bash, str(self.bundle / "install.sh"), *args],
            cwd=self.bundle,
            env=env,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            check=False,
        )

    def test_rejects_settings_line_without_equals(self) -> None:
        (self.seed / "settings.env").write_text("BOWER_ENVIRONMENT\n", encoding="utf-8")
        result = self.run_install()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("expected KEY=VALUE", result.stderr)

    def test_rejects_inline_secrets_in_settings_env(self) -> None:
        for key in (
            "BOWER_INGEST_TOKEN",
            "BOWER_HTTP_TOKEN",
            "BOWER_RELAY_TOKEN",
            "BOWER_MANAGEMENT_ENROLMENT_TOKEN",
            "BOWER_WEF_SERVER_CERT_PASSWORD",
            "BOWER_PRIVACY_HMAC_KEY",
            "BOWER_S3_SECRET_ACCESS_KEY",
            "BOWER_S3_SESSION_TOKEN",
        ):
            with self.subTest(key=key):
                (self.seed / "settings.env").write_text(f"{key}=synthetic\n", encoding="utf-8")
                result = self.run_install()
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("never", result.stderr)

    def test_validates_management_endpoint_scheme_and_components(self) -> None:
        bad_urls = [
            "http://bower-management.example.com/",
            "https://user:pass@bower-management.example.com/",
            "https://bower-management.example.com/?key=1",
            "https://bower-management.example.com/#frag",
            "https:///",
            "ftp://bower-management.example.com/",
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                result = self.run_install("--endpoint", url)
                self.assertEqual(result.returncode, 2, result.stderr)

        for good_url in (
            "https://bower-management.example.com/",
            "http://127.0.0.1:4320/",
            "http://localhost:4320",
        ):
            with self.subTest(good_url=good_url):
                # Reaches SHA256SUMS verification (fails with code 1 because no packages exist),
                # proving endpoint validation passed.
                result = self.run_install("--endpoint", good_url)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("checksum", result.stderr)

    def test_rejects_internal_whitespace_and_nul_bytes_in_token_and_accepts_bom(self) -> None:
        token_path = self.seed / "enrolment-token"

        token_path.write_text("bwe1.01234567 .AAAAAAAAAAAA\n", encoding="utf-8")
        internal_space = self.run_install("--endpoint", "https://bower-management.example.com/")
        self.assertEqual(internal_space.returncode, 2, internal_space.stderr)
        self.assertIn("bwe1 token", internal_space.stderr)

        token_path.write_bytes(b"bwe1.01234567\x00.AAAAAAAAAAAA\n")
        nul_token = self.run_install("--endpoint", "https://bower-management.example.com/")
        self.assertEqual(nul_token.returncode, 2, nul_token.stderr)
        self.assertIn("bwe1 token", nul_token.stderr)

        valid_token = "bwe1.0123456789abcdef." + ("A" * (1024 - 22))
        token_path.write_bytes(b"\xef\xbb\xbf" + valid_token.encode("utf-8"))
        bom_ok = self.run_install("--endpoint", "https://bower-management.example.com/")
        self.assertEqual(bom_ok.returncode, 1, bom_ok.stderr)
        self.assertIn("checksum", bom_ok.stderr)


class EndpointHelperTests(unittest.TestCase):
    def test_valid_management_endpoint_function_from_install_sh(self) -> None:
        source = INSTALL_SH.read_text(encoding="utf-8")
        start = source.index("valid_management_endpoint() {")
        end = source.index("\n}\n", start) + 3
        fn_body = source[start:end]

        cases = [
            ("https://bower-management.example.com/", True),
            ("https://bower-management.example.com:8443/api", True),
            ("https://[::1]:4320/", True),
            ("http://127.0.0.1:4320/", True),
            ("http://localhost:4320", True),
            ("http://[::1]:4320/", True),
            ("http://bower-management.example.com/", False),
            ("https://user:pass@bower-management.example.com/", False),
            ("https://bower-management.example.com/?key=1", False),
            ("https://bower-management.example.com/#frag", False),
            ("https:///", False),
            ("https://.", False),
            ("https://-bad.example.com/", False),
            ("ftp://bower-management.example.com/", False),
        ]
        bash = shutil.which("bash") or "/bin/bash"
        for url, expected in cases:
            with self.subTest(url=url):
                result = subprocess.run(
                    [bash, "-c", f"{fn_body}\nvalid_management_endpoint \"$1\"", "_", url],
                    capture_output=True,
                    text=True,
                    stdin=subprocess.DEVNULL,
                    check=False,
                )
                self.assertEqual(result.returncode == 0, expected, f"url={url} rc={result.returncode} err={result.stderr}")


if __name__ == "__main__":
    unittest.main()
