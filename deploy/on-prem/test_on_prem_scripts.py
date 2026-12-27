"""Offline unit tests for on-prem deployment scripts under deploy/on-prem."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest

ON_PREM_ROOT = Path(__file__).resolve().parent
DEPLOY_TANZU = ON_PREM_ROOT / "vmware-tanzu" / "deploy-tanzu.sh"
VERIFY_TANZU = ON_PREM_ROOT / "vmware-tanzu" / "verify-tanzu.sh"
INSTALL_RHEL = ON_PREM_ROOT / "rhel-podman" / "install-rhel-quadlets.sh"


class OnPremScriptsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="bower-on-prem-test-"))
        self.addCleanup(lambda: shutil.rmtree(self.temp_dir, ignore_errors=True))
        self.stub_bin = self.temp_dir / "bin"
        self.stub_bin.mkdir()

    def write_stub(self, name: str, body: str) -> None:
        script = self.stub_bin / name
        script.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        script.chmod(script.stat().st_mode | stat.S_IXUSR)

    def run_script(self, script: Path, *args: str) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PATH"] = f"{self.stub_bin}:{env.get('PATH', '')}"
        return subprocess.run(
            ["bash", str(script), *args],
            env=env,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            check=False,
        )

    def test_deploy_tanzu_rejects_quoted_latest_tags_and_bad_flags(self) -> None:
        for rendered in (
            'image: "harbor.example.test/bower/collector:latest"\n',
            "image: 'harbor.example.test/bower/collector:latest'\n",
            "image: harbor.example.test/bower/collector:latest\n",
        ):
            with self.subTest(rendered=rendered.strip()):
                self.write_stub("kubectl", f"cat <<'EOF'\n{rendered}EOF\n")
                result = self.run_script(DEPLOY_TANZU)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(":latest", result.stderr)

        for bad_args in (
            ("--context", "--server=https://evil.test"),
            ("--context", "ctx with space"),
            ("--overlay", "-bad"),
            ("--overlay", "../rhel-podman"),
        ):
            with self.subTest(bad_args=bad_args):
                result = self.run_script(DEPLOY_TANZU, *bad_args)
                self.assertEqual(result.returncode, 2, result.stderr)

    def test_verify_tanzu_rejects_invalid_context_and_namespace(self) -> None:
        for bad_args in (
            ("--context", "-evil"),
            ("--context", "bad context"),
            ("--context", "tkg-prod", "--namespace", "--all-namespaces"),
            ("--context", "tkg-prod", "--namespace", "UPPER_CASE"),
        ):
            with self.subTest(bad_args=bad_args):
                result = self.run_script(VERIFY_TANZU, *bad_args)
                self.assertEqual(result.returncode, 2, result.stderr)

    def test_install_rhel_quadlets_validates_user_and_dry_runs_cleanly(self) -> None:
        bad = self.run_script(INSTALL_RHEL, "--service-user", "-root")
        self.assertEqual(bad.returncode, 2, bad.stderr)

        dry = self.run_script(INSTALL_RHEL, "--service-user", "bower")
        self.assertEqual(dry.returncode, 0, dry.stderr)
        self.assertIn("Dry-run complete", dry.stdout)


if __name__ == "__main__":
    unittest.main()
