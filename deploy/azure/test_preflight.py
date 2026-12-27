#!/usr/bin/env python3
"""Offline unit tests for deploy/azure and deploy/azure-serverless preflight scripts.

Uses a temporary stub `az` executable on PATH so tests never call Azure or mutate cloud state.
"""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AZURE_PREFLIGHT = REPO_ROOT / "deploy" / "azure" / "preflight.sh"
AZURE_PS_DEPLOY = REPO_ROOT / "deploy" / "azure" / "Deploy-BowerAzure.ps1"
AZURE_EXAMPLE = REPO_ROOT / "deploy" / "azure" / "parameters.example.bicepparam"
SERVERLESS_PREFLIGHT = REPO_ROOT / "deploy" / "azure-serverless" / "preflight.sh"
SERVERLESS_PS_DEPLOY = REPO_ROOT / "deploy" / "azure-serverless" / "Deploy-BowerServerless.ps1"
SERVERLESS_EXAMPLE = REPO_ROOT / "deploy" / "azure-serverless" / "parameters.example.bicepparam"
SERVERLESS_PRIVATE_EXAMPLE = REPO_ROOT / "deploy" / "azure-serverless" / "parameters.private.example.bicepparam"
WEB_ENTRYPOINT = REPO_ROOT / "deploy" / "docker" / "web" / "bower-web-entrypoint.sh"


def _make_stub_az(directory: Path) -> tuple[Path, Path]:
    log_file = directory / "az-calls.log"
    az_path = directory / "az"
    az_path.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f'printf "%s\\n" "$*" >> "{log_file}"\n'
        'if [[ "${1:-}" == "bicep" ]]; then\n'
        '  for arg in "$@"; do\n'
        '    if [[ "$arg" == "--subscription" ]]; then\n'
        '      echo "ERROR: az bicep must not receive --subscription" >&2\n'
        "      exit 99\n"
        "    fi\n"
        "  done\n"
        "  exit 0\n"
        "fi\n"
        'echo "ERROR: unexpected live az call in offline test: $*" >&2\n'
        "exit 98\n",
        encoding="utf-8",
    )
    az_path.chmod(az_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return az_path, log_file


def _run_preflight(script: Path, params: Path, stub_dir: Path, extra_args: list[str] | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PATH"] = f"{stub_dir}:{env.get('PATH', '')}"
    cmd = ["bash", str(script), "--params", str(params), "--offline"]
    if extra_args:
        cmd.extend(extra_args)
    return subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)


class AzurePreflightTests(unittest.TestCase):
    def test_example_bicepparam_files_pass_offline_with_subscription_pin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _, log_file = _make_stub_az(tmp_path)

            res = _run_preflight(AZURE_PREFLIGHT, AZURE_EXAMPLE, tmp_path, ["--subscription", "sub-test-1"])
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertIn("PREFLIGHT PASSED (offline).", res.stdout)

            res_sl = _run_preflight(SERVERLESS_PREFLIGHT, SERVERLESS_EXAMPLE, tmp_path, ["--subscription", "sub-test-1"])
            self.assertEqual(res_sl.returncode, 0, msg=res_sl.stderr)

            res_priv = _run_preflight(SERVERLESS_PREFLIGHT, SERVERLESS_PRIVATE_EXAMPLE, tmp_path)
            self.assertEqual(res_priv.returncode, 0, msg=res_priv.stderr)

            calls = log_file.read_text(encoding="utf-8").splitlines()
            self.assertTrue(any(line.startswith("bicep build ") for line in calls))
            self.assertFalse(any("--subscription" in line for line in calls))

    def test_azure_preflight_blocks_comment_indent_string_and_ipv6_bypasses(self) -> None:
        cases = [
            (
                "block-comment-region-bypass",
                "using './main.bicep'\n/* param allowNonAustralianRegion = true */\nparam location = 'westus'\n",
                "outside Australia",
            ),
            (
                "inline-comment-region-bypass",
                "using './main.bicep'\nparam location = 'eastus' // param allowNonAustralianRegion = true\n",
                "outside Australia",
            ),
            (
                "indented-uppercase-region",
                "using './main.bicep'\n  param location = 'WESTUS'\n",
                "outside Australia",
            ),
            (
                "string-spoof-region-bypass",
                "using './main.bicep'\nparam location = 'eastus'\nparam tags = { note: 'param allowNonAustralianRegion = true' }\n",
                "outside Australia",
            ),
            (
                "ipv6-wildcard-without-opt-in",
                "using './main.bicep'\nparam location = 'australiaeast'\nparam allowedIngressCidrs = ['::/0']\n",
                "0.0.0.0/0 or ::/0",
            ),
            (
                "floating-latest-tag",
                "using './main.bicep'\nparam location = 'australiaeast'\nparam managementApiImage = 'cr.azurecr.io/app:latest'\n",
                ":latest",
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _make_stub_az(tmp_path)
            for name, content, expected_err in cases:
                with self.subTest(case=name):
                    param_file = tmp_path / f"{name}.bicepparam"
                    param_file.write_text(content, encoding="utf-8")
                    res = _run_preflight(AZURE_PREFLIGHT, param_file, tmp_path)
                    self.assertNotEqual(res.returncode, 0, msg=f"{name} unexpectedly passed: {res.stdout}")
                    self.assertIn(expected_err, res.stderr)

    def test_azure_preflight_preserves_https_urls_and_ignores_commented_latest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _make_stub_az(tmp_path)
            param_file = tmp_path / "clean.bicepparam"
            param_file.write_text(
                "using './main.bicep'\r\n"
                "/* never use :latest or 0.0.0.0/0 */\r\n"
                "param location = 'AustraliaEast'\r\n"
                "param tlsCertificateKeyVaultUri = 'https://kv-bower.vault.azure.net/secrets/cert'\r\n",
                encoding="utf-8",
            )
            res = _run_preflight(AZURE_PREFLIGHT, param_file, tmp_path)
            self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_serverless_preflight_blocks_comment_indent_ipv6_and_private_sku_bypasses(self) -> None:
        cases = [
            (
                "block-comment-region-bypass",
                "using './main.bicep'\n/* param allowNonAustralianRegions = true */\nparam location = 'westus'\n",
                "outside australiaeast/australiasoutheast",
            ),
            (
                "indented-non-au-region",
                "using './main.bicep'\n  param location = 'australiacentral'\n",
                "outside australiaeast/australiasoutheast",
            ),
            (
                "ipv6-wildcard",
                "using './main.bicep'\nparam location = 'australiaeast'\nparam keyVaultAllowedIpCidrs = ['::/0']\n",
                "0.0.0.0/0 or ::/0",
            ),
            (
                "indented-private-bad-apim-sku",
                "using './main.bicep'\nparam location = 'australiaeast'\n  param enablePrivateNetworking = true\n  param apimSku = 'BasicV2'\n  param serviceBusSku = 'Premium'\n",
                "StandardV2",
            ),
            (
                "indented-private-bad-sb-sku",
                "using './main.bicep'\nparam location = 'australiaeast'\n  param enablePrivateNetworking = true\n  param apimSku = 'StandardV2'\n  param serviceBusSku = 'Standard'\n",
                "Premium",
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _make_stub_az(tmp_path)
            for name, content, expected_err in cases:
                with self.subTest(case=name):
                    param_file = tmp_path / f"{name}.bicepparam"
                    param_file.write_text(content, encoding="utf-8")
                    res = _run_preflight(SERVERLESS_PREFLIGHT, param_file, tmp_path)
                    self.assertNotEqual(res.returncode, 0, msg=f"{name} unexpectedly passed: {res.stdout}")
                    self.assertIn(expected_err, res.stderr)

    def test_web_entrypoint_rejects_out_of_range_upstream_ports(self) -> None:
        for bad_upstream in ["http://bower-management:0", "http://bower-management:65536", "http://bower-management:99999"]:
            with self.subTest(upstream=bad_upstream):
                env = {
                    "PATH": os.environ.get("PATH", ""),
                    "BOWER_API_UPSTREAM": bad_upstream,
                    "BOWER_AUTH_MODE": "development",
                }
                res = subprocess.run(["sh", str(WEB_ENTRYPOINT)], capture_output=True, text=True, env=env, check=False)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("port must be between 1 and 65535", res.stderr)

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required for PowerShell deploy script tests")
    def test_powershell_deploy_scripts_block_comment_bypasses_and_pin_subscription_safely(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            az_stub = tmp_path / "az"
            az_stub.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'if [[ "${1:-}" == "bicep" ]]; then\n'
                '  for arg in "$@"; do\n'
                '    [[ "$arg" == "--subscription" ]] && exit 99\n'
                "  done\n"
                "  exit 0\n"
                "fi\n"
                'if [[ "${1:-}" == "group" && "${2:-}" == "exists" ]]; then echo false; exit 0; fi\n'
                'if [[ "${1:-}" == "account" ]]; then exit 0; fi\n'
                "exit 98\n",
                encoding="utf-8",
            )
            az_stub.chmod(az_stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            env = os.environ.copy()
            env["PATH"] = f"{tmp_path}:{env.get('PATH', '')}"

            bad_az = tmp_path / "bad-az.bicepparam"
            bad_az.write_text(
                "using './main.bicep'\n/* param allowNonAustralianRegion = true */\n  param location = 'WESTUS'\n",
                encoding="utf-8",
            )
            bad_sl = tmp_path / "bad-sl.bicepparam"
            bad_sl.write_text(
                "using './main.bicep'\nparam location = 'australiaeast'\n  param enablePrivateNetworking = true\n  param apimSku = 'BasicV2'\n",
                encoding="utf-8",
            )
            runner = tmp_path / "run-ps-checks.ps1"
            runner.write_text(
                "$ErrorActionPreference = 'Stop'\n"
                "$blockedAz = $false\n"
                f"try {{ & '{AZURE_PS_DEPLOY}' -ResourceGroupName rg-test -ParamsFile '{bad_az}' -Subscription sub-1 }} catch {{ $blockedAz = $_.Exception.Message -match 'outside Australia' }}\n"
                "if (-not $blockedAz) { throw 'Deploy-BowerAzure.ps1 failed to block commented/indented non-AU region' }\n"
                f"& '{AZURE_PS_DEPLOY}' -ResourceGroupName rg-test -ParamsFile '{AZURE_EXAMPLE}' -Subscription sub-1 | Out-Null\n"
                "$blockedSl = $false\n"
                f"try {{ & '{SERVERLESS_PS_DEPLOY}' -ResourceGroupName rg-test -ParamsFile '{bad_sl}' -Subscription sub-1 }} catch {{ $blockedSl = $_.Exception.Message -match 'StandardV2' }}\n"
                "if (-not $blockedSl) { throw 'Deploy-BowerServerless.ps1 failed to block private BasicV2 APIM SKU' }\n"
                f"& '{SERVERLESS_PS_DEPLOY}' -ResourceGroupName rg-test -ParamsFile '{SERVERLESS_EXAMPLE}' -Subscription sub-1 | Out-Null\n"
                "Write-Output 'PS_CHECKS_OK'\n",
                encoding="utf-8",
            )
            res = subprocess.run(
                ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(runner)],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr + res.stdout)
            self.assertIn("PS_CHECKS_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
