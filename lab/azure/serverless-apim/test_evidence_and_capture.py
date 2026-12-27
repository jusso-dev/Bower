"""Offline unit tests for lab/azure/serverless-apim evidence and capture redaction."""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture  # noqa: E402
import evidence  # noqa: E402


def sample_state() -> dict:
    return {
        "subscriptionId": "11111111-2222-3333-4444-555555555555",
        "tenantId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "egressIp": "198.51.100.42",
        "apps": {
            "internal": {
                "clientId": "22222222-2222-3333-4444-555555555555",
                "principalId": "33333333-2222-3333-4444-555555555555",
                "objectId": "44444444-2222-3333-4444-555555555555",
                "secret": "SynTh3t1c-Secret-Value-999",
            }
        },
        "partners": {
            "partner": {
                "clientId": "55555555-2222-3333-4444-555555555555",
                "principalId": "66666666-2222-3333-4444-555555555555",
                "thumbprint": "ABCDEF0123456789ABCDEF0123456789ABCDEF01",
            }
        },
    }


class EvidenceAndCaptureRedactionTests(unittest.TestCase):
    def test_evidence_redacts_identifiers_handles_bom_and_copies_clean_output(self) -> None:
        with tempfile.TemporaryDirectory() as root_str:
            root = pathlib.Path(root_str)
            state_dir = root / "state"
            out_dir = root / "out"
            state_dir.mkdir()
            (state_dir / "state.json").write_bytes(b"\xef\xbb\xbf" + json.dumps(sample_state()).encode("utf-8"))
            payload = {
                "sub": "11111111-2222-3333-4444-555555555555".upper(),
                "event": "99999999-8888-7777-6666-555555555555",
                "ip": "203.0.113.10",
                "token": "ghp_syntheticTokenForTesting12345",
            }
            (state_dir / "private-functional.json").write_bytes(
                b"\xef\xbb\xbf" + json.dumps(payload).encode("utf-8")
            )

            rc = evidence.export_evidence(state_dir, out_dir)
            self.assertEqual(0, rc)
            written = (out_dir / "private-functional.json").read_text(encoding="utf-8")
            self.assertIn("<subscription>", written)
            self.assertIn("event-", written)
            self.assertIn("<synthetic-github-token>", written)
            self.assertNotIn("11111111-2222-3333-4444-555555555555", written.lower())

    def test_evidence_refuses_surviving_secret_non_doc_ip_or_empty_state_dir(self) -> None:
        with tempfile.TemporaryDirectory() as root_str:
            root = pathlib.Path(root_str)
            state_dir = root / "state"
            out_dir = root / "out"
            state_dir.mkdir()
            (state_dir / "state.json").write_text(json.dumps(sample_state()), encoding="utf-8")

            # Empty state directory must fail closed rather than silently succeed.
            self.assertEqual(1, evidence.export_evidence(state_dir, out_dir))
            self.assertFalse(out_dir.exists())

            # Case-different surviving secret must fail closed and leave out_dir untouched.
            (state_dir / "simple-functional.json").write_text(
                json.dumps({"leak": "synth3t1c-secret-value-999"}), encoding="utf-8"
            )
            self.assertEqual(1, evidence.export_evidence(state_dir, out_dir))
            self.assertFalse(out_dir.exists())

            # Surviving non-documentation IP must fail closed.
            (state_dir / "simple-functional.json").write_text(
                json.dumps({"ip": "198.18.0.5"}), encoding="utf-8"
            )
            self.assertEqual(1, evidence.export_evidence(state_dir, out_dir))
            self.assertFalse(out_dir.exists())

    def test_capture_redacts_case_insensitively_and_refuses_surviving_secrets(self) -> None:
        class FakeLab:
            variant = "private"
            out = {"workspaceResourceId": "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws"}

            def __init__(self) -> None:
                self.state = sample_state()

            def az(self, *args: str) -> str:
                return "77777777-2222-3333-4444-555555555555"

        with tempfile.TemporaryDirectory() as root_str:
            out_dir = pathlib.Path(root_str) / "captures"
            shot = capture.Capture(FakeLab(), out_dir, chrome="/bin/true")
            shot.note(
                "Case-insensitive check",
                "sub=11111111-2222-3333-4444-555555555555 ws=77777777-2222-3333-4444-555555555555".upper(),
            )
            with patch.object(capture.subprocess, "run") as mock_run:
                shot.save("01-clean", "Clean capture")
                mock_run.assert_called_once()
            saved_txt = (out_dir / "01-clean.txt").read_text(encoding="utf-8")
            self.assertIn("<subscription>", saved_txt)
            self.assertIn("<workspace>", saved_txt)

            shot.note("Secret leak check", "leaked=synth3t1c-secret-value-999")
            with self.assertRaises(SystemExit) as ctx:
                shot.save("02-secret", "Leaked secret")
            self.assertIn("refused", str(ctx.exception))
            self.assertFalse((out_dir / "02-secret.txt").exists())


if __name__ == "__main__":
    unittest.main()
