import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from verify_audit_pack_offline import DSSE_SSH_NAMESPACE, dsse_pae, verify_pack


def _sign_statement(priv_key: Path, statement: dict) -> dict:
    payload_type = "application/vnd.in-toto+json"
    payload = json.dumps(statement, separators=(",", ":"), sort_keys=True).encode("utf-8")
    pae = dsse_pae(payload_type, payload)
    with tempfile.TemporaryDirectory() as td:
        msg = Path(td) / "pae.bin"
        msg.write_bytes(pae)
        subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", str(priv_key), "-n", DSSE_SSH_NAMESPACE, str(msg)],
            check=True,
            capture_output=True,
        )
        sig_bytes = (Path(td) / "pae.bin.sig").read_bytes()
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{"keyid": "test-authority", "sig": base64.b64encode(sig_bytes).decode("ascii")}],
    }


class TestOfflineEscrowVerifier(unittest.TestCase):
    def _make_signed_pack(self, root: Path) -> Path:
        key_path = root / "authority_ed25519"
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path)],
            check=True,
            capture_output=True,
        )
        pub = (root / "authority_ed25519.pub").read_text(encoding="utf-8").strip()
        pack = root / "pack"
        pack.mkdir()
        (pack / "allowed_signers").write_text(f"aether-audit-authority {pub}\n", encoding="utf-8")

        report = pack / "audit_report.html"
        report.write_text("<h1>AETHER Sample Signed Report</h1>\n", encoding="utf-8")
        report_sha = hashlib.sha256(report.read_bytes()).hexdigest()

        stmt = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": "audit_report.html", "digest": {"sha256": report_sha}}],
            "predicateType": "https://aether.escrow/audit/v1",
            "predicate": {"risk_grade": "A", "external_cloud_ai_bytes_sent": 0},
        }
        (pack / "audit_report.dsse.json").write_text(
            json.dumps(_sign_statement(key_path, stmt), indent=2),
            encoding="utf-8",
        )

        wipe_stmt = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [],
            "predicateType": "https://aether.escrow/cleanroom-wipe/v1",
            "predicate": {"wipe_verified": True, "remaining_files": 0},
        }
        (pack / "wipe_attestation.dsse.json").write_text(
            json.dumps(_sign_statement(key_path, wipe_stmt), indent=2),
            encoding="utf-8",
        )
        return pack

    def test_valid_pack_passes_openssh_verification(self):
        with tempfile.TemporaryDirectory() as td:
            pack = self._make_signed_pack(Path(td))
            res = verify_pack(pack)
            self.assertTrue(res["ok"])
            self.assertEqual(res["envelopes_verified"], 2)
            self.assertIn("audit_report.html", res["artifacts_verified"])
            self.assertTrue(res["wipe_attestation_verified"])

    def test_tampered_report_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            pack = self._make_signed_pack(Path(td))
            (pack / "audit_report.html").write_text("<h1>Tampered!</h1>\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_pack(pack)

    def test_path_traversal_subject_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pack = self._make_signed_pack(root)
            key_path = root / "authority_ed25519"
            bad_stmt = {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": "../authority_ed25519.pub", "digest": {"sha256": "0" * 64}}],
                "predicateType": "https://aether.escrow/audit/v1",
                "predicate": {},
            }
            (pack / "bad.dsse.json").write_text(
                json.dumps(_sign_statement(key_path, bad_stmt), indent=2),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                verify_pack(pack)


if __name__ == "__main__":
    unittest.main()
