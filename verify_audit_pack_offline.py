#!/usr/bin/env python3
"""AETHER Sovereign Escrow — Standalone OpenSSH Ed25519 DSSE Audit Pack Verifier.

Zero third-party dependencies. Uses only Python standard library + system `ssh-keygen`
to independently verify cryptographic tamper-evidence and cleanroom wipe attestations
included in an AETHER Sovereign Escrow client delivery pack.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any, Dict, List

DSSE_SSH_NAMESPACE = "aether.dsse.v1"


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    pt = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt)).encode("ascii")
        + b" "
        + pt
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def _safe_subject_path(pack_dir: Path, subject_name: str) -> Path:
    if not subject_name or Path(subject_name).is_absolute() or ".." in Path(subject_name).parts:
        raise ValueError(f"Unsafe DSSE subject path rejected: {subject_name!r}")
    resolved_root = pack_dir.resolve()
    candidate = (resolved_root / subject_name).resolve()
    try:
        candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise ValueError(f"DSSE subject escapes pack root: {subject_name!r}") from exc
    return candidate


def verify_dsse_envelope(
    envelope_path: Path,
    allowed_signers: Path,
    *,
    principal: str = "aether-audit-authority",
    namespace: str = DSSE_SSH_NAMESPACE,
) -> Dict[str, Any]:
    doc = json.loads(envelope_path.read_text(encoding="utf-8"))
    payload_type = str(doc["payloadType"])
    payload_bytes = base64.b64decode(doc["payload"])
    sigs = doc.get("signatures") or []
    if not sigs:
        raise ValueError(f"No signatures in {envelope_path.name}")
    sig_armored = base64.b64decode(sigs[0]["sig"]).decode("utf-8")
    pae = dsse_pae(payload_type, payload_bytes)

    with tempfile.TemporaryDirectory(prefix="aether_verify_") as td:
        sig_file = Path(td) / "sig.sshsig"
        sig_file.write_text(sig_armored, encoding="utf-8")
        proc = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(allowed_signers),
                "-I",
                principal,
                "-n",
                namespace,
                "-s",
                str(sig_file),
            ],
            input=pae,
            capture_output=True,
            timeout=20,
        )
        if proc.returncode != 0:
            raise ValueError(
                f"OpenSSH signature verification FAILED for {envelope_path.name}: "
                f"{proc.stderr.decode('utf-8', 'replace').strip()}"
            )

    statement = json.loads(payload_bytes.decode("utf-8"))
    return statement


def verify_pack(pack_dir: Path, *, principal: str = "aether-audit-authority") -> Dict[str, Any]:
    allowed_signers = pack_dir / "allowed_signers"
    if not allowed_signers.is_file():
        raise FileNotFoundError(f"Missing allowed_signers in {pack_dir}")

    envelopes = sorted(pack_dir.glob("*.dsse.json"))
    if not envelopes:
        raise FileNotFoundError(f"No *.dsse.json attestations found in {pack_dir}")

    verified_artifacts: List[str] = []
    wipe_verified = False

    for env_file in envelopes:
        stmt = verify_dsse_envelope(env_file, allowed_signers, principal=principal)
        for subj in stmt.get("subject", []):
            name = str(subj["name"])
            expected_sha = str((subj.get("digest") or {}).get("sha256") or "")
            if not expected_sha:
                continue
            target = _safe_subject_path(pack_dir, name)
            if not target.is_file():
                raise FileNotFoundError(f"Signed subject missing: {name}")
            actual_sha = hashlib.sha256(target.read_bytes()).hexdigest()
            if actual_sha != expected_sha:
                raise ValueError(f"SHA-256 mismatch for {name}: expected {expected_sha}, got {actual_sha}")
            verified_artifacts.append(name)

        pred_type = str(stmt.get("predicateType") or "")
        if "wipe" in pred_type.lower() or env_file.name == "wipe_attestation.dsse.json":
            pred = stmt.get("predicate") or {}
            if pred.get("wipe_verified") is True:
                wipe_verified = True

    return {
        "ok": True,
        "envelopes_verified": len(envelopes),
        "artifacts_verified": sorted(set(verified_artifacts)),
        "wipe_attestation_verified": wipe_verified,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify AETHER Sovereign Escrow Audit Pack with OpenSSH")
    ap.add_argument("pack_dir", help="Path to extracted AETHER_AUDIT_PACK directory")
    ap.add_argument("--principal", default="aether-audit-authority")
    args = ap.parse_args()
    res = verify_pack(Path(args.pack_dir), principal=args.principal)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
