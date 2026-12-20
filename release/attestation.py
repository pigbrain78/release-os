"""Attestation export/verify for Release OS.

After a cleared check and a recorded human approval for the exact
config hash, export the observed Witness verdict(s), the release
check, and the approval as one in-toto/SLSA-shaped attestation
(Witness OS ``witness.attestation``): unsigned v1 by default, signed
v2 (Spike D local Ed25519 identity, key outside any repo) when a
signer is given. Verification is offline and reports the signature
mode (unsigned / signed-untrusted-key / signed-trusted). A signature
proves key-holder export, not legal identity or verdict correctness.
No transparency log, no network, and no release action.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

_WITNESS_HOME = Path.home() / "workspace" / "WitnessOS"
if str(_WITNESS_HOME) not in sys.path:
    sys.path.insert(0, str(_WITNESS_HOME))

from witness.attestation import (  # noqa: E402
    AttestationError,
    build_attestation,
    verify_attestation,
)

from release.config import load_config  # noqa: E402
from release.ledger import replay_events  # noqa: E402

__all__ = ["AttestationError", "export_attestation", "verify_attestation_file"]


def _aggregate_verdict(release_check: Dict[str, Any]) -> Dict[str, Any]:
    verdicts = []
    for gate in release_check.get("gates") or []:
        for check in gate.get("checks") or []:
            verdict = check.get("witness_verdict")
            if isinstance(verdict, dict):
                verdicts.append(verdict)
    if not verdicts:
        raise AttestationError(
            "release check embeds no observed Witness verdict — "
            "re-run `release check` with current Release OS before exporting"
        )
    if len(verdicts) == 1:
        return verdicts[0]
    checked = [v.get("checked_at") for v in verdicts if v.get("checked_at")]
    return {
        "verdict": "approve" if all(v.get("verdict") == "approve" for v in verdicts) else "unknown",
        "checked_at": min(checked) if checked else None,
        "checker": "release-os aggregate of observed witness verdicts",
        "verdicts": verdicts,
    }


def export_attestation(
    config_path: str,
    *,
    ledger_path: Optional[str] = None,
    max_age_seconds: float = 3600,
    exported_at: Optional[str] = None,
    signer: Any = None,
    signed_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Export from the ledger: latest approval + its cleared check.

    Raises AttestationError/ConfigError when the exact config has no
    approval resting on a cleared check, or the evidence is stale /
    deny / unknown / blocked. The ledger is read, never written.
    """
    config = load_config(config_path)
    config_sha = config["_sha256"]
    events = replay_events(ledger_path)
    checks = {e["seq"]: e for e in events if e["type"] == "release_check"}
    approval_event = None
    for event in reversed(events):
        if event["type"] != "release_approval":
            continue
        if event["payload"].get("config_sha256") == config_sha:
            approval_event = event
            break
    if approval_event is None:
        raise AttestationError(
            "no human approval recorded for this exact config — "
            "run `release check`, clear every gate, then `release approve`"
        )
    approval = dict(approval_event["payload"])
    check_event = checks.get(approval.get("check_event_seq"))
    if check_event is None:
        raise AttestationError("approval rests on a missing release check event")
    release_check = dict(check_event["payload"])
    # Bind the check event seq into the exported check so the core
    # verifier can prove the approval rests on this exact check.
    release_check["ledger"] = {
        "appended": True,
        "event_seq": check_event["seq"],
        "detail": "release ledger event",
    }
    verdict = _aggregate_verdict(release_check)
    return build_attestation(
        verdict,
        release_check,
        approval,
        config_sha256=config_sha,
        exported_at=exported_at,
        max_age_seconds=max_age_seconds,
        require_releasable=True,
        signer=signer,
        signed_at=signed_at,
    )


def verify_attestation_file(
    path: str,
    *,
    expected_config_sha256: Optional[str] = None,
    trusted_registry: Any = None,
    require_trusted_signature: bool = False,
) -> Tuple[Dict[str, Any], int]:
    import json

    data = json.loads(Path(path).read_text())
    if not isinstance(data, dict):
        raise ValueError("attestation file must contain a JSON object")
    result = verify_attestation(
        data, expected_config_sha256=expected_config_sha256,
        trusted_registry=trusted_registry,
        require_trusted_signature=require_trusted_signature,
    )
    return result, 0 if result["valid"] and result["releasable"] else 1
