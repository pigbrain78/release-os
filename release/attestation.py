"""Attestation export/verify for Release OS.

After a cleared check and a recorded human approval for the exact
config hash, export the observed Witness verdict(s), the release
check, and the approval as one in-toto/SLSA-shaped attestation
(Witness OS ``witness.attestation``).

SEC-026/SEC-013/SEC-025 defaults are fail-closed: export is
SIGNED v2 by the distinct Release OS role key
(``~/.config/release-os/``, never the shared spike-d key), the
signer must be registered/active in the Release OS registry, the
embedded approval must be authenticated-trusted, and the embedded
check must provably have run isolated in a clean checkout.
Verification likewise requires a trusted signature by default and
re-checks the embedded approval authentication and witness mode,
so signing a legacy export cannot launder it into a trusted one.

The only alternative is the explicit, labelled legacy opt-out
(``allow_legacy_unauthenticated=True`` / CLI
``--allow-unsigned-legacy`` / ``--allow-untrusted-legacy``), which
permits unsigned/untrusted export and verification of historical
attestations (including ones signed by the old shared spike-d key
when its public registry is passed explicitly). A signature
proves key-holder export, not legal identity or verdict
correctness. No transparency log, no network, no release action.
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

from release.approval import verify_approval  # noqa: E402
from release.config import load_config  # noqa: E402
from release.ledger import replay_events  # noqa: E402
from release.local_identity import (  # noqa: E402
    load_registry,
    registry_trusts,
)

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


def _evidence_gate_errors(release_check: Any, approval: Any,
                          registry: Dict[str, Any]) -> list:
    """SEC-013/026: embedded evidence must be isolated-clean-checkout
    witnessed and authenticated-approved, or it is legacy evidence."""
    errors = []
    execution = (release_check.get("witness_execution")
                 if isinstance(release_check, dict) else None) or {}
    if execution.get("mode") != "isolated-clean-checkout":
        errors.append(
            "release check witness mode "
            f"{execution.get('mode')!r} is not isolated-clean-checkout "
            "(legacy opt-out or pre-fix check; SEC-013)")
    # Per-check labels, when present, must agree; an embedded
    # in-place verdict run_mode contradicts an isolated claim.
    if isinstance(release_check, dict):
        for gate in release_check.get("gates") or []:
            for check in (gate.get("checks") or []) if isinstance(gate, dict) else []:
                if not isinstance(check, dict):
                    continue
                per_check = check.get("witness_execution") or {}
                if per_check.get("mode") != "isolated-clean-checkout":
                    errors.append(
                        f"check {check.get('check')!r} witness mode "
                        f"{per_check.get('mode')!r} is not "
                        "isolated-clean-checkout (SEC-013)")
                verdict = check.get("witness_verdict") or {}
                observed = verdict.get("observed") or {}
                if observed.get("run_mode") == "in-place":
                    errors.append(
                        f"check {check.get('check')!r} verdict run_mode "
                        "is 'in-place', contradicting isolated "
                        "clean-checkout witnessing (SEC-013)")
    auth = verify_approval(approval, registry)
    if auth["mode"] != "authenticated-trusted":
        errors.append(
            f"human approval authentication is {auth['mode']} — "
            + "; ".join(auth["errors"]) + " (SEC-026)")
    return errors


def _normalize_registry(trusted_registry: Any) -> Dict[str, Any]:
    if trusted_registry is None:
        return load_registry()
    if isinstance(trusted_registry, dict):
        return trusted_registry
    return load_registry(trusted_registry)


def export_attestation(
    config_path: str,
    *,
    ledger_path: Optional[str] = None,
    max_age_seconds: float = 3600,
    exported_at: Optional[str] = None,
    signer: Any = None,
    signed_at: Optional[str] = None,
    registry: Optional[Dict[str, Any]] = None,
    allow_legacy_unauthenticated: bool = False,
) -> Dict[str, Any]:
    """Export from the ledger: latest approval + its cleared check.

    By default (SEC-026) ``signer`` is required and must be a
    registered/active Release OS key whose registry label matches
    the signer label, the approval must be authenticated-trusted,
    and the check must be isolated-clean-checkout witnessed.
    ``allow_legacy_unauthenticated=True`` is the explicit labelled
    opt-out permitting unsigned/untrusted/legacy evidence.
    Raises AttestationError/ConfigError when the exact config has
    no approval resting on a cleared check, or the evidence is
    stale / deny / unknown / blocked. The ledger is read, never
    written.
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
    if registry is None:
        registry = load_registry()
    if not allow_legacy_unauthenticated:
        if signer is None:
            raise AttestationError(
                "unsigned attestation export refused by default "
                "(SEC-026): sign with the registered Release OS key, "
                "or pass the explicit legacy opt-out "
                "(allow_legacy_unauthenticated / --allow-unsigned-legacy)")
        if not registry_trusts(registry, signer.public_key):
            raise AttestationError(
                "attestation signer key is not registered/active in "
                "the Release OS registry (fingerprint "
                f"{signer.fingerprint[:16]}…) — run `release "
                "identity-init --label <name>`; an untrusted signature "
                "is not a trusted export (SEC-025/026)")
        label = registry[signer.fingerprint].get("label")
        if signer.label is not None and signer.label != label:
            raise AttestationError(
                f"signer label {signer.label!r} does not match the "
                f"registry label {label!r} for this key")
        gate_errors = _evidence_gate_errors(release_check, approval, registry)
        if gate_errors:
            raise AttestationError(
                "refusing to export legacy evidence as a trusted "
                "attestation: " + "; ".join(gate_errors)
                + " — re-check/approve under current defaults, or use "
                "the explicit legacy opt-out")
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
    require_trusted_signature: bool = True,
    allow_legacy_unauthenticated: bool = False,
) -> Tuple[Dict[str, Any], int]:
    """Verify offline; trusted signature + authenticated approval +
    isolated-clean-checkout check required by default (SEC-013/026).

    ``allow_legacy_unauthenticated=True`` (CLI
    ``--allow-untrusted-legacy``) is the explicit opt-out for
    historical unsigned/untrusted/legacy attestations; the result
    is then labelled with ``legacyUnauthenticated: true``.
    """
    import json

    data = json.loads(Path(path).read_text())
    if not isinstance(data, dict):
        raise ValueError("attestation file must contain a JSON object")
    registry = _normalize_registry(trusted_registry)
    result = verify_attestation(
        data, expected_config_sha256=expected_config_sha256,
        trusted_registry=registry,
        require_trusted_signature=(
            require_trusted_signature and not allow_legacy_unauthenticated),
    )
    predicate = data.get("predicate") or {}
    gate_errors = _evidence_gate_errors(
        predicate.get("releaseCheck"), predicate.get("humanApproval"),
        registry)
    result["evidenceGateErrors"] = gate_errors
    result["legacyUnauthenticated"] = bool(allow_legacy_unauthenticated)
    if gate_errors and not allow_legacy_unauthenticated:
        result["errors"] = list(result.get("errors") or []) + gate_errors
        result["valid"] = False
        result["releasable"] = False
    return result, 0 if result["valid"] and result["releasable"] else 1
