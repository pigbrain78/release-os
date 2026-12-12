"""Observer: obtain Witness verdicts by running Witness OS.

Release OS never trusts a verdict it did not observe itself. For
each check it builds a witness.intake.Claim from the check spec
and calls witness.witness.verify() (or second_witness()) in this
process, imported read-only from ~/workspace/WitnessOS.

A verdict JSON file supplied alongside the config may be recorded
as supplied evidence (path + hash) but NEVER decides a gate. If
the fresh Witness run cannot be performed, the check is
not-observed and blocks.
"""

from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

_WITNESS_HOME = Path.home() / "workspace" / "WitnessOS"
if str(_WITNESS_HOME) not in sys.path:
    sys.path.insert(0, str(_WITNESS_HOME))

from witness.intake import Claim, hash_file  # noqa: E402
from witness.witness import second_witness, verify  # noqa: E402

VerifyFn = Callable[..., Any]


@dataclass
class ObservedCheck:
    """Everything decide_check needs, plus the evidence trail."""

    check: str
    verdict: Optional[str] = None
    checked_at: Optional[str] = None
    mismatches: List[str] = field(default_factory=list)
    blind_spots: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    verdict_dict: Optional[Dict[str, Any]] = None
    observed: bool = False
    observation_error: Optional[str] = None
    supplied_verdict: Optional[Dict[str, Any]] = None


def _build_claim(spec: Dict[str, Any]) -> Claim:
    """Build a Witness Claim from a check's claim spec."""
    claim_spec = spec["claim"]
    artifact = Path(claim_spec["artifact"])
    command = claim_spec.get("command")
    cwd = claim_spec.get("cwd")
    cross_a = claim_spec.get("cross_a")
    cross_b = claim_spec.get("cross_b")
    return Claim(
        artifact=artifact,
        artifact_sha256=hash_file(artifact),
        claimed=dict(claim_spec.get("claimed") or {}),
        not_checked=dict(claim_spec.get("not_checked") or {}),
        type=claim_spec.get("type", "test"),
        command=[str(c) for c in command] if command else None,
        cwd=Path(cwd) if cwd else None,
        run_record=claim_spec.get("run_record"),
        author=claim_spec.get("author"),
        source=claim_spec.get("source", ""),
        vectors_total=claim_spec.get("vectors_total"),
        cross_a=Path(cross_a) if cross_a else None,
        cross_b=Path(cross_b) if cross_b else None,
        producer_a=claim_spec.get("producer_a"),
        producer_b=claim_spec.get("producer_b"),
    )


def _read_supplied_verdict(spec: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Read a supplied verdict file as evidence only.

    Returns {path, sha256, verdict} or None. Never raises.
    """
    path = spec.get("supplied_verdict")
    if not path:
        return None
    try:
        import json

        raw = Path(path).read_bytes()
        data = json.loads(raw)
        return {
            "path": str(path),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "verdict": data.get("verdict"),
            "note": "supplied evidence only — never decides a gate",
        }
    except Exception as exc:  # supplied files are untrusted input
        return {
            "path": str(path),
            "sha256": None,
            "verdict": None,
            "note": f"supplied verdict unreadable ({exc}) — ignored",
        }


def observe_check(
    spec: Dict[str, Any],
    *,
    verify_fn: Optional[VerifyFn] = None,
    second_witness_fn: Optional[VerifyFn] = None,
    timeout: int = 300,
) -> ObservedCheck:
    """Run Witness for one check and return what it observed."""
    verify_fn = verify_fn or verify
    second_witness_fn = second_witness_fn or second_witness
    observed = ObservedCheck(
        check=spec["name"],
        supplied_verdict=_read_supplied_verdict(spec),
    )
    try:
        claim = _build_claim(spec)
    except Exception as exc:
        observed.observation_error = f"could not build witness claim: {exc}"
        return observed
    try:
        if spec.get("second_witness"):
            verdict = second_witness_fn(claim, timeout=timeout)
        else:
            verdict = verify_fn(claim, timeout=timeout)
    except Exception as exc:
        observed.observation_error = f"witness run failed: {exc}"
        return observed
    observed.observed = True
    observed.verdict = verdict.verdict
    observed.checked_at = verdict.checked_at
    observed.mismatches = list(verdict.mismatches)
    observed.blind_spots = list(verdict.blind_spots)
    observed.evidence = list(verdict.evidence)
    # Full observed verdict, embedded in the check report so an
    # attestation export rests on evidence Release OS observed
    # itself — never on a supplied verdict file.
    observed.verdict_dict = verdict.to_dict() if hasattr(verdict, "to_dict") else None
    return observed
