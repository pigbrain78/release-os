"""Observer: obtain Witness verdicts by running Witness OS.

Release OS never trusts a verdict it did not observe itself. For
each check it builds a witness.intake.Claim from the check spec
and calls witness.witness.verify() (or second_witness()) in this
process, imported read-only from ~/workspace/WitnessOS.

SEC-013: the Witness re-run is ISOLATED (bubblewrap, no network,
no real home) and in a CLEAN CHECKOUT by default. Earlier versions
built the claim without enabling either, so release gates rested
on an in-place, unisolated run of whatever was in the working
tree. Downgrading is possible only as an explicit caller/CLI
legacy opt-out (``isolated=False`` / ``clean_checkout=False``) —
never from the release config, which must not weaken its own
gates — and the resulting mode is labelled
``legacy-opt-out: ...`` in the check report, the ledger event,
and attestation export/verify, which refuse it by default.

The verdict itself is also checked for the evidence the mode
claims: a re-run claim (status/test) observed under the default
mode must carry ``run_mode == "clean-checkout"`` in the verdict's
observed numbers and show the bubblewrap (``bwrap``) sandbox in
its evidence command. A verify function that silently ignores
the isolation/checkout flags therefore blocks instead of
clearing. Ledger/cross claims perform no re-run, so those two
evidence checks do not apply to them (clean-checkout/isolation
are no-ops there, as in Witness itself).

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

# Claim types whose verdict comes from re-running a harness; only
# these can (and must, by default) run isolated in a clean checkout.
RERUN_CLAIM_TYPES = ("status", "test")


def witness_execution_mode(*, isolated: bool, clean_checkout: bool) -> Dict[str, Any]:
    """The labelled execution mode recorded with every check."""
    if isolated and clean_checkout:
        return {
            "isolated": True,
            "clean_checkout": True,
            "mode": "isolated-clean-checkout",
            "legacy_opt_out": False,
        }
    missing = []
    if not isolated:
        missing.append("unisolated")
    if not clean_checkout:
        missing.append("in-place")
    return {
        "isolated": bool(isolated),
        "clean_checkout": bool(clean_checkout),
        "mode": "legacy-opt-out: " + "+".join(missing),
        "legacy_opt_out": True,
        "warning": (
            "LEGACY WITNESS OPT-OUT: this check ran "
            + " and ".join(missing)
            + " because the caller explicitly opted out; audit and "
            "attestation export/verify refuse it by default"
        ),
    }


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
    witness_execution: Dict[str, Any] = field(
        default_factory=lambda: witness_execution_mode(
            isolated=True, clean_checkout=True))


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


def _mode_evidence_error(spec: Dict[str, Any], verdict: Any, *,
                         isolated: bool, clean_checkout: bool) -> Optional[str]:
    """Fail closed when the verdict lacks the mode's own evidence.

    Only re-run claims produce run evidence. When clean checkout
    was required, Witness records ``run_mode`` in the observed
    numbers; anything but ``clean-checkout`` (including a missing
    field from a verify function that ignored the flag) blocks.
    When isolation was required, the evidence command must show
    the bwrap sandbox Witness actually ran under.
    """
    claim_type = (spec.get("claim") or {}).get("type", "test")
    if claim_type not in RERUN_CLAIM_TYPES:
        return None
    if getattr(verdict, "verdict", None) != "approve":
        # Deny/unknown already block; mode evidence is a condition
        # for *clearing*, and converting them to not-observed would
        # only obscure the Witness finding.
        return None
    if clean_checkout:
        observed = getattr(verdict, "observed", None) or {}
        if observed.get("run_mode") != "clean-checkout":
            return (
                "clean checkout required but verdict run_mode is "
                f"{observed.get('run_mode')!r}, not 'clean-checkout' — "
                "the re-run did not provably happen in a clean "
                "checkout, so the verdict cannot decide a gate"
            )
    if isolated:
        evidence = getattr(verdict, "evidence", None) or []
        if not any("bwrap" in str(line) for line in evidence):
            return (
                "isolated witness required but verdict evidence shows "
                "no bwrap sandbox command — isolation was not "
                "provably enforced, so the verdict cannot decide a gate"
            )
    return None


def observe_check(
    spec: Dict[str, Any],
    *,
    verify_fn: Optional[VerifyFn] = None,
    second_witness_fn: Optional[VerifyFn] = None,
    timeout: int = 300,
    isolated: bool = True,
    clean_checkout: bool = True,
) -> ObservedCheck:
    """Run Witness for one check and return what it observed.

    Isolated + clean-checkout by default (SEC-013). Passing
    ``isolated=False`` or ``clean_checkout=False`` is the explicit
    legacy opt-out and is labelled as such on the result. Injected
    verify functions must accept ``clean_checkout`` and ``isolated``
    keyword arguments (as witness.witness.verify does); one that
    does not raises, and the check blocks as not-observed.
    """
    verify_fn = verify_fn or verify
    second_witness_fn = second_witness_fn or second_witness
    observed = ObservedCheck(
        check=spec["name"],
        supplied_verdict=_read_supplied_verdict(spec),
        witness_execution=witness_execution_mode(
            isolated=isolated, clean_checkout=clean_checkout),
    )
    try:
        claim = _build_claim(spec)
    except Exception as exc:
        observed.observation_error = f"could not build witness claim: {exc}"
        return observed
    try:
        if spec.get("second_witness"):
            verdict = second_witness_fn(
                claim, timeout=timeout,
                clean_checkout=clean_checkout, isolated=isolated)
        else:
            verdict = verify_fn(
                claim, timeout=timeout,
                clean_checkout=clean_checkout, isolated=isolated)
    except Exception as exc:
        observed.observation_error = f"witness run failed: {exc}"
        return observed
    mode_error = _mode_evidence_error(
        spec, verdict, isolated=isolated, clean_checkout=clean_checkout)
    if mode_error:
        observed.observation_error = mode_error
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
