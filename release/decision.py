"""Decision: pure verdict-to-gate logic.

No I/O here. Given a Witness verdict (observed by Release OS
itself) and a check's config, decide pass / blocked. Precedence,
pinned by test:

- not observed (no verdict at all) blocks before anything else;
- unproven freshness blocks before any other consideration: a
  missing, malformed, stale (older than max_age_seconds), or
  excessively future-dated checked_at is not a fresh verdict of any
  kind. A small clock-skew allowance of
  MAX_CLOCK_SKEW_SECONDS (60s) into the future is tolerated, since
  the Witness run and this check may not share an exact clock;
  beyond that, a future timestamp proves nothing about freshness;
- a proven deny blocks (mismatch named);
- unknown blocks unless the check explicitly sets
  unknown_policy "allow" — and then the allow is named as a risk.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

# How far into the future a verdict's checked_at may lie before it
# stops counting as fresh evidence. Deliberately small: the Witness
# verdict is observed in-process seconds before this decision, so
# anything beyond minor clock skew is unproven freshness.
MAX_CLOCK_SKEW_SECONDS = 60.0


def _parse_time(value: str) -> Optional[datetime]:
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


@dataclass
class CheckResult:
    check: str
    outcome: str  # "pass" | "blocked"
    verdict: str  # "approve" | "deny" | "unknown" | "not-observed"
    verdict_checked_at: Optional[str] = None
    max_age_seconds: float = 3600
    mismatches: List[str] = field(default_factory=list)
    blind_spots: List[str] = field(default_factory=list)
    reason: Optional[str] = None
    unknown_policy: str = "block"
    unknown_allowed: bool = False
    witness_verdict: Optional[Dict[str, Any]] = None
    witness_execution: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "check": self.check,
            "outcome": self.outcome,
            "verdict": self.verdict,
            "verdict_checked_at": self.verdict_checked_at,
            "max_age_seconds": self.max_age_seconds,
            "mismatches": self.mismatches,
            "blind_spots": self.blind_spots,
            "reason": self.reason,
            "unknown_policy": self.unknown_policy,
            "witness_verdict": self.witness_verdict,
            "witness_execution": self.witness_execution,
        }


def decide_check(
    check_name: str,
    *,
    verdict: Optional[str],
    checked_at: Optional[str],
    max_age_seconds: float = 3600,
    unknown_policy: str = "block",
    mismatches: Optional[List[str]] = None,
    blind_spots: Optional[List[str]] = None,
    now: Optional[datetime] = None,
    witness_verdict: Optional[Dict[str, Any]] = None,
    witness_execution: Optional[Dict[str, Any]] = None,
    observation_error: Optional[str] = None,
) -> CheckResult:
    """Decide one check from an observed Witness verdict.

    ``verdict`` None means Witness could not be observed at all.
    """
    mismatches = list(mismatches or [])
    blind_spots = list(blind_spots or [])
    now = now or datetime.now(timezone.utc)
    base = CheckResult(
        check=check_name,
        outcome="blocked",
        verdict=verdict or "not-observed",
        verdict_checked_at=checked_at,
        max_age_seconds=max_age_seconds,
        mismatches=mismatches,
        blind_spots=blind_spots,
        unknown_policy=unknown_policy,
        witness_verdict=witness_verdict,
        witness_execution=witness_execution,
    )
    if verdict is None:
        base.reason = (
            "not observed: " + observation_error
            if observation_error
            else "not observed: Witness could not be run for this check"
        )
        return base
    # Freshness beats everything, and it must be proven, not assumed:
    # an old approve is not a fresh approve, and neither is one whose
    # timestamp is missing, malformed, or implausibly future-dated.
    if checked_at is None or (isinstance(checked_at, str)
                              and not checked_at.strip()):
        base.reason = (
            "missing checked_at: verdict freshness cannot be proven "
            "without a timestamp"
        )
        return base
    observed_at = _parse_time(checked_at)
    if observed_at is None:
        base.reason = (
            f"malformed checked_at {checked_at!r}: verdict freshness "
            "cannot be proven from an unparseable timestamp"
        )
        return base
    age = (now - observed_at).total_seconds()
    if age > max_age_seconds:
        base.reason = (
            f"stale verdict: checked_at {checked_at} is {age:.0f}s old, "
            f"max age {max_age_seconds:.0f}s"
        )
        return base
    if age < -MAX_CLOCK_SKEW_SECONDS:
        base.reason = (
            f"future-dated verdict: checked_at {checked_at} is "
            f"{-age:.0f}s in the future, beyond the "
            f"{MAX_CLOCK_SKEW_SECONDS:.0f}s clock-skew allowance"
        )
        return base
    if verdict == "approve":
        base.outcome = "pass"
        return base
    if verdict == "deny":
        base.reason = (
            "Witness deny: " + "; ".join(mismatches)
            if mismatches
            else "Witness deny (no mismatch named)"
        )
        return base
    if verdict == "unknown":
        if unknown_policy == "allow":
            base.outcome = "pass"
            base.unknown_allowed = True
            base.reason = (
                "unknown allowed by config for this check — "
                "explicit risk, recorded here, not a silent promotion"
            )
            return base
        base.reason = "Witness unknown blocks by default (unknown_policy: block)"
        return base
    base.reason = f"unrecognized verdict {verdict!r} — treated as blocking"
    return base


@dataclass
class GateResult:
    gate: str
    outcome: str  # "cleared" | "blocked"
    checks: List[CheckResult] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "gate": self.gate,
            "outcome": self.outcome,
            "checks": [c.to_dict() for c in self.checks],
        }


def decide_gate(gate_name: str, checks: List[CheckResult]) -> GateResult:
    outcome = "cleared" if all(c.outcome == "pass" for c in checks) else "blocked"
    return GateResult(gate=gate_name, outcome=outcome, checks=checks)


def decide_release(gates: List[GateResult]) -> str:
    """Release outcome: cleared iff every gate cleared."""
    if not gates:
        return "refused"
    return "cleared" if all(g.outcome == "cleared" for g in gates) else "blocked"
