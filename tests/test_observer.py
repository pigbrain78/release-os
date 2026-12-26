"""Observer: Witness verdicts are observed, never trusted (DESIGN.md §2.3).

A supplied verdict file is recorded as evidence only; a missing
artifact blocks even when a supplied approve is present.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from conftest import HONEST_PROJECT, check_spec, fake_verdict
from release.observer import observe_check


def _verdict_fn(kind):
    def run(claim, timeout=300, **kwargs):
        return fake_verdict(kind)

    return run


def test_observe_approve():
    spec = check_spec(claim={"artifact": str(HONEST_PROJECT / "test_honest.py")})
    obs = observe_check(spec, verify_fn=_verdict_fn("approve"))
    assert obs.observed is True
    assert obs.verdict == "approve"
    assert obs.checked_at is not None


def test_observe_deny_carries_mismatch():
    spec = check_spec(claim={"artifact": str(HONEST_PROJECT / "test_honest.py")})
    obs = observe_check(spec, verify_fn=_verdict_fn("deny"))
    assert obs.verdict == "deny"
    assert obs.mismatches == ["passed: claimed 2, observed 1"]


def test_missing_artifact_is_not_observed():
    spec = check_spec(claim={"artifact": "/nonexistent/STATUS.json"})
    obs = observe_check(spec, verify_fn=_verdict_fn("approve"))
    assert obs.observed is False
    assert obs.verdict is None
    assert obs.observation_error is not None


def test_supplied_verdict_recorded_but_never_trusted(tmp_path):
    # A supplied "approve" is recorded as evidence; the gate still
    # depends on the observed run — here the run cannot happen.
    supplied = tmp_path / "verdict.json"
    supplied.write_text(json.dumps({"verdict": "approve"}))
    spec = check_spec(
        claim={"artifact": "/nonexistent/STATUS.json"},
        supplied_verdict=str(supplied),
    )
    obs = observe_check(spec, verify_fn=_verdict_fn("approve"))
    assert obs.supplied_verdict["verdict"] == "approve"
    assert obs.supplied_verdict["sha256"] is not None
    assert obs.observed is False  # the supplied approve changes nothing


def test_witness_failure_is_not_observed():
    def boom(claim, timeout=300, **kwargs):
        raise RuntimeError("witness crashed")

    spec = check_spec(claim={"artifact": str(HONEST_PROJECT / "test_honest.py")})
    obs = observe_check(spec, verify_fn=boom)
    assert obs.observed is False
    assert "witness run failed" in obs.observation_error


def test_second_witness_flag_uses_second_witness():
    seen = {}

    def second(claim, timeout=300, **kwargs):
        seen["called"] = True
        return fake_verdict("approve")

    spec = check_spec(
        claim={"artifact": str(HONEST_PROJECT / "test_honest.py")},
        second_witness=True,
    )
    obs = observe_check(
        spec, verify_fn=_verdict_fn("deny"), second_witness_fn=second
    )
    assert seen["called"] is True
    assert obs.verdict == "approve"
