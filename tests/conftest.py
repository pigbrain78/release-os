"""Shared helpers: fake Witness verdicts and config builders."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path.home() / "workspace" / "WitnessOS"))

from witness.verdict import build_verdict  # noqa: E402

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
HONEST_PROJECT = FIXTURES / "honest_project"


def fake_verdict(kind, *, checked_at=None, mismatches=None):
    """A Witness verdict of the requested kind, built the real way."""
    if kind == "approve":
        return build_verdict(
            artifact_sha256="0" * 64,
            claimed={"tests": 2, "passed": 2},
            observed={"tests": 2, "passed": 2},
            evidence=["cmd: pytest -q (exit 0)"],
        )
    if kind == "deny":
        return build_verdict(
            artifact_sha256="0" * 64,
            claimed={"tests": 2, "passed": 2},
            observed={"tests": 2, "passed": 1},
            mismatches=mismatches or ["passed: claimed 2, observed 1"],
            evidence=["cmd: pytest -q (exit 1)"],
        )
    if kind == "unknown":
        return build_verdict(
            artifact_sha256="0" * 64,
            claimed={"tests": 2, "passed": 2},
            observed={},
            run_failed=True,
            run_reason="runner missing",
        )
    raise ValueError(kind)


def set_checked_at(verdict, when):
    verdict.checked_at = when
    return verdict


def stale_verdict(kind="approve", *, age_seconds=7200):
    when = (datetime.now(timezone.utc) - timedelta(seconds=age_seconds)).isoformat()
    return set_checked_at(fake_verdict(kind), when)


def honest_claim(*, python):
    """A real test claim against the honest fixture project."""
    return {
        "artifact": str(HONEST_PROJECT / "test_honest.py"),
        "type": "test",
        "claimed": {"tests": 2, "passed": 2, "failed": 0, "skipped": 0, "errors": 0},
        "command": [python, "-m", "pytest", "-q"],
        "cwd": str(HONEST_PROJECT),
    }


def release_config(*, checks, destination="github-push", name="demo-1.0.0", **extra):
    cfg = {
        "name": name,
        "repo": "pigbrain78/demo",
        "ref": "deadbeef",
        "destination": destination,
        "gates": [{"gate": destination, "checks": checks}],
    }
    cfg.update(extra)
    return cfg


def write_config(path, config):
    Path(path).write_text(json.dumps(config, indent=2))
    return str(path)


def check_spec(name="tests", *, claim=None, **overrides):
    spec = {"name": name, "claim": claim or {"artifact": str(HONEST_PROJECT / "test_honest.py")}}
    spec.update(overrides)
    return spec
