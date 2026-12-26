"""Shared helpers: fake Witness verdicts and config builders."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path.home() / "workspace" / "WitnessOS"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest  # noqa: E402

from release.local_identity import ensure_local_identity  # noqa: E402
from witness.verdict import build_verdict  # noqa: E402


@pytest.fixture(autouse=True)
def release_os_identity(tmp_path_factory, monkeypatch):
    """A throwaway registered Release OS key labelled "Angela".

    Approval/export now require an authenticated registered key by
    default (SEC-025/026); tests get an ephemeral one via the
    RELEASE_OS_* env vars, never the operator's real key. Tests
    for the unauthenticated path repoint the env vars at an empty
    directory.
    """
    base = tmp_path_factory.mktemp("release-os-identity")
    key_path = base / "identity.key"
    registry_path = base / "registry.json"
    identity = ensure_local_identity(
        "Angela", key_path=key_path, registry_path=registry_path)
    monkeypatch.setenv("RELEASE_OS_PRIVATE_KEY_FILE", str(key_path))
    monkeypatch.setenv("RELEASE_OS_REGISTRY_FILE", str(registry_path))
    monkeypatch.delenv("RELEASE_OS_PRIVATE_KEY_HEX", raising=False)
    return {"identity": identity, "key_path": key_path,
            "registry_path": registry_path}

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
HONEST_PROJECT = FIXTURES / "honest_project"


def fake_verdict(kind, *, checked_at=None, mismatches=None):
    """A Witness verdict of the requested kind, built the real way."""
    if kind == "approve":
        return build_verdict(
            artifact_sha256="0" * 64,
            claimed={"tests": 2, "passed": 2},
            observed={"tests": 2, "passed": 2,
                      "run_mode": "clean-checkout"},
            evidence=["cmd: bwrap --unshare-net -- pytest -q (exit 0)"],
        )
    if kind == "deny":
        return build_verdict(
            artifact_sha256="0" * 64,
            claimed={"tests": 2, "passed": 2},
            observed={"tests": 2, "passed": 1,
                      "run_mode": "clean-checkout"},
            mismatches=mismatches or ["passed: claimed 2, observed 1"],
            evidence=["cmd: bwrap --unshare-net -- pytest -q (exit 1)"],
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
