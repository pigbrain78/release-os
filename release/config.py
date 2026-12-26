"""Release config: load, hash, validate.

A release is a named configuration (repo + ref + destination +
required checks); no gate is enforced unless it is in that
release's config. A release with no gates is refused, not
auto-approved.

Config format (JSON):

{
  "name": "witness-os-1.1.0",
  "repo": "pigbrain78/witness-os",
  "ref": "abc123...",
  "destination": "github-push",
  "gates": [
    {"gate": "github-push", "checks": [
      {"name": "tests",
       "claim": {"artifact": "STATUS.json", "type": "status",
                 "claimed": {"vectors_executed": 12},
                 "command": ["bash", "verify.sh"],
                 "cwd": "/path/to/project"},
       "max_age_seconds": 3600,
       "unknown_policy": "block",
       "second_witness": false}
      (witness runs isolated + clean-checkout by default; the config
       cannot downgrade that — see release/observer.py SEC-013)
    ]}
  ],
  "expected_sha256": "<optional: sha-256 of the canonical config
                      content with this field removed; mismatch
                      means the config was tampered with>"
}

expected_sha256 is computed over the canonical JSON
(sort_keys, compact separators) of the config with the
expected_sha256 key removed.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict

KNOWN_DESTINATIONS = ("github-push", "github-merge", "testflight")


class ConfigError(Exception):
    """Malformed config: the checker refuses to speak (exit 2)."""


class RefusedError(ConfigError):
    """Config is well-formed but uncheckable (no gates)."""


def canonical_config(config: Dict[str, Any]) -> str:
    """Canonical bytes of a config, minus its expected_sha256 field
    and any private _-prefixed keys load_config adds."""
    body = {
        k: v
        for k, v in config.items()
        if k != "expected_sha256" and not k.startswith("_")
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def hash_file_bytes(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_config(path: str | Path) -> Dict[str, Any]:
    """Load and validate a release config.

    Returns the config dict with two added keys:
    ``_path`` (str) and ``_sha256`` (sha-256 of the file bytes).
    Raises ConfigError / RefusedError on anything uncheckable.
    """
    path = Path(path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read release config {path}: {exc}") from exc
    try:
        config = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"release config {path} is not valid JSON: {exc}") from exc
    if not isinstance(config, dict):
        raise ConfigError("release config must be a JSON object")
    config["_path"] = str(path)
    config["_sha256"] = hashlib.sha256(raw).hexdigest()

    expected = config.get("expected_sha256")
    if expected is not None:
        actual = hashlib.sha256(canonical_config(config).encode()).hexdigest()
        if expected != actual:
            raise ConfigError(
                "tampered release config: expected_sha256 "
                f"{expected[:12]}…, observed {actual[:12]}… — "
                "refusing to check"
            )

    for field in ("name", "repo", "ref", "destination"):
        if not isinstance(config.get(field), str) or not config[field]:
            raise ConfigError(f"release config missing non-empty string field: {field!r}")
    gates = config.get("gates")
    if not isinstance(gates, list):
        raise ConfigError("release config field 'gates' must be a list")
    if not gates:
        raise RefusedError(
            "refused: release configures no gates — "
            "a release with no gates is refused, not auto-approved"
        )
    for gate in gates:
        if not isinstance(gate, dict) or not gate.get("gate"):
            raise ConfigError("each gate must be an object with a non-empty 'gate' name")
        checks = gate.get("checks")
        if not isinstance(checks, list) or not checks:
            raise ConfigError(
                f"gate {gate.get('gate')!r} must configure at least one check"
            )
        for check in checks:
            if not isinstance(check, dict) or not check.get("name"):
                raise ConfigError("each check must be an object with a non-empty 'name'")
            claim = check.get("claim")
            if not isinstance(claim, dict) or not claim.get("artifact"):
                raise ConfigError(
                    f"check {check.get('name')!r} must name a witness claim "
                    "with an 'artifact'"
                )
            for downgrade in ("isolated", "clean_checkout", "witness_mode",
                              "allow_unisolated", "allow_in_place"):
                if downgrade in check or downgrade in (check.get("claim") or {}):
                    raise ConfigError(
                        f"check {check['name']!r}: {downgrade!r} may not be "
                        "set in the release config — isolated clean-checkout "
                        "witnessing is the default and only the caller/CLI "
                        "legacy opt-out flags may downgrade it, labelled "
                        "(SEC-013); a config must not weaken its own gates"
                    )
            policy = check.get("unknown_policy", "block")
            if policy not in ("block", "allow"):
                raise ConfigError(
                    f"check {check['name']!r}: unknown_policy must be "
                    f"'block' or 'allow', got {policy!r}"
                )
            max_age = check.get("max_age_seconds", 3600)
            if not isinstance(max_age, (int, float)) or max_age <= 0:
                raise ConfigError(
                    f"check {check['name']!r}: max_age_seconds must be a "
                    "positive number"
                )
    return config
