"""Ledger: hash-chained release events (NexusOne pattern).

Every check appends a ``release_check`` event; every human
approval appends a ``release_approval`` event naming the check
event it rests on. Backend selection mirrors Witness OS:
NexusOne SQLiteBackend is primary, imported read-only; only if
that import fails does the vendored stdlib-only copy in
``witness.sqlite_backend`` engage (same events schema and hash
recipe, so either backend's chain verifies).

Check appends are FAIL-SOFT (a ledger problem must never suppress
a check report). Approval appends are FAIL-CLOSED (an approval
that cannot be recorded is not an approval).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_NEXUSONE_HOME = Path.home() / "workspace" / "NexusOne"
_WITNESS_HOME = Path.home() / "workspace" / "WitnessOS"
for _home in (_NEXUSONE_HOME, _WITNESS_HOME):
    if str(_home) not in sys.path:
        sys.path.insert(0, str(_home))

_DEFAULT_LEDGER = Path(__file__).resolve().parent.parent / "releases.sqlite"


def default_ledger_path() -> Path:
    return _DEFAULT_LEDGER


def _load_backend_class():
    """NexusOne first, vendored Witness copy second. Raises only if neither works."""
    try:
        from nexus_one.memory import SQLiteBackend

        return SQLiteBackend
    except ImportError:
        from witness.sqlite_backend import SQLiteBackend

        return SQLiteBackend


def append_event(
    event_type: str,
    payload: Dict[str, Any],
    ledger_path: str | Path | None = None,
) -> Tuple[bool, str, Optional[int]]:
    """Append one event. Returns (ok, detail, seq-or-None). Never raises."""
    path = Path(ledger_path) if ledger_path is not None else _DEFAULT_LEDGER
    try:
        backend_cls = _load_backend_class()
    except Exception as exc:
        return False, f"ledger unavailable: could not import ledger backend ({exc})", None
    try:
        backend = backend_cls(path)
        try:
            event = backend.append_event(event_type, payload)
            return True, f"appended event seq {event.seq} to {path}", event.seq
        finally:
            backend.close()
    except Exception as exc:
        return False, f"ledger unavailable: {exc}", None


def replay_events(ledger_path: str | Path | None = None) -> List[Dict[str, Any]]:
    """Replay all events as dicts. Raises on ledger problems."""
    path = Path(ledger_path) if ledger_path is not None else _DEFAULT_LEDGER
    backend_cls = _load_backend_class()
    backend = backend_cls(path)
    try:
        return [event.to_dict() for event in backend.replay()]
    finally:
        backend.close()


def latest_cleared_check(
    ledger_path: str | Path | None,
    config_sha256: str,
) -> Optional[Dict[str, Any]]:
    """Latest release_check event for this exact config hash with outcome cleared."""
    for event in reversed(replay_events(ledger_path)):
        if event["type"] != "release_check":
            continue
        payload = event["payload"]
        if payload.get("config_sha256") == config_sha256 and payload.get("outcome") == "cleared":
            return event
    return None


def audit_ledger(ledger_path: str | Path | None = None) -> Tuple[bool, str]:
    """Verify the chain and the check→approval linkage.

    Returns (ok, detail). A tampered chain fails; an approval whose
    check event is missing, blocked, or for a different config hash
    is a finding, not a pass.
    """
    path = Path(ledger_path) if ledger_path is not None else _DEFAULT_LEDGER
    try:
        from witness.ledger_audit import audit_nexusone_db

        audit = audit_nexusone_db(str(path))
        if not audit.ok:
            return False, f"chain verification failed: {audit.detail}"
    except Exception as exc:
        return False, f"ledger audit unavailable: {exc}"
    try:
        events = replay_events(path)
    except Exception as exc:
        return False, f"ledger replay failed: {exc}"
    checks = {e["seq"]: e for e in events if e["type"] == "release_check"}
    problems: List[str] = []
    for event in events:
        if event["type"] != "release_approval":
            continue
        payload = event["payload"]
        check_seq = payload.get("check_event_seq")
        check = checks.get(check_seq)
        if check is None:
            problems.append(
                f"approval seq {event['seq']}: no release_check event seq {check_seq}"
            )
        elif check["payload"].get("outcome") != "cleared":
            problems.append(
                f"approval seq {event['seq']}: check event seq {check_seq} "
                f"was {check['payload'].get('outcome')!r}, not cleared"
            )
        elif check["payload"].get("config_sha256") != payload.get("config_sha256"):
            problems.append(
                f"approval seq {event['seq']}: config hash does not match "
                f"check event seq {check_seq}"
            )
    if problems:
        return False, "approval linkage problems: " + "; ".join(problems)
    return True, (
        f"chain valid, {len(events)} events "
        f"({len(checks)} checks, "
        f"{sum(1 for e in events if e['type'] == 'release_approval')} approvals), "
        "all approvals rest on cleared checks for the same config"
    )


def _public(obj: Any) -> Any:
    """Strip Release OS's private _-prefixed keys from a config dict."""
    if isinstance(obj, dict):
        return {k: _public(v) for k, v in obj.items() if not k.startswith("_")}
    if isinstance(obj, list):
        return [_public(v) for v in obj]
    return obj


def check_payload(report: Dict[str, Any]) -> Dict[str, Any]:
    """The release_check ledger payload: the report, minus private keys."""
    return _public(report)
