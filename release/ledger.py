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

Audit additionally verifies, by default, that every approval is
authenticated by a registered Release OS key (SEC-026,
release/approval.py) and that every cleared check ran under the
isolated clean-checkout witness mode (SEC-013). Legacy-labelled
or pre-fix (unlabelled) events are findings unless the caller
passes the explicit legacy opt-outs — audit never silently
upgrades them.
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


def audit_ledger(ledger_path: str | Path | None = None, *,
                 registry: Dict[str, Any] | None = None,
                 allow_unauthenticated_legacy_approvals: bool = False,
                 allow_legacy_witness_checks: bool = False,
                 ) -> Tuple[bool, str]:
    """Verify chain, check→approval linkage, approval authentication
    (SEC-026) and cleared-check witness mode (SEC-013).

    A tampered chain fails; an approval whose check event is
    missing, blocked, or for a different config hash is a finding;
    an approval that is not authenticated-trusted, and a cleared
    check that did not provably run isolated in a clean checkout,
    are findings unless the matching explicit legacy opt-out is
    given (and then they are named as legacy in the detail).
    """
    from release.approval import verify_approval
    from release.local_identity import load_registry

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
    if registry is None:
        try:
            registry = load_registry()
        except Exception as exc:
            return False, f"release-os registry unreadable: {exc}"
    checks = {e["seq"]: e for e in events if e["type"] == "release_check"}
    problems: List[str] = []
    legacy_notes: List[str] = []
    for event in events:
        if event["type"] == "release_check":
            payload = event["payload"]
            if payload.get("outcome") != "cleared":
                continue
            execution = payload.get("witness_execution") or {}
            if execution.get("mode") != "isolated-clean-checkout":
                note = (
                    f"cleared check seq {event['seq']}: witness mode "
                    f"{execution.get('mode')!r} is not "
                    "isolated-clean-checkout (legacy or pre-fix check)")
                if allow_legacy_witness_checks:
                    legacy_notes.append(note + " — accepted via explicit "
                                        "legacy opt-out")
                else:
                    problems.append(note)
            continue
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
        auth = verify_approval(payload, registry)
        if auth["mode"] != "authenticated-trusted":
            note = (
                f"approval seq {event['seq']}: authentication "
                f"{auth['mode']} — " + "; ".join(auth["errors"]))
            if (allow_unauthenticated_legacy_approvals
                    and auth["mode"] == "unauthenticated-legacy"):
                legacy_notes.append(note + " — accepted via explicit "
                                    "legacy opt-out")
            else:
                problems.append(note)
    if problems:
        return False, "ledger audit findings: " + "; ".join(problems)
    detail = (
        f"chain valid, {len(events)} events "
        f"({len(checks)} checks, "
        f"{sum(1 for e in events if e['type'] == 'release_approval')} approvals), "
        "all approvals rest on cleared isolated-clean-checkout checks "
        "for the same config and are authenticated by registered "
        "Release OS keys"
    )
    if legacy_notes:
        detail += "; LEGACY accepted by explicit opt-out: " + "; ".join(legacy_notes)
    return True, detail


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
