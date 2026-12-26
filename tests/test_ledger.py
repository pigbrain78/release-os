"""Ledger: hash chain, cleared-check lookup, approval linkage (DESIGN.md §6)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from release.ledger import (
    append_event,
    audit_ledger,
    latest_cleared_check,
    replay_events,
)


def _check_payload(outcome, sha):
    return {
        "release": "demo-1.0.0",
        "config_sha256": sha,
        "outcome": outcome,
        "gates": [],
        "checked_at": "2026-12-09T00:00:00+00:00",
        "checker": "release-os v1",
        "witness_execution": {
            "isolated": True, "clean_checkout": True,
            "mode": "isolated-clean-checkout", "legacy_opt_out": False,
        },
    }


def test_append_and_replay_chain(tmp_path):
    ledger = tmp_path / "r.sqlite"
    ok, _, seq = append_event("release_check", _check_payload("cleared", "a" * 64), ledger)
    assert ok and seq == 1
    ok, _, seq = append_event("release_approval", {"config_sha256": "a" * 64}, ledger)
    assert ok and seq == 2
    events = replay_events(ledger)
    assert [e["type"] for e in events] == ["release_check", "release_approval"]
    assert events[1]["prev_hash"] == events[0]["event_hash"]


def test_latest_cleared_check_requires_cleared_and_same_hash(tmp_path):
    ledger = tmp_path / "r.sqlite"
    append_event("release_check", _check_payload("blocked", "a" * 64), ledger)
    assert latest_cleared_check(ledger, "a" * 64) is None
    append_event("release_check", _check_payload("cleared", "b" * 64), ledger)
    assert latest_cleared_check(ledger, "a" * 64) is None
    ok, _, seq = append_event("release_check", _check_payload("cleared", "a" * 64), ledger)
    found = latest_cleared_check(ledger, "a" * 64)
    assert found is not None and found["seq"] == seq


def test_audit_ok_with_linked_approval(tmp_path, release_os_identity):
    # SEC-026: the linked approval must also be authenticated by
    # the registered Release OS key labelled "Angela".
    from release.approval import sign_approval

    ledger = tmp_path / "r.sqlite"
    _, _, seq = append_event("release_check", _check_payload("cleared", "a" * 64), ledger)
    append_event(
        "release_approval",
        sign_approval(
            {"config_sha256": "a" * 64, "check_event_seq": seq,
             "approver": "Angela"},
            release_os_identity["identity"]),
        ledger,
    )
    ok, detail = audit_ledger(ledger)
    assert ok, detail


def test_audit_flags_approval_without_check(tmp_path):
    ledger = tmp_path / "r.sqlite"
    append_event(
        "release_approval",
        {"config_sha256": "a" * 64, "check_event_seq": 99, "approver": "Angela"},
        ledger,
    )
    ok, detail = audit_ledger(ledger)
    assert not ok
    assert "no release_check event seq 99" in detail


def test_audit_flags_approval_on_blocked_check(tmp_path):
    ledger = tmp_path / "r.sqlite"
    _, _, seq = append_event("release_check", _check_payload("blocked", "a" * 64), ledger)
    append_event(
        "release_approval",
        {"config_sha256": "a" * 64, "check_event_seq": seq, "approver": "Angela"},
        ledger,
    )
    ok, detail = audit_ledger(ledger)
    assert not ok
    assert "not cleared" in detail


def test_audit_flags_tampered_chain(tmp_path):
    ledger = tmp_path / "r.sqlite"
    append_event("release_check", _check_payload("cleared", "a" * 64), ledger)
    # Tamper a covered byte: change the stored payload via SQL, so
    # the recorded event_hash no longer matches the body.
    import sqlite3

    conn = sqlite3.connect(str(ledger))
    conn.execute(
        "UPDATE events SET payload = REPLACE(payload, 'cleared', 'blocked') WHERE seq = 1"
    )
    conn.commit()
    conn.close()
    ok, detail = audit_ledger(ledger)
    assert not ok
