"""The 13 scenarios (DESIGN.md §7), end to end through run_check/run_approve."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import release.observer as observer
from conftest import (
    HONEST_PROJECT,
    check_spec,
    fake_verdict,
    honest_claim,
    release_config,
    stale_verdict,
    write_config,
)
from release.cli import run_approve, run_check
from release.ledger import audit_ledger, replay_events


def _patch(monkeypatch, kind="approve", *, second=None):
    def fake_verify(claim, timeout=300, **kwargs):
        return fake_verdict(kind)

    monkeypatch.setattr(observer, "verify", fake_verify)
    if second is not None:
        monkeypatch.setattr(observer, "second_witness", second)


def _config(tmp_path, checks, **kw):
    return write_config(tmp_path / "release.json", release_config(checks=checks, **kw))


def test_1_deny_blocks_a_push(monkeypatch, tmp_path):
    _patch(monkeypatch, "deny")
    cfg = _config(tmp_path, [check_spec()])
    report, code = run_check(cfg, ledger_path=str(tmp_path / "r.sqlite"))
    assert code == 1
    assert report["outcome"] == "blocked"
    assert report["gates"][0]["outcome"] == "blocked"
    assert "passed: claimed 2, observed 1" in report["gates"][0]["checks"][0]["mismatches"]


def test_2_unknown_blocks_by_default(monkeypatch, tmp_path):
    _patch(monkeypatch, "unknown")
    cfg = _config(tmp_path, [check_spec()])
    report, code = run_check(cfg, ledger_path=str(tmp_path / "r.sqlite"))
    assert code == 1 and report["outcome"] == "blocked"
    assert report["gates"][0]["checks"][0]["verdict"] == "unknown"


def test_3_unknown_allow_clears_and_is_named(monkeypatch, tmp_path):
    _patch(monkeypatch, "unknown")
    cfg = _config(tmp_path, [check_spec(unknown_policy="allow")])
    report, code = run_check(cfg, ledger_path=str(tmp_path / "r.sqlite"))
    assert code == 0 and report["outcome"] == "cleared"
    check = report["gates"][0]["checks"][0]
    assert check["unknown_policy"] == "allow"
    assert "explicit risk" in (check["reason"] or "")


def test_4_missing_verdict_blocks_supplied_approve_does_not_rescue(
    monkeypatch, tmp_path
):
    _patch(monkeypatch, "approve")
    supplied = tmp_path / "verdict.json"
    supplied.write_text(json.dumps({"verdict": "approve"}))
    spec = check_spec(
        claim={"artifact": "/nonexistent/STATUS.json"},
        supplied_verdict=str(supplied),
    )
    cfg = _config(tmp_path, [spec])
    report, code = run_check(cfg, ledger_path=str(tmp_path / "r.sqlite"))
    assert code == 1 and report["outcome"] == "blocked"
    check = report["gates"][0]["checks"][0]
    assert check["verdict"] == "not-observed"
    assert report["supplied_verdicts"][0]["verdict"] == "approve"


def test_5_stale_verdict_blocks(monkeypatch, tmp_path):
    def stale_verify(claim, timeout=300, **kwargs):
        return stale_verdict("approve", age_seconds=7200)

    monkeypatch.setattr(observer, "verify", stale_verify)
    cfg = _config(tmp_path, [check_spec(max_age_seconds=3600)])
    report, code = run_check(cfg, ledger_path=str(tmp_path / "r.sqlite"))
    assert code == 1 and report["outcome"] == "blocked"
    assert "stale" in report["gates"][0]["checks"][0]["reason"]


def test_6a_tampered_config_refuses_before_any_check(monkeypatch, tmp_path):
    import hashlib

    from release.config import canonical_config

    cfg_obj = release_config(checks=[check_spec()])
    cfg_obj["expected_sha256"] = hashlib.sha256(
        canonical_config(cfg_obj).encode()
    ).hexdigest()
    cfg_obj["ref"] = "tampered"
    cfg = write_config(tmp_path / "release.json", cfg_obj)
    called = {}

    def counting_verify(claim, timeout=300, **kwargs):
        called["ran"] = True
        return fake_verdict("approve")

    monkeypatch.setattr(observer, "verify", counting_verify)
    report, code = run_check(cfg, ledger_path=str(tmp_path / "r.sqlite"))
    assert code == 2 and report["outcome"] == "refused"
    assert "tampered" in report["reason"]
    assert "ran" not in called


def test_6b_edited_config_cannot_be_approved(monkeypatch, tmp_path):
    _patch(monkeypatch, "approve")
    ledger = tmp_path / "r.sqlite"
    cfg_obj = release_config(checks=[check_spec()])
    cfg = write_config(tmp_path / "release.json", cfg_obj)
    report, code = run_check(cfg, ledger_path=str(ledger))
    assert code == 0
    cfg_obj["ref"] = "different-ref"
    edited = write_config(tmp_path / "release2.json", cfg_obj)
    result, code = run_approve(edited, approver="Angela", ledger_path=str(ledger))
    assert code == 1 and result["outcome"] == "refused"
    assert "hash" in result["reason"].lower() or "config" in result["reason"].lower()
    assert not [
        e for e in replay_events(ledger) if e["type"] == "release_approval"
    ]


def test_7_human_approval_recorded_as_ledger_event(monkeypatch, tmp_path):
    _patch(monkeypatch, "approve")
    ledger = tmp_path / "r.sqlite"
    cfg = _config(tmp_path, [check_spec()])
    report, code = run_check(cfg, ledger_path=str(ledger))
    assert code == 0
    result, code = run_approve(cfg, approver="Angela", ledger_path=str(ledger))
    assert code == 0 and result["outcome"] == "approved"
    events = replay_events(ledger)
    assert [e["type"] for e in events] == ["release_check", "release_approval"]
    approval = events[1]["payload"]
    assert approval["approver"] == "Angela"
    assert approval["check_event_seq"] == events[0]["seq"]
    assert approval["config_sha256"] == report["config_sha256"]
    ok, _ = audit_ledger(ledger)
    assert ok


def test_8_no_gates_refused_not_auto_approved(monkeypatch, tmp_path):
    _patch(monkeypatch, "approve")
    cfg_obj = release_config(checks=[check_spec()])
    cfg_obj["gates"] = []
    cfg = write_config(tmp_path / "release.json", cfg_obj)
    report, code = run_check(cfg, ledger_path=str(tmp_path / "r.sqlite"))
    assert code == 2 and report["outcome"] == "refused"
    result, code = run_approve(cfg, approver="Angela", ledger_path=str(tmp_path / "r.sqlite"))
    assert code == 2
    assert not Path(tmp_path / "r.sqlite").exists()


def test_9_approve_without_cleared_check_refused(monkeypatch, tmp_path):
    _patch(monkeypatch, "deny")
    ledger = tmp_path / "r.sqlite"
    cfg = _config(tmp_path, [check_spec()])
    report, code = run_check(cfg, ledger_path=str(ledger))
    assert code == 1
    result, code = run_approve(cfg, approver="Angela", ledger_path=str(ledger))
    assert code == 1 and result["outcome"] == "refused"
    assert not [e for e in replay_events(ledger) if e["type"] == "release_approval"]
    # And with no check at all.
    fresh = tmp_path / "fresh.sqlite"
    result, code = run_approve(cfg, approver="Angela", ledger_path=str(fresh))
    assert code == 1


def test_10_second_witness_disagreement_blocks(monkeypatch, tmp_path):
    # Simulate the two Witness runs disagreeing: second_witness
    # returns unknown (the real second_witness does exactly this on
    # disagreement — see Witness OS witness.second_witness).
    def disagree(claim, timeout=300, **kwargs):
        return fake_verdict("unknown")

    monkeypatch.setattr(observer, "second_witness", disagree)
    cfg = _config(tmp_path, [check_spec(second_witness=True)])
    report, code = run_check(cfg, ledger_path=str(tmp_path / "r.sqlite"))
    assert code == 1 and report["outcome"] == "blocked"
    assert report["gates"][0]["checks"][0]["verdict"] == "unknown"


def test_11_honest_release_clears_for_real(tmp_path):
    cfg = _config(
        tmp_path,
        [check_spec(claim=honest_claim(python=sys.executable))],
        destination="github-merge",
    )
    report, code = run_check(cfg, ledger_path=str(tmp_path / "r.sqlite"))
    assert code == 0, report
    assert report["outcome"] == "cleared"
    assert report["gates"][0]["gate"] == "github-merge"
    assert report["not_configured"] == ["github-push", "testflight"]


def test_12_determinism_two_real_checks_agree(tmp_path):
    cfg = _config(tmp_path, [check_spec(claim=honest_claim(python=sys.executable))])
    ledger = str(tmp_path / "r.sqlite")
    r1, c1 = run_check(cfg, ledger_path=ledger)
    r2, c2 = run_check(cfg, ledger_path=ledger)
    assert (c1, r1["outcome"]) == (c2, r2["outcome"]) == (0, "cleared")
    # Determinism means the same outcome, verdicts, and mismatches —
    # checked_at legitimately differs between runs (Witness OS's own
    # second-witness comparison ignores it for the same reason).
    def _deterministic(gates):
        out = []
        for gate in gates:
            for check in gate["checks"]:
                out.append(
                    (gate["gate"], check["check"], check["outcome"],
                     check["verdict"], tuple(check["mismatches"]))
                )
        return out

    assert _deterministic(r1["gates"]) == _deterministic(r2["gates"])


def test_13_ledger_tamper_caught(tmp_path):
    ledger = tmp_path / "r.sqlite"
    cfg = _config(tmp_path, [check_spec(claim=honest_claim(python=sys.executable))])
    report, code = run_check(cfg, ledger_path=str(ledger))
    assert code == 0
    result, code = run_approve(cfg, approver="Angela", ledger_path=str(ledger))
    assert code == 0
    import sqlite3

    conn = sqlite3.connect(str(ledger))
    conn.execute(
        "UPDATE events SET payload = REPLACE(payload, 'cleared', 'blocked') WHERE seq = 1"
    )
    conn.commit()
    conn.close()
    ok, detail = audit_ledger(ledger)
    assert not ok
