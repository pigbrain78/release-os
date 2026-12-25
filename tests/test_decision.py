"""Decision rules (DESIGN.md §2.3, §5): pure, no I/O."""

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from release.decision import decide_check, decide_gate, decide_release

NOW = datetime.now(timezone.utc)
FRESH = NOW.isoformat()


def test_approve_fresh_passes():
    r = decide_check("tests", verdict="approve", checked_at=FRESH)
    assert r.outcome == "pass"


def test_deny_blocks_with_mismatch_named():
    r = decide_check(
        "tests", verdict="deny", checked_at=FRESH,
        mismatches=["passed: claimed 2, observed 1"],
    )
    assert r.outcome == "blocked"
    assert "passed: claimed 2, observed 1" in r.reason


def test_unknown_blocks_by_default():
    r = decide_check("tests", verdict="unknown", checked_at=FRESH)
    assert r.outcome == "blocked"
    assert "block" in r.reason


def test_unknown_allow_passes_and_is_named():
    r = decide_check("tests", verdict="unknown", checked_at=FRESH, unknown_policy="allow")
    assert r.outcome == "pass"
    assert r.unknown_allowed is True
    assert "explicit risk" in (r.reason or "")


def test_not_observed_blocks():
    r = decide_check("tests", verdict=None, checked_at=None)
    assert r.outcome == "blocked"
    assert r.verdict == "not-observed"


def test_stale_approve_blocks():
    old = (NOW - timedelta(seconds=7200)).isoformat()
    r = decide_check("tests", verdict="approve", checked_at=old, max_age_seconds=3600)
    assert r.outcome == "blocked"
    assert "stale" in r.reason


def test_stale_beats_deny():
    # Staleness is checked before the verdict kind: an old verdict is
    # not a fresh finding of any kind.
    old = (NOW - timedelta(seconds=7200)).isoformat()
    r = decide_check("tests", verdict="deny", checked_at=old, max_age_seconds=3600)
    assert r.outcome == "blocked"
    assert "stale" in r.reason


def test_fresh_within_max_age_passes():
    recent = (NOW - timedelta(seconds=60)).isoformat()
    r = decide_check("tests", verdict="approve", checked_at=recent, max_age_seconds=3600)
    assert r.outcome == "pass"


def test_gate_cleared_iff_all_checks_pass():
    passing = decide_check("a", verdict="approve", checked_at=FRESH)
    blocked = decide_check("b", verdict="deny", checked_at=FRESH)
    assert decide_gate("g", [passing]).outcome == "cleared"
    assert decide_gate("g", [passing, blocked]).outcome == "blocked"


def test_release_cleared_iff_all_gates_cleared():
    passing = decide_check("a", verdict="approve", checked_at=FRESH)
    g1 = decide_gate("github-push", [passing])
    g2 = decide_gate("testflight", [passing])
    assert decide_release([g1, g2]) == "cleared"
    blocked = decide_check("b", verdict="unknown", checked_at=FRESH)
    assert decide_release([g1, decide_gate("testflight", [blocked])]) == "blocked"
    assert decide_release([]) == "refused"


# --- SEC-003: freshness must fail closed ---------------------------
# A verdict whose checked_at is absent, malformed, or excessively
# future-dated has no proven freshness and must block, whatever the
# verdict kind. Small clock skew (<=60s into the future) is allowed.

FIXED_NOW = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def test_approve_missing_checked_at_blocks():
    for missing in (None, ""):
        r = decide_check("tests", verdict="approve", checked_at=missing,
                         now=FIXED_NOW)
        assert r.outcome == "blocked", missing
        assert "missing" in r.reason


def test_approve_malformed_checked_at_blocks():
    for bad in ("not-a-timestamp", "2026-13-40T99:99:99+00:00", 12345):
        r = decide_check("tests", verdict="approve", checked_at=bad,
                         now=FIXED_NOW)
        assert r.outcome == "blocked", bad
        assert "malformed" in r.reason


def test_approve_future_checked_at_blocks():
    future = (FIXED_NOW + timedelta(seconds=3600)).isoformat()
    r = decide_check("tests", verdict="approve", checked_at=future,
                     now=FIXED_NOW)
    assert r.outcome == "blocked"
    assert "future" in r.reason


def test_approve_within_clock_skew_passes():
    # 60s is the documented allowance; at the boundary it still passes.
    for skew in (30, 60):
        soon = (FIXED_NOW + timedelta(seconds=skew)).isoformat()
        r = decide_check("tests", verdict="approve", checked_at=soon,
                         now=FIXED_NOW)
        assert r.outcome == "pass", skew


def test_approve_just_beyond_clock_skew_blocks():
    soon = (FIXED_NOW + timedelta(seconds=61)).isoformat()
    r = decide_check("tests", verdict="approve", checked_at=soon,
                     now=FIXED_NOW)
    assert r.outcome == "blocked"
    assert "future" in r.reason


def test_unknown_allow_missing_checked_at_blocks():
    # Fail-closed freshness beats unknown_policy "allow".
    r = decide_check("tests", verdict="unknown", checked_at=None,
                     unknown_policy="allow", now=FIXED_NOW)
    assert r.outcome == "blocked"
    assert "missing" in r.reason
    assert r.unknown_allowed is False


def test_malformed_checked_at_beats_deny():
    # Like staleness, unproven freshness is named before verdict kind.
    r = decide_check("tests", verdict="deny", checked_at="garbage",
                     mismatches=["passed: claimed 2, observed 1"],
                     now=FIXED_NOW)
    assert r.outcome == "blocked"
    assert "malformed" in r.reason


def test_expired_checked_at_still_blocks():
    old = (FIXED_NOW - timedelta(seconds=3601)).isoformat()
    r = decide_check("tests", verdict="approve", checked_at=old,
                     max_age_seconds=3600, now=FIXED_NOW)
    assert r.outcome == "blocked"
    assert "stale" in r.reason
