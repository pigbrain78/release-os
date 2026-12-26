"""P0 regressions: SEC-013 (isolated clean-checkout witness),
SEC-026 (authenticated approval / trusted signatures), SEC-025
(distinct Release OS signer identity).

Each test pins the fail-closed default and, where a legacy opt-out
exists, that it is explicit and labelled — never silent.
"""

import json
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import release.observer as observer
from conftest import HONEST_PROJECT, check_spec, fake_verdict, release_config, write_config
from release.approval import APPROVAL_DOMAIN, verify_approval
from release.cli import main, run_approve, run_check
from release.ledger import audit_ledger, replay_events
from release.local_identity import (
    IdentityError,
    default_key_path,
    default_registry_path,
    ensure_local_identity,
    generate_identity,
    load_identity,
    load_registry,
    register_public_key,
    verify_signature_block,
)
from release.observer import observe_check


def _patch_approve(monkeypatch, seen=None):
    def fake_verify(claim, timeout=300, **kwargs):
        if seen is not None:
            seen.update(kwargs)
        return fake_verdict("approve")

    monkeypatch.setattr(observer, "verify", fake_verify)


def _cleared(monkeypatch, tmp_path, **check_kwargs):
    _patch_approve(monkeypatch)
    cfg = write_config(
        tmp_path / "release.json",
        release_config(checks=[check_spec()]))
    ledger = str(tmp_path / "r.sqlite")
    report, code = run_check(cfg, ledger_path=ledger, **check_kwargs)
    assert code == 0 and report["outcome"] == "cleared", report
    return cfg, ledger, report


def _no_identity_env(monkeypatch, tmp_path):
    empty = tmp_path / "no-identity"
    monkeypatch.setenv("RELEASE_OS_PRIVATE_KEY_FILE",
                       str(empty / "identity.key"))
    monkeypatch.setenv("RELEASE_OS_REGISTRY_FILE",
                       str(empty / "registry.json"))
    monkeypatch.delenv("RELEASE_OS_PRIVATE_KEY_HEX", raising=False)


# --- SEC-013: isolated + clean-checkout witness by default ----------

def test_sec013_observer_passes_isolated_clean_checkout_by_default():
    seen = {}

    def fake_verify(claim, timeout=300, **kwargs):
        seen.update(kwargs)
        return fake_verdict("approve")

    spec = check_spec(claim={"artifact": str(HONEST_PROJECT / "test_honest.py")})
    obs = observe_check(spec, verify_fn=fake_verify)
    assert seen == {"clean_checkout": True, "isolated": True}
    assert obs.observed and obs.verdict == "approve"
    assert obs.witness_execution["mode"] == "isolated-clean-checkout"
    assert obs.witness_execution["legacy_opt_out"] is False


def test_sec013_second_witness_also_isolated_clean_checkout():
    seen = {}

    def fake_second(claim, timeout=300, **kwargs):
        seen.update(kwargs)
        return fake_verdict("approve")

    spec = check_spec(
        claim={"artifact": str(HONEST_PROJECT / "test_honest.py")},
        second_witness=True)
    obs = observe_check(spec, second_witness_fn=fake_second)
    assert seen == {"clean_checkout": True, "isolated": True}
    assert obs.verdict == "approve"


def test_sec013_in_place_verdict_cannot_clear():
    """A verify fn that ignores clean_checkout (in-place run_mode)
    blocks instead of clearing."""
    def in_place(claim, timeout=300, **kwargs):
        verdict = fake_verdict("approve")
        verdict.observed["run_mode"] = "in-place"
        return verdict

    spec = check_spec(claim={"artifact": str(HONEST_PROJECT / "test_honest.py")})
    obs = observe_check(spec, verify_fn=in_place)
    assert obs.observed is False
    assert "clean checkout required" in obs.observation_error


def test_sec013_unisolated_verdict_cannot_clear():
    def unisolated(claim, timeout=300, **kwargs):
        verdict = fake_verdict("approve")
        verdict.evidence = ["cmd: pytest -q (exit 0)"]  # no bwrap
        return verdict

    spec = check_spec(claim={"artifact": str(HONEST_PROJECT / "test_honest.py")})
    obs = observe_check(spec, verify_fn=unisolated)
    assert obs.observed is False
    assert "no bwrap" in obs.observation_error


def test_sec013_run_check_default_mode_labelled_in_report_and_ledger(
        monkeypatch, tmp_path):
    seen = {}
    _patch_approve(monkeypatch, seen)
    cfg = write_config(tmp_path / "release.json",
                       release_config(checks=[check_spec()]))
    ledger = str(tmp_path / "r.sqlite")
    report, code = run_check(cfg, ledger_path=ledger)
    assert code == 0
    assert seen == {"clean_checkout": True, "isolated": True}
    assert report["witness_execution"]["mode"] == "isolated-clean-checkout"
    check = report["gates"][0]["checks"][0]
    assert check["witness_execution"]["mode"] == "isolated-clean-checkout"
    event = replay_events(ledger)[0]
    assert event["payload"]["witness_execution"]["mode"] == \
        "isolated-clean-checkout"


def test_sec013_legacy_opt_out_is_explicit_and_labelled(monkeypatch, tmp_path):
    cfg, ledger, report = _cleared(
        monkeypatch, tmp_path,
        allow_unisolated_witness_legacy=True,
        allow_in_place_witness_legacy=True)
    assert report["witness_execution"]["legacy_opt_out"] is True
    assert report["witness_execution"]["mode"].startswith("legacy-opt-out:")
    # A default authenticated approval cannot launder legacy evidence…
    result, code = run_approve(cfg, approver="Angela", ledger_path=ledger)
    assert code == 1 and "not" in result["reason"]
    assert "isolated-clean-checkout" in result["reason"]
    # …and audit flags the cleared legacy check by default.
    ok, detail = audit_ledger(ledger)
    assert not ok and "witness mode" in detail
    ok, detail = audit_ledger(ledger, allow_legacy_witness_checks=True)
    assert ok and "LEGACY" in detail


def test_sec013_config_cannot_downgrade_witness(monkeypatch, tmp_path):
    _patch_approve(monkeypatch)
    cfg = write_config(
        tmp_path / "release.json",
        release_config(checks=[check_spec(isolated=False)]))
    report, code = run_check(cfg, ledger_path=str(tmp_path / "r.sqlite"))
    assert code == 2 and report["outcome"] == "refused"
    assert "must not weaken its own gates" in report["reason"]


# --- SEC-026: authenticated approval, trusted signatures ------------

def test_sec026_approve_by_name_only_refused(monkeypatch, tmp_path):
    cfg, ledger, _ = _cleared(monkeypatch, tmp_path)
    _no_identity_env(monkeypatch, tmp_path)
    result, code = run_approve(cfg, approver="Mallory", ledger_path=ledger)
    assert code == 2 and result["outcome"] == "refused"
    assert "not authenticated" in result["reason"]
    assert not [e for e in replay_events(ledger)
                if e["type"] == "release_approval"]


def test_sec026_unregistered_key_cannot_approve(monkeypatch, tmp_path):
    cfg, ledger, _ = _cleared(monkeypatch, tmp_path)
    stranger = generate_identity("Angela")
    result, code = run_approve(
        cfg, approver="Angela", ledger_path=ledger,
        identity=stranger, registry={})
    assert code == 2 and "not registered" in result["reason"]
    assert not [e for e in replay_events(ledger)
                if e["type"] == "release_approval"]


def test_sec026_approver_name_must_match_registry_label(
        monkeypatch, tmp_path, release_os_identity):
    cfg, ledger, _ = _cleared(monkeypatch, tmp_path)
    result, code = run_approve(cfg, approver="Mallory", ledger_path=ledger)
    assert code == 2
    assert "does not match the registry label" in result["reason"]


def test_sec026_authenticated_approval_signed_and_audits(
        monkeypatch, tmp_path, release_os_identity):
    cfg, ledger, _ = _cleared(monkeypatch, tmp_path)
    result, code = run_approve(cfg, approver="Angela", ledger_path=ledger)
    assert code == 0
    assert result["authentication"]["mode"] == "authenticated"
    assert result["authentication"]["fingerprint"] == \
        release_os_identity["identity"].fingerprint
    approval = [e for e in replay_events(ledger)
                if e["type"] == "release_approval"][0]["payload"]
    assert approval["authentication"]["mode"] == "authenticated"
    assert approval["authentication"]["signature"]["domain"] == \
        APPROVAL_DOMAIN
    auth = verify_approval(approval)
    assert auth["mode"] == "authenticated-trusted", auth
    ok, detail = audit_ledger(ledger)
    assert ok, detail
    # Tampering with the signed approver breaks verification.
    forged = dict(approval, approver="Mallory")
    assert verify_approval(forged)["mode"] == "invalid"


def test_sec026_legacy_approval_labelled_and_flagged(
        monkeypatch, tmp_path):
    cfg, ledger, _ = _cleared(monkeypatch, tmp_path)
    _no_identity_env(monkeypatch, tmp_path)
    result, code = run_approve(
        cfg, approver="Angela", ledger_path=ledger,
        allow_unauthenticated_legacy=True)
    assert code == 0
    assert result["authentication"]["mode"] == "unauthenticated-legacy"
    approval = [e for e in replay_events(ledger)
                if e["type"] == "release_approval"][0]["payload"]
    assert approval["authentication"]["mode"] == "unauthenticated-legacy"
    assert "claimed, not proven" in approval["authentication"]["warning"]
    ok, detail = audit_ledger(ledger)
    assert not ok and "unauthenticated-legacy" in detail
    ok, detail = audit_ledger(
        ledger, allow_unauthenticated_legacy_approvals=True)
    assert ok and "LEGACY" in detail


def test_sec026_unsigned_export_and_verify_refused_by_default(
        monkeypatch, tmp_path, capsys):
    from release.attestation import (
        AttestationError,
        export_attestation,
        verify_attestation_file,
    )

    cfg, ledger, _ = _cleared(monkeypatch, tmp_path)
    assert run_approve(cfg, approver="Angela", ledger_path=ledger)[1] == 0
    with pytest.raises(AttestationError, match="unsigned.*refused"):
        export_attestation(cfg, ledger_path=ledger)
    legacy = export_attestation(
        cfg, ledger_path=ledger, allow_legacy_unauthenticated=True)
    assert legacy["predicate"]["unsigned"] is True
    out = tmp_path / "legacy.json"
    out.write_text(json.dumps(legacy))
    result, code = verify_attestation_file(str(out))
    assert code == 1 and result["valid"] is False
    result, code = verify_attestation_file(
        str(out), allow_legacy_unauthenticated=True)
    assert code == 0 and result["legacyUnauthenticated"] is True


def test_sec026_export_refuses_unauthenticated_approval(
        monkeypatch, tmp_path, release_os_identity):
    from release.attestation import AttestationError, export_attestation

    cfg, ledger, _ = _cleared(monkeypatch, tmp_path)
    assert run_approve(
        cfg, approver="Angela", ledger_path=ledger,
        allow_unauthenticated_legacy=True)[1] == 0
    with pytest.raises(AttestationError, match="legacy evidence"):
        export_attestation(
            cfg, ledger_path=ledger,
            signer=release_os_identity["identity"])


def test_sec026_cli_approve_without_identity_refused(
        monkeypatch, tmp_path, capsys):
    cfg, ledger, _ = _cleared(monkeypatch, tmp_path)
    _no_identity_env(monkeypatch, tmp_path)
    assert main(["approve", cfg, "--approver", "Angela",
                 "--ledger", ledger]) == 2
    assert "not authenticated" in capsys.readouterr().out
    assert main(["approve", cfg, "--approver", "Angela",
                 "--ledger", ledger,
                 "--allow-unauthenticated-legacy"]) == 0
    assert "unauthenticated-legacy" in capsys.readouterr().out


# --- SEC-025: distinct Release OS signer identity -------------------

def test_sec025_default_paths_are_release_os_not_spike_d(monkeypatch):
    for var in ("RELEASE_OS_PRIVATE_KEY_FILE", "RELEASE_OS_REGISTRY_FILE",
                "RELEASE_OS_PRIVATE_KEY_HEX"):
        monkeypatch.delenv(var, raising=False)
    # Legacy env vars are ignored, not honoured as a fallback.
    monkeypatch.setenv("SPIKE_D_PRIVATE_KEY_FILE", "/tmp/spike/identity.key")
    monkeypatch.setenv("SPIKE_D_REGISTRY_FILE", "/tmp/spike/registry.json")
    assert default_key_path() == \
        Path.home() / ".config" / "release-os" / "identity.key"
    assert default_registry_path() == \
        Path.home() / ".config" / "release-os" / "registry.json"


def test_sec025_release_os_env_honoured(monkeypatch, tmp_path):
    monkeypatch.setenv("RELEASE_OS_PRIVATE_KEY_FILE",
                       str(tmp_path / "k.key"))
    monkeypatch.setenv("RELEASE_OS_REGISTRY_FILE",
                       str(tmp_path / "r.json"))
    assert default_key_path() == tmp_path / "k.key"
    assert default_registry_path() == tmp_path / "r.json"


def test_sec025_legacy_shared_key_path_refused(monkeypatch):
    legacy = Path.home() / ".config" / "spike-d" / "identity.key"
    monkeypatch.setenv("RELEASE_OS_PRIVATE_KEY_FILE", str(legacy))
    monkeypatch.delenv("RELEASE_OS_PRIVATE_KEY_HEX", raising=False)
    # Refused by path, before any key material is read.
    with pytest.raises(IdentityError, match="legacy shared spike-d"):
        load_identity("Angela")
    with pytest.raises(IdentityError, match="legacy shared spike-d"):
        ensure_local_identity("Angela", key_path=legacy,
                              registry_path=Path("/tmp/unused-registry.json"))


def test_sec025_identity_init_mints_distinct_key(tmp_path, monkeypatch, capsys):
    key_path = tmp_path / "release-os" / "identity.key"
    registry_path = tmp_path / "release-os" / "registry.json"
    monkeypatch.setenv("RELEASE_OS_PRIVATE_KEY_FILE", str(key_path))
    monkeypatch.setenv("RELEASE_OS_REGISTRY_FILE", str(registry_path))
    monkeypatch.delenv("RELEASE_OS_PRIVATE_KEY_HEX", raising=False)
    assert main(["identity-init", "--label", "Sean"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["label"] == "Sean"
    assert out["key_path"] == str(key_path)
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(key_path.parent.stat().st_mode) == 0o700
    registry = load_registry(registry_path)
    assert registry[out["fingerprint"]]["label"] == "Sean"
    # Idempotent: same key, same fingerprint, never overwritten.
    assert main(["identity-init", "--label", "Sean"]) == 0
    assert json.loads(capsys.readouterr().out)["fingerprint"] == \
        out["fingerprint"]
    # Re-labelling the same key to another approver refuses.
    assert main(["identity-init", "--label", "Mallory"]) == 2
    capsys.readouterr()


def test_sec025_domain_separation_kept(release_os_identity):
    """An approval signature never verifies under the attestation
    domain, and vice versa the domains are distinct strings."""
    identity = release_os_identity["identity"]
    payload = {"approver": "Angela", "config_sha256": "a" * 64}
    block = identity.signature_block(APPROVAL_DOMAIN, payload)
    registry = load_registry()
    assert verify_signature_block(
        block, APPROVAL_DOMAIN, payload, registry=registry)["mode"] == \
        "signed-trusted"
    assert verify_signature_block(
        block, "witness-release-attestation-v2", payload,
        registry=registry)["mode"] == "signed-invalid"
    assert APPROVAL_DOMAIN != "witness-release-attestation-v2"
