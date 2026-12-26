"""Attestation export from the release ledger + offline verification."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import release.observer as observer
from conftest import check_spec, fake_verdict, release_config, write_config
from release.cli import main


def _setup(monkeypatch, tmp_path, kind="approve"):
    monkeypatch.setattr(
        observer, "verify", lambda claim, timeout=300, **kwargs: fake_verdict(kind)
    )
    cfg = write_config(
        tmp_path / "release.json", release_config(checks=[check_spec()])
    )
    ledger = str(tmp_path / "r.sqlite")
    return cfg, ledger


def test_export_and_verify_after_clear_and_approve(monkeypatch, tmp_path, capsys):
    cfg, ledger = _setup(monkeypatch, tmp_path, "approve")
    assert main(["check", cfg, "--ledger", ledger]) == 0
    assert main(["approve", cfg, "--approver", "Angela", "--ledger", ledger]) == 0
    capsys.readouterr()
    out = tmp_path / "attestation.json"
    assert main(
        ["export-attestation", cfg, "--ledger", ledger, "--out", str(out)]
    ) == 0
    att = json.loads(out.read_text())
    # SEC-026: export is signed v2 by default, never unsigned.
    assert att["predicateType"].endswith("/v2")
    assert att["predicate"]["unsigned"] is False
    assert att["predicate"]["releasable"] is True
    assert att["predicate"]["witnessVerdict"]["verdict"] == "approve"
    assert att["predicate"]["humanApproval"]["approver"] == "Angela"
    capsys.readouterr()
    assert main(["verify-attestation", str(out)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["valid"] is True
    assert result["releasable"] is True
    assert result["signatureMode"] == "signed-trusted"


def test_export_refused_without_approval(monkeypatch, tmp_path, capsys):
    cfg, ledger = _setup(monkeypatch, tmp_path, "approve")
    assert main(["check", cfg, "--ledger", ledger]) == 0
    capsys.readouterr()
    assert main(["export-attestation", cfg, "--ledger", ledger]) == 1
    assert "refused" in capsys.readouterr().out


def test_export_refused_when_blocked(monkeypatch, tmp_path, capsys):
    cfg, ledger = _setup(monkeypatch, tmp_path, "deny")
    assert main(["check", cfg, "--ledger", ledger]) == 1
    assert main(["approve", cfg, "--approver", "Angela", "--ledger", ledger]) == 1
    capsys.readouterr()
    assert main(["export-attestation", cfg, "--ledger", ledger]) == 1


def test_tampered_attestation_fails_verify(monkeypatch, tmp_path, capsys):
    cfg, ledger = _setup(monkeypatch, tmp_path, "approve")
    assert main(["check", cfg, "--ledger", ledger]) == 0
    assert main(["approve", cfg, "--approver", "Angela", "--ledger", ledger]) == 0
    out = tmp_path / "attestation.json"
    assert main(
        ["export-attestation", cfg, "--ledger", ledger, "--out", str(out)]
    ) == 0
    att = json.loads(out.read_text())
    att["predicate"]["humanApproval"]["approver"] = "Mallory"
    out.write_text(json.dumps(att))
    capsys.readouterr()
    assert main(["verify-attestation", str(out)]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["valid"] is False
    assert result["releasable"] is False


def test_signed_export_verify_modes(monkeypatch, tmp_path, capsys):
    """Spike D: signed v2 export; trusted only via the registry."""
    import pytest

    pytest.importorskip("cryptography", reason="optional identity extra absent")
    from release.attestation import export_attestation, verify_attestation_file
    from release.local_identity import (
        ensure_local_identity, generate_identity, load_registry,
        register_public_key,
    )

    cfg, ledger = _setup(monkeypatch, tmp_path, "approve")
    assert main(["check", cfg, "--ledger", ledger]) == 0
    assert main(["approve", cfg, "--approver", "Angela", "--ledger", ledger]) == 0
    capsys.readouterr()

    identity = generate_identity("tester")
    registry_path = tmp_path / "registry.json"
    register_public_key(identity.public_key, "tester",
                        registry_path=registry_path)
    # The embedded approval was authenticated by the conftest
    # "Angela" key, so export's evidence gate needs that registry
    # too; register the tester signer alongside it.
    from release.local_identity import load_registry as _load_reg
    merged = dict(_load_reg())
    merged.update(_load_reg(registry_path))
    att = export_attestation(cfg, ledger_path=ledger, signer=identity,
                             registry=merged)
    assert att["predicateType"].endswith("/v2")
    assert att["predicate"]["unsigned"] is False
    out = tmp_path / "signed.json"
    out.write_text(json.dumps(att))

    # Default verify requires a trusted signature (SEC-026): the
    # tester key is not in the default registry, so this fails…
    result, code = verify_attestation_file(str(out))
    assert code == 1 and result["signatureMode"] == "signed-untrusted-key"
    # …and passes only under the explicit labelled legacy opt-out.
    result, code = verify_attestation_file(
        str(out), allow_legacy_unauthenticated=True)
    assert code == 0 and result["signatureMode"] == "signed-untrusted-key"
    assert result["legacyUnauthenticated"] is True

    result, code = verify_attestation_file(
        str(out), trusted_registry=merged,
        require_trusted_signature=True)
    assert code == 0 and result["signatureMode"] == "signed-trusted"
    assert result["signerFingerprint"] == identity.fingerprint

    # Tamper after signing fails closed even with the trusted registry.
    att["predicate"]["humanApproval"]["approver"] = "Mallory"
    out.write_text(json.dumps(att))
    result, code = verify_attestation_file(
        str(out), trusted_registry=merged)
    assert code == 1 and result["valid"] is False
    assert result["signatureMode"] == "signed-invalid"

    # CLI export (signed by default) uses the env-pointed Release OS
    # identity, never a repo key and never the shared spike-d key.
    # The signer label must match its registry entry, and the
    # registry must also trust the approval's "Angela" key.
    key_path = tmp_path / "release-os" / "identity.key"
    cli_registry = tmp_path / "release-os" / "registry.json"
    ensure_local_identity("tester", key_path=key_path,
                          registry_path=cli_registry)
    for fp, entry in merged.items():
        register_public_key(bytes.fromhex(entry["publicKeyHex"]),
                            entry["label"], registry_path=cli_registry)
    monkeypatch.setenv("RELEASE_OS_PRIVATE_KEY_FILE", str(key_path))
    monkeypatch.setenv("RELEASE_OS_REGISTRY_FILE", str(cli_registry))
    monkeypatch.delenv("RELEASE_OS_PRIVATE_KEY_HEX", raising=False)
    signed_out = tmp_path / "cli-signed.json"
    assert main(["export-attestation", cfg, "--ledger", ledger,
                 "--out", str(signed_out), "--sign"]) == 0
    capsys.readouterr()
    assert main(["verify-attestation", str(signed_out),
                 "--registry", str(cli_registry),
                 "--require-trusted"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["signatureMode"] == "signed-trusted"
