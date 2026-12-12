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
        observer, "verify", lambda claim, timeout=300: fake_verdict(kind)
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
    assert att["predicate"]["releasable"] is True
    assert att["predicate"]["witnessVerdict"]["verdict"] == "approve"
    assert att["predicate"]["humanApproval"]["approver"] == "Angela"
    capsys.readouterr()
    assert main(["verify-attestation", str(out)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["valid"] is True
    assert result["releasable"] is True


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
