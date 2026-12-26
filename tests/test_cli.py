"""CLI exit codes and audit-ledger command."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import release.observer as observer
from conftest import check_spec, fake_verdict, release_config, write_config
from release.cli import main


def _run(monkeypatch, tmp_path, kind="approve"):
    monkeypatch.setattr(
        observer, "verify", lambda claim, timeout=300, **kwargs: fake_verdict(kind)
    )
    cfg = write_config(
        tmp_path / "release.json", release_config(checks=[check_spec()])
    )
    ledger = str(tmp_path / "r.sqlite")
    return cfg, ledger


def test_cli_check_cleared_exit_0(monkeypatch, tmp_path, capsys):
    cfg, ledger = _run(monkeypatch, tmp_path, "approve")
    assert main(["check", cfg, "--ledger", ledger]) == 0
    assert "CLEARED" in capsys.readouterr().out


def test_cli_check_blocked_exit_1(monkeypatch, tmp_path, capsys):
    cfg, ledger = _run(monkeypatch, tmp_path, "deny")
    assert main(["check", cfg, "--ledger", ledger]) == 1
    assert "BLOCKED" in capsys.readouterr().out


def test_cli_check_json(monkeypatch, tmp_path, capsys):
    cfg, ledger = _run(monkeypatch, tmp_path, "approve")
    assert main(["check", cfg, "--ledger", ledger, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["outcome"] == "cleared"


def test_cli_approve_then_audit(monkeypatch, tmp_path, capsys):
    cfg, ledger = _run(monkeypatch, tmp_path, "approve")
    assert main(["check", cfg, "--ledger", ledger]) == 0
    assert main(["approve", cfg, "--approver", "Angela", "--ledger", ledger]) == 0
    assert main(["audit-ledger", ledger]) == 0
    assert "OK" in capsys.readouterr().out
