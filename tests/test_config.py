"""Config loading, hashing, validation (DESIGN.md §2.1, §5)."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from conftest import check_spec, release_config, write_config
from release.config import ConfigError, RefusedError, canonical_config, load_config


def test_valid_config_loads(tmp_path):
    cfg = release_config(checks=[check_spec()])
    path = write_config(tmp_path / "r.json", cfg)
    loaded = load_config(path)
    assert loaded["name"] == "demo-1.0.0"
    assert len(loaded["_sha256"]) == 64


def test_no_gates_is_refused(tmp_path):
    cfg = release_config(checks=[check_spec()])
    cfg["gates"] = []
    path = write_config(tmp_path / "r.json", cfg)
    with pytest.raises(RefusedError, match="no gates"):
        load_config(path)


def test_gate_with_no_checks_refused(tmp_path):
    cfg = release_config(checks=[check_spec()])
    cfg["gates"] = [{"gate": "github-push", "checks": []}]
    path = write_config(tmp_path / "r.json", cfg)
    with pytest.raises(ConfigError, match="at least one check"):
        load_config(path)


def test_missing_field(tmp_path):
    cfg = release_config(checks=[check_spec()])
    del cfg["ref"]
    path = write_config(tmp_path / "r.json", cfg)
    with pytest.raises(ConfigError, match="'ref'"):
        load_config(path)


def test_bad_unknown_policy(tmp_path):
    cfg = release_config(checks=[check_spec(unknown_policy="sometimes")])
    path = write_config(tmp_path / "r.json", cfg)
    with pytest.raises(ConfigError, match="unknown_policy"):
        load_config(path)


def test_expected_sha256_matches(tmp_path):
    cfg = release_config(checks=[check_spec()])
    import hashlib

    cfg["expected_sha256"] = hashlib.sha256(canonical_config(cfg).encode()).hexdigest()
    path = write_config(tmp_path / "r.json", cfg)
    assert load_config(path)["name"] == "demo-1.0.0"


def test_tampered_config_blocked(tmp_path):
    # Config whose expected_sha256 no longer matches its content.
    cfg = release_config(checks=[check_spec()])
    import hashlib

    cfg["expected_sha256"] = hashlib.sha256(canonical_config(cfg).encode()).hexdigest()
    cfg["ref"] = "tampered-ref"
    path = write_config(tmp_path / "r.json", cfg)
    with pytest.raises(ConfigError, match="tampered"):
        load_config(path)


def test_malformed_json(tmp_path):
    path = tmp_path / "r.json"
    path.write_text("{not json")
    with pytest.raises(ConfigError, match="not valid JSON"):
        load_config(path)


def test_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "nope.json")


def test_config_hash_is_of_file_bytes(tmp_path):
    cfg = release_config(checks=[check_spec()])
    path = write_config(tmp_path / "r.json", cfg)
    import hashlib

    loaded = load_config(path)
    assert loaded["_sha256"] == hashlib.sha256(Path(path).read_bytes()).hexdigest()
