"""Demo: honest release clears, a deny blocks, approval is recorded.

Runs for real: Witness OS re-runs the fixture suite isolated in a
clean checkout (SEC-013), and approval is signed by an ephemeral
registered Release OS demo key minted in the temp dir (SEC-025/026)
— never the operator's real key. Exits 0.
No release action is performed anywhere in this demo.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from release.cli import run_approve, run_check  # noqa: E402
from release.ledger import audit_ledger  # noqa: E402
from release.local_identity import ensure_local_identity, load_registry  # noqa: E402
from release.report import render_report  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "honest_project"


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        ledger = str(Path(tmp) / "releases.sqlite")

        good = {
            "name": "demo-1.0.0",
            "repo": "pigbrain78/demo",
            "ref": "deadbeef",
            "destination": "github-push",
            "gates": [
                {
                    "gate": "github-push",
                    "checks": [
                        {
                            "name": "tests",
                            "claim": {
                                "artifact": str(FIXTURES / "test_honest.py"),
                                "type": "test",
                                "claimed": {
                                    "tests": 2,
                                    "passed": 2,
                                    "failed": 0,
                                    "skipped": 0,
                                    "errors": 0,
                                },
                                "command": [sys.executable, "-m", "pytest", "-q"],
                                "cwd": str(FIXTURES),
                            },
                        }
                    ],
                }
            ],
        }
        cfg = Path(tmp) / "release.json"
        cfg.write_text(json.dumps(good, indent=2))

        print("== honest release ==")
        report, code = run_check(str(cfg), ledger_path=ledger)
        print(render_report(report))
        assert code == 0 and report["outcome"] == "cleared"

        print("\n== human approval (authenticated, ephemeral demo key) ==")
        demo_key = Path(tmp) / "release-os" / "identity.key"
        demo_registry = Path(tmp) / "release-os" / "registry.json"
        identity = ensure_local_identity(
            "Angela", key_path=demo_key, registry_path=demo_registry)
        registry = load_registry(demo_registry)
        result, code = run_approve(
            str(cfg), approver="Angela", ledger_path=ledger,
            identity=identity, registry=registry)
        print(json.dumps(result, indent=2))
        assert code == 0

        print("\n== ledger audit ==")
        ok, detail = audit_ledger(ledger, registry=registry)
        print(f"  {'OK' if ok else 'FINDING'}: {detail}")
        assert ok

        print("\n== deny blocks a push ==")
        bad = json.loads(cfg.read_text())
        bad["gates"][0]["checks"][0]["claim"]["claimed"]["passed"] = 1
        bad_cfg = Path(tmp) / "release-bad.json"
        bad_cfg.write_text(json.dumps(bad, indent=2))
        report, code = run_check(str(bad_cfg), ledger_path=ledger)
        print(render_report(report))
        assert code == 1 and report["outcome"] == "blocked"

        print("\nDemo OK: cleared + approved + audited; deny blocked. "
              "No release action was performed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
