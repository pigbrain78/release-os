"""Release OS v1 CLI.

    release check <config.json> [--ledger PATH] [--json] [--timeout SECONDS]
    release approve <config.json> --approver NAME [--ledger PATH] [--note TEXT]
    release audit-ledger [PATH]
    release export-attestation <config.json> [--ledger PATH] [--out FILE] [--sign]
    release verify-attestation FILE [--config-sha256 HEX]
            [--registry FILE] [--require-trusted]

Exit codes:
  check:   0 = cleared for human approval; 1 = blocked; 2 = refused / error
  approve: 0 = approval recorded; 1 = refused (no cleared check for this
           config); 2 = error (incl. ledger write failure — fail-closed)
  audit-ledger: 0 = chain valid and linkage sound; 1 = finding; 2 = error

v1 performs NO release actions: no pushes, no merges, no TestFlight
actions, no deployments, no code writes. `check` reads and reports
(plus one fail-soft ledger event). `approve` writes one ledger event
and nothing else.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from release import __checker__, __version__
from release.attestation import (
    AttestationError,
    export_attestation,
    verify_attestation_file,
)
from release.config import ConfigError, load_config
from release.local_identity import (IdentityError, IdentityUnavailableError,
                                    default_registry_path, load_identity,
                                    load_registry)
from release.decision import decide_check, decide_gate, decide_release
from release.ledger import (
    append_event,
    audit_ledger,
    check_payload,
    default_ledger_path,
    latest_cleared_check,
)
from release.observer import observe_check
from release.report import render_report, to_json

_KNOWN_GATES = ("github-push", "github-merge", "testflight")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def run_check(
    config_path: str,
    *,
    ledger_path: Optional[str] = None,
    timeout: int = 300,
) -> tuple[dict, int]:
    """Run a release check. Returns (report, exit_code)."""
    try:
        config = load_config(config_path)
    except ConfigError as exc:
        return {
            "release": None,
            "outcome": "refused",
            "reason": str(exc),
            "checked_at": _now(),
            "checker": __checker__,
        }, 2

    gates = []
    supplied_verdicts = []
    for gate_spec in config["gates"]:
        results = []
        for check_spec in gate_spec["checks"]:
            observed = observe_check(check_spec, timeout=timeout)
            if observed.supplied_verdict:
                supplied_verdicts.append(observed.supplied_verdict)
            results.append(
                decide_check(
                    check_spec["name"],
                    verdict=observed.verdict if observed.observed else None,
                    checked_at=observed.checked_at,
                    max_age_seconds=check_spec.get("max_age_seconds", 3600),
                    unknown_policy=check_spec.get("unknown_policy", "block"),
                    mismatches=observed.mismatches,
                    blind_spots=observed.blind_spots,
                    witness_verdict=observed.verdict_dict,
                )
            )
        gates.append(decide_gate(gate_spec["gate"], results))

    outcome = decide_release(gates)
    configured = {g.gate for g in gates}
    report = {
        "release": config["name"],
        "repo": config["repo"],
        "ref": config["ref"],
        "destination": config["destination"],
        "config_sha256": config["_sha256"],
        "outcome": outcome,
        "gates": [g.to_dict() for g in gates],
        "not_configured": [g for g in _KNOWN_GATES if g not in configured],
        "supplied_verdicts": supplied_verdicts,
        "checked_at": _now(),
        "checker": __checker__,
    }
    ok, detail, seq = append_event(
        "release_check", check_payload(report), ledger_path
    )
    report["ledger"] = {"appended": ok, "event_seq": seq, "detail": detail}
    return report, 0 if outcome == "cleared" else 1


def run_approve(
    config_path: str,
    *,
    approver: str,
    ledger_path: Optional[str] = None,
    note: Optional[str] = None,
) -> tuple[dict, int]:
    """Record a human approval. Fail-closed on ledger failure."""
    try:
        config = load_config(config_path)
    except ConfigError as exc:
        return {"outcome": "refused", "reason": str(exc)}, 2
    if not approver or not approver.strip():
        return {"outcome": "refused", "reason": "approver name is required"}, 2
    try:
        check_event = latest_cleared_check(ledger_path, config["_sha256"])
    except Exception as exc:
        return {
            "outcome": "error",
            "reason": f"could not read release ledger: {exc}",
        }, 2
    if check_event is None:
        return {
            "outcome": "refused",
            "reason": (
                "no cleared release_check event for this exact config "
                "(config hash " + config["_sha256"][:16] + "…) — "
                "run `release check` first and clear every gate; "
                "a config edited after a cleared check cannot be approved"
            ),
        }, 1
    payload = {
        "release": config["name"],
        "repo": config["repo"],
        "ref": config["ref"],
        "destination": config["destination"],
        "config_sha256": config["_sha256"],
        "check_event_seq": check_event["seq"],
        "approver": approver.strip(),
        "note": note,
        "approved_at": _now(),
        "checker": __checker__,
        "warning": (
            "approval is a record only — no push, merge, TestFlight "
            "action, or deployment follows from it"
        ),
    }
    ok, detail, seq = append_event("release_approval", payload, ledger_path)
    if not ok:
        return {"outcome": "error", "reason": f"approval NOT recorded: {detail}"}, 2
    return {
        "outcome": "approved",
        "release": config["name"],
        "approver": approver.strip(),
        "check_event_seq": check_event["seq"],
        "event_seq": seq,
        "detail": detail,
    }, 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="release",
        description=(
            "Release OS v1 — verdict-gated release check. Checks and "
            "reports only; performs no release actions."
        ),
    )
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("check", help="check a release config against fresh Witness verdicts")
    c.add_argument("config", help="release config JSON file")
    c.add_argument("--ledger", help="release ledger path (default: releases.sqlite)")
    c.add_argument("--json", action="store_true", help="print only the report JSON")
    c.add_argument("--timeout", type=int, default=300, help="witness re-run timeout in seconds")

    a = sub.add_parser("approve", help="record a named human's approval (ledger event only)")
    a.add_argument("config", help="release config JSON file")
    a.add_argument("--approver", required=True, help="name of the approving human")
    a.add_argument("--ledger", help="release ledger path (default: releases.sqlite)")
    a.add_argument("--note", help="optional note recorded with the approval")

    au = sub.add_parser("audit-ledger", help="verify the release ledger chain and check→approval linkage")
    au.add_argument("ledger", nargs="?", default=None, help="ledger path (default: releases.sqlite)")

    ex = sub.add_parser(
        "export-attestation",
        help="export verdict+check+approval as an offline attestation (unsigned v1, or signed v2 with --sign)",
    )
    ex.add_argument("config", help="release config JSON file")
    ex.add_argument("--ledger", help="release ledger path (default: releases.sqlite)")
    ex.add_argument("--out", help="write attestation JSON here instead of stdout")
    ex.add_argument("--max-age-seconds", type=float, default=3600)
    ex.add_argument("--sign", action="store_true",
                    help="sign as v2 with the local identity (~/.config/spike-d/)")
    ex.add_argument("--signer-label", default="local-operator")

    va = sub.add_parser(
        "verify-attestation",
        help="verify an attestation offline (exit 0 = valid and releasable)",
    )
    va.add_argument("attestation", help="attestation JSON file")
    va.add_argument("--config-sha256", help="expected exact release config sha-256")
    va.add_argument("--registry", help="public-key registry JSON "
                    "(default: ~/.config/spike-d/registry.json if present)")
    va.add_argument("--require-trusted", action="store_true",
                    help="fail unless signatureMode is signed-trusted")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "check":
        report, code = run_check(args.config, ledger_path=args.ledger, timeout=args.timeout)
        if args.json:
            print(to_json(report))
        elif report["outcome"] == "refused":
            print(f"Release OS v1 — REFUSED: {report.get('reason')}")
        else:
            print(render_report(report))
        return code
    if args.command == "approve":
        result, code = run_approve(
            args.config, approver=args.approver, ledger_path=args.ledger, note=args.note
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return code
    if args.command == "audit-ledger":
        ok, detail = audit_ledger(args.ledger)
        print(f"Release OS v1 — ledger audit: {'OK' if ok else 'FINDING'}")
        print(f"  {detail}")
        return 0 if ok else 1
    if args.command == "export-attestation":
        try:
            signer = load_identity(args.signer_label) if args.sign else None
            attestation = export_attestation(
                args.config,
                ledger_path=args.ledger,
                max_age_seconds=args.max_age_seconds,
                signer=signer,
            )
        except (ConfigError, AttestationError, OSError, ValueError,
                IdentityError, IdentityUnavailableError) as exc:
            print(f"Release OS v1 — attestation export refused: {exc}")
            return 1
        text = json.dumps(attestation, indent=2, sort_keys=True)
        if args.out:
            Path(args.out).write_text(text + "\n")
            mode = "signed v2" if args.sign else "unsigned v1"
            print(f"attestation written to {args.out} (releasable: true, {mode})")
        else:
            print(text)
        return 0
    if args.command == "verify-attestation":
        try:
            registry = load_registry(args.registry) if args.registry else (
                load_registry() if default_registry_path().exists() else None)
            result, code = verify_attestation_file(
                args.attestation,
                expected_config_sha256=args.config_sha256,
                trusted_registry=registry,
                require_trusted_signature=args.require_trusted,
            )
        except (OSError, ValueError, IdentityError,
                IdentityUnavailableError) as exc:
            print(f"Release OS v1 — attestation unreadable: {exc}")
            return 2
        print(json.dumps(result, indent=2, sort_keys=True))
        return code
    return 2


if __name__ == "__main__":
    sys.exit(main())
