"""Release OS v1 CLI.

    release identity-init --label NAME
    release check <config.json> [--ledger PATH] [--json] [--timeout SECONDS]
    release approve <config.json> --approver NAME [--ledger PATH] [--note TEXT]
    release audit-ledger [PATH]
    release export-attestation <config.json> [--ledger PATH] [--out FILE]
    release verify-attestation FILE [--config-sha256 HEX] [--registry FILE]

Secure defaults (SEC-013/025/026): Witness re-runs are isolated
(bubblewrap) in a clean checkout; approval must be signed by the
registered Release OS role key (~/.config/release-os/, distinct
from the shared spike-d key) whose registry label equals the
approver name; attestation export is signed by that registered
key and verification requires a trusted signature. Each downgrade
exists only as an explicit, labelled legacy opt-out flag
(--allow-unisolated-witness-legacy, --allow-in-place-witness-legacy,
--allow-unauthenticated-legacy, --allow-unsigned-legacy,
--allow-untrusted-legacy); a release config cannot downgrade
itself.

Exit codes:
  check:   0 = cleared for human approval; 1 = blocked; 2 = refused / error
  approve: 0 = approval recorded; 1 = refused (no cleared check for this
           config); 2 = error (incl. unauthenticated approver and
           ledger write failure — fail-closed)
  audit-ledger: 0 = chain valid and linkage/authentication sound;
           1 = finding; 2 = error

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
from typing import Any, Dict, List, Optional

from release import __checker__, __version__
from release.approval import (
    authenticate_identity,
    legacy_approval,
    sign_approval,
)
from release.attestation import (
    AttestationError,
    export_attestation,
    verify_attestation_file,
)
from release.config import ConfigError, load_config
from release.local_identity import (
    IdentityError,
    IdentityUnavailableError,
    default_key_path,
    default_registry_path,
    ensure_local_identity,
    load_identity,
    load_registry,
)
from release.decision import decide_check, decide_gate, decide_release
from release.ledger import (
    append_event,
    audit_ledger,
    check_payload,
    default_ledger_path,
    latest_cleared_check,
)
from release.observer import observe_check, witness_execution_mode
from release.report import render_report, to_json

_KNOWN_GATES = ("github-push", "github-merge", "testflight")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def run_check(
    config_path: str,
    *,
    ledger_path: Optional[str] = None,
    timeout: int = 300,
    allow_unisolated_witness_legacy: bool = False,
    allow_in_place_witness_legacy: bool = False,
) -> tuple[dict, int]:
    """Run a release check. Returns (report, exit_code).

    Witness runs isolated in a clean checkout by default
    (SEC-013); the two ``allow_*_legacy`` parameters are the
    explicit caller opt-outs and are labelled in the report and
    ledger event. The config itself cannot request them.
    """
    isolated = not allow_unisolated_witness_legacy
    clean_checkout = not allow_in_place_witness_legacy
    execution = witness_execution_mode(
        isolated=isolated, clean_checkout=clean_checkout)
    try:
        config = load_config(config_path)
    except ConfigError as exc:
        return {
            "release": None,
            "outcome": "refused",
            "reason": str(exc),
            "checked_at": _now(),
            "checker": __checker__,
            "witness_execution": execution,
        }, 2

    gates = []
    supplied_verdicts = []
    for gate_spec in config["gates"]:
        results = []
        for check_spec in gate_spec["checks"]:
            observed = observe_check(
                check_spec, timeout=timeout,
                isolated=isolated, clean_checkout=clean_checkout)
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
                    witness_execution=observed.witness_execution,
                    observation_error=observed.observation_error,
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
        "witness_execution": execution,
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
    identity: Any = None,
    registry: Optional[Dict[str, Any]] = None,
    allow_unauthenticated_legacy: bool = False,
) -> tuple[dict, int]:
    """Record a human approval. Fail-closed on ledger failure and,
    by default, on unauthenticated approvers (SEC-026): the
    approval is signed with the Release OS role key, which must be
    registered under a label exactly equal to ``approver``.
    ``identity``/``registry`` inject those for tests/callers;
    otherwise they load from ~/.config/release-os/ (SEC-025).
    ``allow_unauthenticated_legacy=True`` is the explicit labelled
    opt-out recording a claimed-not-proven name only.
    """
    try:
        config = load_config(config_path)
    except ConfigError as exc:
        return {"outcome": "refused", "reason": str(exc)}, 2
    if not approver or not approver.strip():
        return {"outcome": "refused", "reason": "approver name is required"}, 2
    approver = approver.strip()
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
    # A cleared check that ran under a legacy witness opt-out (or a
    # pre-fix check with no mode label) cannot ground a default
    # authenticated approval; that would launder SEC-013 evidence.
    execution = check_event["payload"].get("witness_execution") or {}
    if (execution.get("mode") != "isolated-clean-checkout"
            and not allow_unauthenticated_legacy):
        return {
            "outcome": "refused",
            "reason": (
                "cleared check event "
                f"{check_event['seq']} witness mode "
                f"{execution.get('mode')!r} is not "
                "isolated-clean-checkout (legacy opt-out or pre-fix "
                "check, SEC-013) — re-run `release check` under "
                "current defaults, or use the explicit legacy opt-out"),
        }, 1
    payload = {
        "release": config["name"],
        "repo": config["repo"],
        "ref": config["ref"],
        "destination": config["destination"],
        "config_sha256": config["_sha256"],
        "check_event_seq": check_event["seq"],
        "approver": approver,
        "note": note,
        "approved_at": _now(),
        "checker": __checker__,
        "warning": (
            "approval is a record only — no push, merge, TestFlight "
            "action, or deployment follows from it"
        ),
    }
    if allow_unauthenticated_legacy:
        payload = legacy_approval(payload)
        authentication = {"mode": "unauthenticated-legacy",
                          "fingerprint": None}
    else:
        try:
            if identity is None:
                identity = load_identity(approver)
            elif getattr(identity, "label", None) is None:
                identity.label = approver
            elif identity.label != approver:
                raise IdentityError(
                    f"signing key label {identity.label!r} != approver "
                    f"{approver!r}")
            if registry is None:
                registry = load_registry()
            authenticate_identity(approver, identity, registry)
        except (IdentityError, IdentityUnavailableError) as exc:
            return {
                "outcome": "refused",
                "reason": (
                    f"approver {approver!r} is not authenticated: {exc} "
                    "— approval NOT recorded (SEC-026); the explicit "
                    "--allow-unauthenticated-legacy opt-out records a "
                    "claimed-not-proven name instead"),
            }, 2
        payload = sign_approval(payload, identity)
        authentication = {"mode": "authenticated",
                          "fingerprint": identity.fingerprint}
    ok, detail, seq = append_event("release_approval", payload, ledger_path)
    if not ok:
        return {"outcome": "error", "reason": f"approval NOT recorded: {detail}"}, 2
    return {
        "outcome": "approved",
        "release": config["name"],
        "approver": approver,
        "authentication": authentication,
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

    ii = sub.add_parser(
        "identity-init",
        help="mint/register the distinct Release OS signer key "
             "(~/.config/release-os/; never overwrites, never copies "
             "the shared spike-d key)")
    ii.add_argument("--label", required=True,
                    help="approver name this key is registered to")

    c = sub.add_parser("check", help="check a release config against fresh Witness verdicts")
    c.add_argument("config", help="release config JSON file")
    c.add_argument("--ledger", help="release ledger path (default: releases.sqlite)")
    c.add_argument("--json", action="store_true", help="print only the report JSON")
    c.add_argument("--timeout", type=int, default=300, help="witness re-run timeout in seconds")
    c.add_argument("--allow-unisolated-witness-legacy", action="store_true",
                   help="LEGACY OPT-OUT: run Witness without bubblewrap "
                        "isolation; labelled in report/ledger, refused "
                        "by audit/export/verify by default")
    c.add_argument("--allow-in-place-witness-legacy", action="store_true",
                   help="LEGACY OPT-OUT: run Witness in the working tree "
                        "instead of a clean checkout; labelled likewise")

    a = sub.add_parser("approve", help="record an authenticated human approval (ledger event only)")
    a.add_argument("config", help="release config JSON file")
    a.add_argument("--approver", required=True, help="name of the approving human (must match the Release OS registry label for the signing key)")
    a.add_argument("--ledger", help="release ledger path (default: releases.sqlite)")
    a.add_argument("--note", help="optional note recorded with the approval")
    a.add_argument("--allow-unauthenticated-legacy", action="store_true",
                   help="LEGACY OPT-OUT: record the approver name claimed-"
                        "not-proven, without a signature; labelled and "
                        "flagged by audit/export/verify by default")

    au = sub.add_parser("audit-ledger", help="verify the release ledger chain, linkage, approval authentication and witness mode")
    au.add_argument("ledger", nargs="?", default=None, help="ledger path (default: releases.sqlite)")
    au.add_argument("--registry", help="public-key registry JSON "
                    "(default: ~/.config/release-os/registry.json)")
    au.add_argument("--allow-unauthenticated-legacy-approvals",
                    action="store_true",
                    help="LEGACY OPT-OUT: accept labelled unauthenticated "
                         "approvals (named in the audit detail)")
    au.add_argument("--allow-legacy-witness-checks", action="store_true",
                    help="LEGACY OPT-OUT: accept cleared checks that did "
                         "not run isolated in a clean checkout")

    ex = sub.add_parser(
        "export-attestation",
        help="export verdict+check+approval as a signed offline attestation (registered Release OS key required by default)",
    )
    ex.add_argument("config", help="release config JSON file")
    ex.add_argument("--ledger", help="release ledger path (default: releases.sqlite)")
    ex.add_argument("--out", help="write attestation JSON here instead of stdout")
    ex.add_argument("--max-age-seconds", type=float, default=3600)
    ex.add_argument("--sign", action="store_true",
                    help="sign as v2 with the Release OS identity "
                         "(~/.config/release-os/); this is now the default")
    ex.add_argument("--signer-label", default=None,
                    help="must match the registry label for the signing "
                         "key (default: derived from the registry)")
    ex.add_argument("--registry", help="public-key registry JSON "
                    "(default: ~/.config/release-os/registry.json)")
    ex.add_argument("--allow-unsigned-legacy", action="store_true",
                    help="LEGACY OPT-OUT: export unsigned/untrusted or "
                         "with legacy evidence; labelled, and verify "
                         "refuses it by default")

    va = sub.add_parser(
        "verify-attestation",
        help="verify an attestation offline (trusted signature required by default; exit 0 = valid and releasable)",
    )
    va.add_argument("attestation", help="attestation JSON file")
    va.add_argument("--config-sha256", help="expected exact release config sha-256")
    va.add_argument("--registry", help="public-key registry JSON "
                    "(default: ~/.config/release-os/registry.json; pass "
                    "the old spike-d registry explicitly only to verify "
                    "historical attestations)")
    va.add_argument("--require-trusted", action="store_true",
                    help="fail unless signatureMode is signed-trusted "
                         "(now the default)")
    va.add_argument("--allow-untrusted-legacy", action="store_true",
                    help="LEGACY OPT-OUT: accept unsigned/untrusted/"
                         "legacy-evidence attestations, labelled in "
                         "the result")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "identity-init":
        try:
            identity = ensure_local_identity(args.label)
        except (IdentityError, IdentityUnavailableError, OSError) as exc:
            print(f"Release OS v1 — identity-init refused: {exc}")
            return 2
        print(json.dumps({
            "label": args.label,
            "fingerprint": identity.fingerprint,
            "key_path": str(default_key_path()),
            "registry_path": str(default_registry_path()),
            "note": ("distinct Release OS role key (SEC-025); the "
                     "shared spike-d key was not read or copied; "
                     "private key never leaves this machine"),
        }, indent=2, sort_keys=True))
        return 0
    if args.command == "check":
        report, code = run_check(
            args.config, ledger_path=args.ledger, timeout=args.timeout,
            allow_unisolated_witness_legacy=args.allow_unisolated_witness_legacy,
            allow_in_place_witness_legacy=args.allow_in_place_witness_legacy)
        if args.json:
            print(to_json(report))
        elif report["outcome"] == "refused":
            print(f"Release OS v1 — REFUSED: {report.get('reason')}")
        else:
            print(render_report(report))
        return code
    if args.command == "approve":
        result, code = run_approve(
            args.config, approver=args.approver, ledger_path=args.ledger,
            note=args.note,
            allow_unauthenticated_legacy=args.allow_unauthenticated_legacy)
        print(json.dumps(result, indent=2, sort_keys=True))
        return code
    if args.command == "audit-ledger":
        try:
            registry = load_registry(args.registry) if args.registry else None
        except (IdentityError, IdentityUnavailableError) as exc:
            print(f"Release OS v1 — ledger audit: FINDING\n  registry unreadable: {exc}")
            return 1
        ok, detail = audit_ledger(
            args.ledger, registry=registry,
            allow_unauthenticated_legacy_approvals=(
                args.allow_unauthenticated_legacy_approvals),
            allow_legacy_witness_checks=args.allow_legacy_witness_checks)
        print(f"Release OS v1 — ledger audit: {'OK' if ok else 'FINDING'}")
        print(f"  {detail}")
        return 0 if ok else 1
    if args.command == "export-attestation":
        if args.sign and args.allow_unsigned_legacy:
            print("Release OS v1 — attestation export refused: "
                  "--sign and --allow-unsigned-legacy conflict")
            return 2
        try:
            registry = load_registry(args.registry) if args.registry else load_registry()
            signer = None
            if not args.allow_unsigned_legacy:
                signer = load_identity(args.signer_label)
                if signer.label is None:
                    entry = registry.get(signer.fingerprint) or {}
                    signer.label = entry.get("label")
            attestation = export_attestation(
                args.config,
                ledger_path=args.ledger,
                max_age_seconds=args.max_age_seconds,
                signer=signer,
                registry=registry,
                allow_legacy_unauthenticated=args.allow_unsigned_legacy,
            )
        except (ConfigError, AttestationError, OSError, ValueError,
                IdentityError, IdentityUnavailableError) as exc:
            print(f"Release OS v1 — attestation export refused: {exc}")
            return 1
        text = json.dumps(attestation, indent=2, sort_keys=True)
        if args.out:
            Path(args.out).write_text(text + "\n")
            mode = ("unsigned/untrusted LEGACY" if args.allow_unsigned_legacy
                    and signer is None else "signed v2 (trusted Release OS key)")
            print(f"attestation written to {args.out} (releasable: true, {mode})")
        else:
            print(text)
        return 0
    if args.command == "verify-attestation":
        try:
            registry = load_registry(args.registry) if args.registry else load_registry()
            result, code = verify_attestation_file(
                args.attestation,
                expected_config_sha256=args.config_sha256,
                trusted_registry=registry,
                require_trusted_signature=True,
                allow_legacy_unauthenticated=args.allow_untrusted_legacy,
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
