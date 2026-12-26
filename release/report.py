"""Report: render a release check as human-readable text + JSON."""

from __future__ import annotations

import json
from typing import Any, Dict


def render_report(report: Dict[str, Any]) -> str:
    lines = [
        f"Release OS v1 — release check: {report['release']}",
        f"  repo:        {report['repo']}",
        f"  ref:         {report['ref']}",
        f"  destination: {report['destination']}",
        f"  config sha:  {report['config_sha256'][:16]}…",
        f"  outcome:     {report['outcome'].upper()}",
    ]
    execution = report.get("witness_execution") or {}
    if execution:
        lines.append(f"  witness:     {execution.get('mode')}")
        if execution.get("legacy_opt_out"):
            lines.append(f"  WARNING:     {execution.get('warning')}")
    lines.append("")
    for gate in report["gates"]:
        lines.append(f"  gate {gate['gate']}: {gate['outcome']}")
        for check in gate["checks"]:
            lines.append(
                f"    check {check['check']}: {check['outcome']} "
                f"(witness: {check['verdict']})"
            )
            if check.get("verdict_checked_at"):
                lines.append(f"      witnessed at: {check['verdict_checked_at']}")
            for mismatch in check["mismatches"]:
                lines.append(f"      mismatch: {mismatch}")
            if check.get("reason"):
                lines.append(f"      reason: {check['reason']}")
            for spot in check["blind_spots"]:
                lines.append(f"      blind spot: {spot}")
            if check.get("unknown_policy") == "allow":
                lines.append(
                    "      NOTE: unknown_policy=allow for this check — "
                    "an unknown verdict is an explicit, recorded risk"
                )
    if report.get("not_configured"):
        lines.append("")
        lines.append(
            "  not configured (not checked, not passed): "
            + ", ".join(report["not_configured"])
        )
    if report.get("supplied_verdicts"):
        lines.append("")
        lines.append("  supplied verdicts (recorded only, never trusted):")
        for item in report["supplied_verdicts"]:
            lines.append(f"    {item['path']}: {item.get('verdict')} — {item['note']}")
    ledger = report.get("ledger") or {}
    lines.append("")
    if ledger.get("appended"):
        lines.append(f"  ledger: check recorded as event seq {ledger['event_seq']}")
    elif ledger.get("detail"):
        lines.append(f"  ledger: NOT recorded — {ledger['detail']}")
    if report["outcome"] == "cleared":
        lines.append("")
        lines.append(
            "  CLEARED for human approval. Nothing has been released — "
            "a named human must still run `release approve`."
        )
    elif report["outcome"] == "blocked":
        lines.append("")
        lines.append("  BLOCKED. Do not release; a human must resolve the blocks above.")
    return "\n".join(lines)


def to_json(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True)
