# Release OS v1 — Verdict-Gated Release Check

**Check a named release configuration against fresh Witness OS
verdicts it observes itself, and report whether the release is
cleared for human approval.** It never approves anything by
itself, never performs a release action, and never produces a
verdict of its own. Design: [DESIGN.md](DESIGN.md).

## Plain statement — read this first

**v1 performs no release actions.** `release check` reads configs,
artifacts, and ledgers and writes only its own ledger event and its
report. `release approve` writes only an approval ledger event. No
pushes, no merges, no TestFlight actions, no deployments, no code
writes, no verdicts of its own, no trust scores.

## What it enforces

A release is a **named configuration** (repo + ref + destination +
gates). No gate is enforced unless it is in that release's config.
Gates covered: `github-push`, `github-merge`, `testflight`, plus any
named custom destination — each is a label plus a check list, not
an integration. v1 contains no GitHub client, no TestFlight client,
and no deployment code.

## How it consumes Witness verdicts

Each configured check names a Witness claim. Release OS builds a
`witness.intake.Claim` from it and calls `witness.witness.verify()`
(or `second_witness()`) in-process, imported read-only from
`~/workspace/WitnessOS`. The verdict that decides the gate is the
one produced by that call, at check time.

- **Approve** is required to pass. **Deny** blocks, with the
  mismatch named.
- **Unknown blocks by default.** A check may set
  `"unknown_policy": "allow"`, which the report names as an
  explicit risk — never a silent promotion.
- **Stale blocks:** a verdict older than the check's
  `max_age_seconds` (default 3600) blocks. Freshness must be
  proven: a missing or malformed `checked_at`, or one more than
  60s in the future (the clock-skew allowance), also blocks —
  whatever the verdict kind, including `unknown_policy: "allow"`.
- **Missing / not observed blocks.** A verdict JSON supplied
  alongside the config is recorded as supplied evidence only and
  **never** decides a gate. If the fresh Witness run cannot be
  performed, the check blocks.
- A release with **no gates is refused** (exit 2), not
  auto-approved. A config whose `expected_sha256` does not match
  its content is refused before any check runs.

## The human-approval gate

```
release check <config>                  → cleared or blocked
release approve <config> --approver X   → ledger event, and nothing else
```

`release approve` succeeds only if the ledger holds a
`release_check` event for **this exact config hash** whose outcome
was `cleared`. An edited config, a blocked check, or no check at
all refuses approval (exit 1). The approval event records the
approver's name (claimed, not proven), the config hash, and the
check event's seq. Approval is a record only — no release action
follows from it. The approval append is fail-closed: if the
ledger cannot be written, the approval fails.

## Usage

```bash
# Check a release (exit 0 = cleared, 1 = blocked, 2 = refused/error)
python -m release check release.json
python -m release check release.json --json --ledger releases.sqlite

# Record a named human's approval (only after a cleared check)
python -m release approve release.json --approver Angela

# Audit the release ledger (chain + check→approval linkage)
python -m release audit-ledger releases.sqlite
```

Every check appends a `release_check` event to `releases.sqlite`
(gitignored); the append is fail-soft — a ledger problem never
suppresses the report and is named in it.

## Attestation export (offline; unsigned v1, signed v2 Spike D)

Check reports embed the full Witness verdict Release OS observed for
each check. After a cleared check and a recorded human approval for
the exact config hash, the three records export as one
in-toto/SLSA-shaped attestation:

```bash
python -m release export-attestation release.json --out attestation.json
python -m release verify-attestation attestation.json
# Signed v2: key ceremony is `witness identity-init` (WitnessOS);
# the key lives in ~/.config/spike-d/, never in a repo.
python -m release export-attestation release.json --sign --out attestation.json
python -m release verify-attestation attestation.json --require-trusted
```

Export refuses anything but a fresh Witness approve, a cleared
check, and an approval resting on that check event for the same
config hash. Verification is offline and semantic: tampering with
the verdict, config digest, approval, check, or export timestamp
fails, and deny/unknown/stale evidence cannot verify as releasable.
Unsigned v1 proves internal consistency and binding, not authorship.
Signed v2 (`--sign`, Spike D local Ed25519 identity in
`release/local_identity.py`, vendored identically from WitnessOS;
needs the optional `cryptography` package) reports `signatureMode`
`unsigned` / `signed-untrusted-key` / `signed-trusted` /
`signed-invalid`; `--require-trusted` fails closed on anything but a
registered key. A signature proves key-holder export, not legal
identity or verdict correctness. No transparency log, no network.
Export performs no release action.

## Release config format

```json
{
  "name": "witness-os-1.1.0",
  "repo": "pigbrain78/witness-os",
  "ref": "abc123...",
  "destination": "github-push",
  "gates": [
    {"gate": "github-push", "checks": [
      {"name": "tests",
       "claim": {"artifact": "STATUS.json", "type": "status",
                 "claimed": {"vectors_executed": 12},
                 "command": ["bash", "verify.sh"],
                 "cwd": "/path/to/project"},
       "max_age_seconds": 3600,
       "unknown_policy": "block",
       "second_witness": false}
    ]}
  ],
  "expected_sha256": "<optional tamper seal: sha-256 of the canonical
                      config content with this field removed>"
}
```

## Who watches the enforcer

- **Deterministic re-checks:** two checks over the same config
  and checkout must produce the same outcome (checked_at aside).
- **Second Witness on demand:** `"second_witness": true` runs
  Witness twice; disagreement is `unknown`, which blocks by
  default. Recommended for `testflight` and production merges.
- **Ledger of every check:** `release audit-ledger` re-verifies
  the hash chain and the check→approval linkage — an approval
  whose check event is missing, blocked, or for a different
  config hash is a finding.

## Honest limits

- A cleared release means "every configured gate had a fresh
  Witness approve" — not "the release is safe". Witness verdicts
  verify numbers, not meaning; a passing suite can still test
  the wrong thing (named in every report's blind spots).
- Gates not in the config are **not checked** and are named as
  `not_configured` in the report — an omitted gate is visible,
  never silently safe.
- The approver's name is recorded as claimed, not proven;
  authentication belongs to the trust layer (Manus Prime), not
  to the enforcer.
- Chain verification detects **later tampering** with a stored
  event; it does not prove the original event was truthful.

## Layout

- `release/` — the package: `config` (load/hash/validate),
  `decision` (pure verdict→gate logic), `observer` (run Witness,
  in-process), `ledger` (NexusOne append, fail-soft check /
  fail-closed approval, audit), `attestation` (offline export/verify from the ledger, unsigned v1 /
  signed v2), `local_identity` (Spike D), `report`, `cli`.
- `tests/` — including the 13 scenarios in DESIGN.md §7.
- `fixtures/honest_project/` — a real 2-test suite re-run by
  Witness for the honest-release scenarios.
- `demo.py` — honest release clears, approval recorded, ledger
  audited, deny blocks a push.

## Run

```bash
~/workspace/venvs/main-venv/bin/python -m pytest tests/ -q
~/workspace/venvs/main-venv/bin/python demo.py
```
