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

- **Isolated clean checkout by default (SEC-013).** The Witness
  re-run runs under bubblewrap isolation (no network, no real
  home) in a clean checkout, and an approve verdict must carry
  that evidence (`run_mode: clean-checkout` + the `bwrap` command)
  or the check blocks. Downgrading needs the explicit caller/CLI
  legacy flags `--allow-unisolated-witness-legacy` /
  `--allow-in-place-witness-legacy`, is labelled
  `legacy-opt-out: …` in the report and ledger, and is refused by
  approval/audit/export/verify by default. The release config
  cannot downgrade its own gates (such keys are refused). Note a
  clean checkout tests the committed HEAD (or a temp copy outside
  git), not uncommitted working-tree edits.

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
release identity-init --label X         → mint/register Release OS key (once)
release check <config>                  → cleared or blocked
release approve <config> --approver X   → signed ledger event, and nothing else
```

`release approve` succeeds only if the ledger holds a
`release_check` event for **this exact config hash** whose outcome
was `cleared` under isolated clean-checkout witnessing. An edited
config, a blocked/legacy check, or no check at all refuses
approval (exit 1). **The approver is authenticated by default
(SEC-026):** the approval payload is signed (domain
`release-os-approval-v1`) with the distinct Release OS role key
`~/.config/release-os/identity.key` (SEC-025 — not the shared
`~/.config/spike-d/` key, which is never loaded and whose path is
refused), and that key must be registered/active in
`~/.config/release-os/registry.json` under a label exactly equal
to `--approver`. No key, an unregistered key, or a name/label
mismatch refuses approval (exit 2, nothing recorded). The only
alternative is the explicit `--allow-unauthenticated-legacy`
opt-out, labelled `unauthenticated-legacy` (claimed, not proven)
and flagged by audit/export/verify by default. Approval is a
record only — no release action follows from it. The approval
append is fail-closed: if the ledger cannot be written, the
approval fails.

**Migration (SEC-025):** run `release identity-init --label <name>`
once to mint a fresh distinct Release OS key + registry entry. Do
**not** copy the old shared spike-d key — that would keep one
identity acting in every role. `SPIKE_D_*` env vars are ignored;
use `RELEASE_OS_PRIVATE_KEY_FILE` / `RELEASE_OS_REGISTRY_FILE` /
`RELEASE_OS_PRIVATE_KEY_HEX` to relocate. Historical attestations
signed by the old key verify only with its public registry passed
explicitly (`--registry ~/.config/spike-d/registry.json`).

## Usage

```bash
# Check a release (exit 0 = cleared, 1 = blocked, 2 = refused/error)
python -m release check release.json
python -m release check release.json --json --ledger releases.sqlite

# One-time: mint the distinct Release OS signer key for the approver
python -m release identity-init --label Angela

# Record an authenticated human approval (only after a cleared check)
python -m release approve release.json --approver Angela

# Audit the release ledger (chain + linkage + approval
# authentication + witness mode)
python -m release audit-ledger releases.sqlite
```

Every check appends a `release_check` event to `releases.sqlite`
(gitignored); the append is fail-soft — a ledger problem never
suppresses the report and is named in it.

## Attestation export (offline; signed v2 trusted by default)

Check reports embed the full Witness verdict Release OS observed for
each check. After a cleared check and a recorded human approval for
the exact config hash, the three records export as one
in-toto/SLSA-shaped attestation:

```bash
# Signed v2 by the registered Release OS key is the default;
# verification requires a trusted signature by default.
python -m release export-attestation release.json --out attestation.json
python -m release verify-attestation attestation.json
# Explicit labelled legacy opt-outs (historical/unsigned evidence):
python -m release export-attestation release.json --allow-unsigned-legacy --out attestation.json
python -m release verify-attestation attestation.json --allow-untrusted-legacy
```

Export refuses anything but a fresh Witness approve, a cleared
isolated-clean-checkout check, and an authenticated approval
resting on that check event for the same config hash, signed by a
registered Release OS key. Verification is offline and semantic:
tampering with the verdict, config digest, approval, check, or
export timestamp fails, deny/unknown/stale evidence cannot verify
as releasable, and the embedded approval authentication + witness
mode are re-checked so signing legacy evidence cannot launder it.
`signatureMode` is `unsigned` / `signed-untrusted-key` /
`signed-trusted` / `signed-invalid`; anything but signed-trusted
fails by default (`--require-trusted` is retained as an explicit
no-op). Unsigned/untrusted/legacy evidence moves only under the
labelled legacy opt-outs above. The Ed25519 identity code
(`release/local_identity.py`, needs the optional `cryptography`
package) now deliberately diverges from the WitnessOS/SkillGate
copies for role separation (SEC-025), keeping signature domain
separation on top. A signature proves key-holder export, not
legal identity or verdict correctness. No transparency log, no
network. Export performs no release action.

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
  the hash chain, the check→approval linkage, approval
  authentication, and cleared-check witness mode — an approval
  whose check event is missing, blocked, legacy-witnessed, or for
  a different config hash, or that is not authenticated by a
  registered key, is a finding (legacy acceptances need their
  explicit audit flags and are named in the detail).

## Honest limits

- A cleared release means "every configured gate had a fresh
  Witness approve" — not "the release is safe". Witness verdicts
  verify numbers, not meaning; a passing suite can still test
  the wrong thing (named in every report's blind spots).
- Gates not in the config are **not checked** and are named as
  `not_configured` in the report — an omitted gate is visible,
  never silently safe.
- Approval authentication proves the holder of the registered
  Release OS key approved the exact bytes and the local registry
  labels that key with the approver's name — not legal identity.
  One operator holding key + registry is still a single-operator
  trust root; there is no separation-of-duties or transparency
  log. The legacy opt-out approver name is claimed, not proven.
- Isolation needs bubblewrap (`bwrap`) on the host; without it
  the default check blocks rather than silently running
  unisolated. A clean checkout tests committed HEAD, so
  uncommitted changes are not what was witnessed.
- Chain verification detects **later tampering** with a stored
  event; it does not prove the original event was truthful.

## Layout

- `release/` — the package: `config` (load/hash/validate),
  `decision` (pure verdict→gate logic), `observer` (run Witness
  isolated + clean-checkout, in-process), `approval`
  (authenticated approval signing/verification), `ledger`
  (NexusOne append, fail-soft check / fail-closed approval,
  audit), `attestation` (offline export/verify from the ledger,
  signed-trusted by default), `local_identity` (distinct Release
  OS role key), `report`, `cli`.
- `tests/` — including the 13 scenarios in DESIGN.md §7 and the
  SEC-013/025/026 P0 regressions in `test_security_p0.py`.
- `fixtures/honest_project/` — a real 2-test suite re-run by
  Witness for the honest-release scenarios.
- `demo.py` — honest release clears, approval recorded, ledger
  audited, deny blocks a push.

## Run

```bash
~/workspace/venvs/main-venv/bin/python -m pytest tests/ -q
~/workspace/venvs/main-venv/bin/python demo.py
```
