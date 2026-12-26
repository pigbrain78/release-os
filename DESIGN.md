# Release OS — Release Enforcer — Design

> **Amendment (SEC-013/025/026 P0 fix):** where this design says the
> approver's name is recorded claimed-not-proven and authentication
> belongs elsewhere, it is superseded. Current defaults, fail-closed:
> Witness re-runs are isolated (bubblewrap) in a clean checkout;
> approval is signed by the distinct registered Release OS role key
> (`~/.config/release-os/`, never the shared spike-d key) whose
> registry label equals the approver; attestation export is signed
> by that registered key and verification requires a trusted
> signature plus authenticated approval and isolated-clean-checkout
> evidence. Downgrades exist only as explicit labelled legacy
> opt-out flags (never from the release config). See README.md and
> `tests/test_security_p0.py`.

Design only. Nothing in this document was built, installed, or run.
Written 2026-12-09 from the Nebula agents review
(`~/workspace/reviews/2026-12-09-nebula-agents.md`), the Witness OS
design (`~/workspace/WitnessOS/DESIGN.md`, especially §2–3, §5–6,
§9–11) and the workspace as it stands; every reuse claim below names
the piece it rests on.

Release OS was the **runner-up** in the Nebula review: the release
enforcer that consumes Witness OS verdicts. Witness OS was built
first; this is the workflow it enables.

## 0. The gap, stated plainly

Witness OS can now prove, with evidence, that a claim is true or
false. But nothing in the fleet turns that verdict into a release
decision. Today a push, a merge, or a TestFlight upload happens
because a human looked at a green checkmark — or at a STATUS file
that said PRODUCTION_COMPATIBLE while observing zero tests, which
is the exact bug Witness OS was founded on. A verdict that nobody
is forced to consult before releasing is a report, not a gate.

Release OS exists so that a release cannot proceed past its
configured gates without a fresh Witness approve for each one, and
cannot proceed at all without a named human approving it — with
both facts recorded in a hash-chained ledger a third party can
audit after the fact.

## 1. One sentence

**Release OS checks a named release configuration against fresh
Witness OS verdicts it observes itself, reports which gates are
cleared and which are blocked, and records a named human's
approval as a hash-chained ledger event — it never approves
anything by itself, never performs a release action, and never
produces a verdict of its own.**

## 2. What it enforces (and only this)

### 2.1 A release is a named configuration — never assumed

A release is a JSON file naming:

- `name` — the release (e.g. `witness-os-1.1.0`)
- `repo` — the repository the release is cut from
- `ref` — the exact ref (commit SHA or tag) being released
- `destination` — where it goes (`github-push`, `github-merge`,
  `testflight`, or a named custom destination)
- `gates` — the gates that must clear before a human may approve

**No gate is enforced unless it is in that release's config.**
There is no default gate list, no inherited gate list, and no
"standard" gates. A gate that is not listed is not checked, is not
reported as passed, and is named in the report as **not
configured** — so that an empty or thin config is visible, never
silent. A release with **no gates at all is refused, not
auto-approved**: `release check` exits 2 with "refused: no gates
configured" and writes no clearance. An empty gate list is a
configuration error, not a free pass.

### 2.2 The gate list the design covers

The Nebula review names three enforcement surfaces, and the
config may name any of them (or a custom destination) per release:

| Gate (destination) | What "cleared" means in v1 |
|---|---|
| `github-push` | Every check configured for this push has a fresh Witness approve. Release OS itself performs no push. |
| `github-merge` | Every check configured for this merge has a fresh Witness approve. Release OS itself performs no merge. |
| `testflight` | Every check configured for this TestFlight upload has a fresh Witness approve. Release OS itself performs no upload and touches no Apple service. |
| custom (named) | Same rule: every configured check has a fresh Witness approve. The name is a label in the config and the report, not a capability. |

The gate is a **label plus a check list**, not an integration.
v1 contains no GitHub client, no TestFlight client, and no
deployment code of any kind, so there is nothing that could
accidentally perform the action it gates. The human (or the
external tool they drive) performs the action after approval;
Release OS only ever says whether the gates were cleared.

### 2.3 How it consumes Witness verdicts

Each configured check names a Witness claim:

```json
{
  "name": "tests",
  "claim": {
    "artifact": "STATUS.json",
    "type": "status",
    "claimed": {"vectors_executed": 12, "vectors_skipped": 0},
    "command": ["bash", "verify.sh"],
    "cwd": "/path/to/project"
  },
  "max_age_seconds": 3600,
  "second_witness": false
}
```

The rules, in order:

1. **Release OS observes the verdict itself.** For every check it
   builds a `witness.intake.Claim` from the check spec and calls
   `witness.witness.verify()` (or `second_witness()` when the
   check asks for it) in-process, imported read-only from
   `~/workspace/WitnessOS`. The verdict that decides the gate is
   the one produced by that call, at check time, in this process.
2. **A verdict it did not observe is not trusted.** A verdict
   JSON file supplied alongside the config may be recorded in the
   report as *supplied evidence* (who supplied it, its hash), but
   it never decides a gate. If the fresh Witness run cannot be
   performed at all (artifact missing, runner missing, claim
   malformed), the check is **unknown — not observed — and
   blocks**. There is no fallback to a supplied verdict, ever.
3. **Approve is required.** A check passes only on a Witness
   verdict of `approve`.
4. **Deny blocks.** A Witness `deny` blocks the check, and the
   report carries the named mismatch from the verdict.
5. **Unknown blocks by default.** A Witness `unknown` blocks the
   check unless that check's config explicitly sets
   `"unknown_policy": "allow"`. The default is `"block"`, and an
   `allow` is printed in the report as an explicit, named risk
   ("unknown allowed by config for check X"), so it cannot be
   set silently. Unknown is never silently promoted to approve.
6. **Stale blocks.** A verdict whose `checked_at` is older than
   the check's `max_age_seconds` blocks, even if it is an
   approve. In v1 the verdict is always fresh (observed seconds
   ago at check time), so staleness bites only if the decision
   layer is ever fed an older verdict — the rule is pinned by
   test at the decision layer so it holds for any future caller.
   Default `max_age_seconds` is 3600; a check may set its own.
7. **Missing verdict blocks.** No verdict at all (Witness error,
   missing artifact, timeout) is a blocked check with the reason
   named — never a pass, never a skip.

Decision precedence, pinned by test (mirroring Witness OS's
deny-beats-unknown rule): a proven `deny` beats an unobserved
field; a stale approve is blocked before any other consideration
of that check; a config error (tampered config, no gates) refuses
the whole release before any check is consulted.

### 2.4 The human-approval gate

Release OS **never approves anything by itself**. The flow is:

```
release check <config>      → report: cleared or blocked
        │  (cleared only)
        ▼
human reads the report, decides
        │
        ▼
release approve <config> --approver <name>
        → records a hash-chained ledger event, and nothing else
```

- `release approve` succeeds only if the ledger holds a
  `release_check` event for **this exact config** (same config
  hash) whose outcome was `cleared`. If the latest check for that
  config hash was blocked, or there is no check event, or the
  config has changed since the check (hash mismatch), approval
  is refused (exit 1) and nothing is recorded.
- The approval event records: the approver's name (supplied on
  the command line, claimed not proven — the same rule Witness
  OS applies to authors), the release name, the config hash, the
  seq of the `release_check` event it rests on, and the gate
  list that was cleared. The event is appended to a NexusOne
  hash-chained ledger (same pattern as Witness OS §5 step 5).
- Approval is **not** a release. No push, merge, upload, or
  deployment follows from it. The approval event is a record
  that a named human, having seen a cleared check, said yes.
  Whoever performs the release does so outside Release OS, and
  the ledger is the audit trail that the gates were cleared
  first.
- The ledger append for an approval is **fail-closed**: if the
  ledger cannot be written, the approval fails (exit 2) and no
  approval is claimed. (Contrast: the check ledger append is
  fail-soft, like Witness OS — a check report must never be
  suppressed by a ledger problem; the failure is named in the
  report.)

## 3. What it deliberately does not do

- **No pushes, no merges, no TestFlight actions, no
  deployments.** v1 contains no client for any of these. The
  gate names are labels; there is no code path that could
  perform the gated action.
- **No code writes.** It reads configs, artifacts, and ledgers.
  It writes only its own ledger events and its report.
- **No verdicts of its own.** It consumes Witness verdicts; it
  does not produce them. It never re-derives a test count, never
  re-runs a suite except through Witness, and never overrides a
  Witness verdict. A Witness `deny` is a block even if Release
  OS "thinks" the release looks fine — Release OS has no
  opinion, only the verdict it observed.
- **No trust scores.** Witness OS proved a score launders
  uncertainty into false precision; Release OS adds no score of
  its own. A release is cleared or blocked, per gate, with the
  verdicts named.
- **No assumed gates.** See §2.1. Nothing is enforced that the
  config does not name.
- **No network.** No GitHub API calls, no Apple service calls,
  no fetching. The only external code it runs is Witness OS
  (in-process) and the project's own test harness, through
  Witness's runner — with Witness's inline-code refusal intact.
- **No new ciphers, no hardcoded secrets.** Ledger hashing is
  the NexusOne recipe (SHA-256 hash chain), reused verbatim.

## 4. What the stack already has (survey)

| Piece | What Release OS reuses verbatim |
|---|---|
| **Witness OS** (`~/workspace/WitnessOS/`, DESIGN.md §5, README verdict schema) | The verdict schema (`approve / deny / unknown` + evidence + blind spots), the decision rules (approve needs every field observed; deny needs a named mismatch; unknown is the default), and the `verify()` / `second_witness()` entry points with the `Claim` type. Release OS imports it read-only via `sys.path` and never modifies it. |
| **NexusOne** (`~/workspace/NexusOne/`) | Hash-chained event ledgers (`SQLiteBackend`, `append_event`, `verify_chain`, replay). Every check and every approval is a ledger event. Imported read-only; the vendored stdlib-only fallback (same schema and hash recipe, as in `witness/sqlite_backend.py`) engages only if the import fails. |
| **PresenceGuard** (23/23 tests) | Verdict semantics: `unknown` is a first-class answer, silence is unknown, malformed input abstains. The default-block rule for unknown is PresenceGuard's posture applied to releases. |
| **WitnessedIntelligence** (30 tests) | The approval-always loop Release OS reports into: independent readers, disagreement shown, named-approver gate, signed promotion event. Release OS is the gate that loop's verdicts feed. |
| **SovereignInferenceRouter** (M10 approval contract) | The approval JSON contract shape — affected party, expiry, reserve-after — for the approval event a human signs against. |
| **TwoSignals** (15/15 tests) | Two independent witnesses, disagreement at the same timestamp is an honest `unknown`. Release OS's per-check `second_witness` option is the TwoSignals pattern applied to a release check. |
| **ChronosAuditor** (50 tests) | Adversarial verification and degradation detection — the pattern for "who watches the watcher" (§6). |
| **OKComputer** (three blocked gates: auth, tenant scope, destructive reset) | The named precedent for blocked release gates: a gate that cannot be satisfied stays blocked and out of scope until a human clears it. Release OS's blocked outcome is that posture, generalized. |
| **CrossLedgerVerify** | Ledger-chain verification and cross-ledger comparison — the audit engine Release OS's own ledger is verified with (`release audit-ledger`). |

Two patterns run through all of it, and both are this design's
foundation: **nothing consequential happens without a human
approval event recorded in a hash-chained ledger**, and
**uncertainty is reported as `unknown` and blocks, never papered
over with a confident wrong answer**.

## 5. Architecture

```
a release config arrives (JSON: name, repo, ref,
destination, gates — each gate a list of checks,
each check a Witness claim spec)
        │
        ▼
  [1] intake: hash the config, validate it
      — no gates → REFUSE (exit 2), nothing checked
      — expected_sha256 present and mismatched → BLOCK
        (tampered config), nothing checked
      — the config is evidence, not fact
        │
        ▼
  [2] observe: for each check, build a Witness Claim
      and call witness.verify() (or second_witness())
      in-process — the verdict is observed here, at
      check time, by this process. A supplied verdict
      file is recorded as supplied evidence only.
        │
        ▼
  [3] decide: per check — approve + fresh → pass
      deny → blocked (mismatch named)
      unknown → blocked by default (allow only if the
      check explicitly sets unknown_policy: allow,
      named as a risk in the report)
      stale / missing / unobserved → blocked
      per gate — cleared iff every check passes
      release — cleared iff every gate clears
        │
        ▼
  [4] report: which checks passed / failed / blocked,
      the Witness verdicts consulted (verdict, checked_at,
      mismatches, blind spots), which gates cleared, and
      whether the release is cleared for human approval.
      Exit 0 = cleared; 1 = blocked; 2 = refused/error.
        │
        ▼
  [5] seal: the check outcome → NexusOne ledger event
      (release_check, fail-soft: a ledger failure never
      suppresses the report, and is named in it)
        │
        ▼
  [6] approve (separate command, separate moment):
      human reads the report, runs
      `release approve <config> --approver <name>`
      — succeeds only on a cleared release_check event
      for this exact config hash; records a
      release_approval event (fail-closed: ledger failure
      = approval failure). No release action follows.
```

### Release report schema (v1)

```json
{
  "release": "<name>",
  "repo": "<repo>",
  "ref": "<ref>",
  "destination": "github-push | github-merge | testflight | <named>",
  "config_sha256": "<sha-256 of the config file>",
  "outcome": "cleared | blocked | refused",
  "gates": [
    {
      "gate": "github-push",
      "outcome": "cleared | blocked",
      "checks": [
        {
          "check": "tests",
          "outcome": "pass | blocked",
          "verdict": "approve | deny | unknown | not-observed",
          "verdict_checked_at": "<iso-8601>",
          "max_age_seconds": 3600,
          "mismatches": ["<field>: claimed X, observed Y"],
          "blind_spots": ["<what Witness could not see>"],
          "reason": "<why blocked, when blocked>",
          "unknown_policy": "block | allow"
        }
      ]
    }
  ],
  "not_configured": ["<gates not in this config, named>"],
  "checked_at": "<iso-8601>",
  "checker": "release-os v1",
  "ledger": {"appended": true, "event_seq": 3}
}
```

Rules:

- `cleared` requires every configured gate cleared, and every
  gate requires every configured check passed. One blocked check
  blocks its gate; one blocked gate blocks the release. There is
  no partial clearance.
- A `blocked` report still names every check and its verdict —
  a blocked release is a finding for a human, not a failure of
  the checker. Exit 1 means "blocked", not "crashed".
- `refused` means Release OS would not check at all (no gates,
  malformed config, tampered config hash). Exit 2. A refusal is
  not a clearance and not a block; it is the checker declining
  to speak.
- The report names `not_configured` gates explicitly, so a
  config that omits `testflight` does not silently imply
  TestFlight is safe — it says TestFlight was not checked.
- A report never contains an identifier it does not need: no
  MACs, no device IDs, no account identifiers, no addresses —
  the PhoneBlackBox identifier rule applies throughout.

### Access model

Read-only, by design and by enforcement:

- Read access to release configs, artifacts, and ledgers.
- Witness OS runs in-process; the only code it executes is the
  project's own test harness, through Witness's runner, with
  Witness's inline-code refusal (`python -c`, `node -e`,
  `bash -c` refused before anything runs).
- No GitHub client, no TestFlight client, no deployment code, no
  network writes, no credential access. Its only write is its
  own ledger events (check outcome, human approval).
- Every check is itself logged, so the enforcer can be audited
  (see §6).

## 6. Who watches the enforcer

An enforcer is a single point of trust, and the design says so
instead of hiding it. Three mitigations, in order:

1. **Deterministic re-checks.** Two `release check` runs over
   the same config and the same checkout must produce the same
   outcome (Witness re-runs are themselves deterministic per
   Witness OS §6). Non-determinism is itself a finding
   (blocked, with the divergence named).
2. **A second Witness run on demand for release-grade claims.**
   Any check may set `"second_witness": true`: Release OS calls
   `witness.second_witness()`, and disagreement between the two
   Witness runs is `unknown` — which blocks by default. This is
   the TwoSignals pattern applied to the release check itself,
   and it is the recommended setting for any gate whose
   destination is `testflight` or a production merge.
3. **A ledger of every check it performed.** Every `release
   check` appends a `release_check` event (config hash, per-gate
   outcomes, verdicts consulted, checked_at) and every approval
   appends a `release_approval` event naming the check event it
   rests on. `release audit-ledger` re-verifies the chain
   (CrossLedgerVerify pattern) and replays the check→approval
   linkage: an approval whose check event is missing, blocked,
   or for a different config hash is itself a finding. A sudden
   change in clear rate, or a run of blocked checks with no code
   change, is flagged for a human — the ChronosAuditor
   degradation pattern applied to the enforcer's own history.

## 7. Test plan (concrete scenarios)

1. **Deny blocks a push.** Config with a `github-push` gate
   whose tests check gets a Witness `deny`: outcome `blocked`,
   gate `blocked`, the mismatch named in the report, exit 1.
2. **Unknown blocks by default.** A check whose Witness verdict
   is `unknown` (unrunnable claim): outcome `blocked`, exit 1 —
   with no `unknown_policy` set anywhere in the config.
3. **Unknown allowed only when explicitly configured.** The
   same check with `"unknown_policy": "allow"`: outcome
   `cleared`, and the report names the allow as an explicit
   risk. (The allow is a config choice a human made, visible in
   the report — not a silent promotion.)
4. **Missing verdict blocks.** A check whose artifact does not
   exist, so Witness cannot observe anything: outcome
   `blocked`, reason "not observed", exit 1. A supplied verdict
   file does not rescue it — the test supplies one and the
   outcome is still `blocked`.
5. **Stale verdict blocks.** A decision fed an `approve` verdict
   whose `checked_at` is older than the check's
   `max_age_seconds`: outcome `blocked`, reason names the age.
6. **Tampered release config blocks.** A config whose
   `expected_sha256` does not match its own content: outcome
   `blocked` (refused before any check runs), exit 2, no Witness
   run performed. Separately: a config edited after a cleared
   check cannot be approved — `release approve` refuses with a
   hash mismatch (exit 1).
7. **Human approval recorded as a ledger event.** After a
   cleared check, `release approve --approver <name>` appends a
   `release_approval` event naming the approver, the config
   hash, and the check event's seq; replaying the ledger shows
   check → approval in order, and the chain verifies.
8. **A release with no configured gates is refused, not
   auto-approved.** Config with `"gates": []`: exit 2,
   outcome `refused`, no clearance, no ledger check event, and
   `release approve` for it also refuses.
9. **Approve without a cleared check is refused.** `release
   approve` with no prior check event, or with a prior check
   that was blocked: exit 1, no approval event recorded.
10. **Second witness disagreement blocks.** A check with
    `"second_witness": true` whose two Witness runs disagree:
    verdict `unknown`, outcome `blocked` by default.
11. **Honest release clears.** A real fixture project re-run
    for real, all checks approve: outcome `cleared`, exit 0,
    report names every verdict consulted, and the approval
    that follows is recorded (scenario 7's precondition).
12. **Determinism.** Same config, two checks: identical
    outcomes; a divergence is itself reported as blocked.
13. **Ledger tamper is caught.** Flip one byte in the release
    ledger: `release audit-ledger` fails the chain, and an
    approval resting on a tampered check event is a finding.

## 8. Nebula fit and registration

- **Name:** `release-os`. Fits the fleet (igor-os, play-os,
  drquinn-os, witness-os) and the theme (the release enforcer
  Witness OS enables).
- **Needs to start:** Witness OS (imported read-only), NexusOne
  ledger (imported read-only), and the release-config schema in
  §5. No GitHub access, no TestFlight access, no network — by
  design, v1 needs none of these, because it performs no release
  action.
- **Needs from the fleet:** Witness OS produces the verdicts;
  drquinn-os and failure-analyst accept blocked-release reports
  as audit input; the trust registry (Manus Prime, when decided)
  governs who may approve a release — Release OS records the
  approver's name, it does not authenticate them.
- **Ordering vs Manus Prime:** Manus Prime is the trust layer
  that should govern scoped grants, and it is **blocked**
  pending Angela's fresh explicit go-ahead in plain words —
  that has not changed, and this design does not retry it.
  Release OS does not govern grants, so it can be designed and
  built without Manus Prime; but its approval events feed the
  same approval gates Manus Prime would govern, so the two meet
  at the gate. Decide Manus Prime first for the reconnects;
  build Release OS in parallel for the enforcement gap. Neither
  decision substitutes for the other.

## 9. What not to build as Release OS

- A releaser. No pushes, merges, uploads, or deployments — the
  moment Release OS performs the action it gates, it is grading
  its own homework and the gate is theatre.
- Another verifier. Witness OS already re-runs and re-derives;
  a second verifier adds a second opinion, not a gate.
  Release OS consumes verdicts, it does not produce them.
- Another optimizer (igor-os, play-os, kid), another researcher
  (research-agent + insightmesh), or a signature-based scanner
  (SkillGate). None of those is a release gate.
- A trust score, an approver-authentication system, or a
  credential store. The approver's name is recorded as claimed,
  not proven; authentication belongs to the trust layer (Manus
  Prime), not to the enforcer.

## 10. Build sequence

1. **This design doc** — done here, design only.
2. **Config schema + first build (Release OS v1):** a
   verdict-gated release check CLI — `release check
   <release-config>` → report (which checks passed / failed /
   blocked, the Witness verdicts consulted, whether the release
   is cleared for human approval); `release approve
   <release-config> --approver <name>` → hash-chained approval
   event, only on a cleared check for the same config hash;
   `release audit-ledger <path>` → chain verification and
   check→approval linkage; the 13 scenarios in §7 as its test
   suite, including the tampered-config and no-gates fixtures
   pinned as tests, not stories.
3. **Nebula registration:** `release-os` joins the fleet with
   read-only grants, scoped per repo, through the trust registry
   once Manus Prime is decided.
4. **Later:** live gate integrations (a GitHub check-run that
   reports `release check` outcomes; a TestFlight pre-upload
   hook) — each as its own design, each still performing no
   release action itself.

## 11. Open decisions for Angela

1. **Build it?** Design first (this doc) — or straight to the v1
   build in §10 step 2?
2. **Who may approve?** v1 records the approver's name as
   claimed, not proven. Should approval require an
   authenticated identity (Manus Prime's trust registry), or is
   a recorded name enough for now?
3. **Where do the ledgers live?** One ledger per release, one
   per repo, or one fleet-wide release ledger she can read any
   time?
4. **Which gates first?** GitHub pushes and merges are checkable
   today from local checkouts; TestFlight gates need her Mac
   and an Apple workflow to mean anything — should TestFlight
   stay a named-but-unexercised gate until then?
5. **Manus Prime:** still blocked pending her word — decide it
   alongside, or keep Release OS fully independent of it?

---

**Plain statement, as required:** v1 performs no release
actions. `release check` reads configs, artifacts, and ledgers
and writes only its own ledger event and its report.
`release approve` writes only an approval ledger event. No
pushes, no merges, no TestFlight actions, no deployments, no
code writes, no verdicts of its own, no trust scores — in v1,
or by design.

## 12. Attestation export (built 2026-12-12)

After a cleared check and a recorded human approval for the exact
config hash, `release export-attestation` emits the Witness verdict,
release check, and approval as one unsigned in-toto/SLSA-shaped
attestation (Witness OS `witness.attestation`), and
`release verify-attestation` checks it offline. Check reports now
embed the full observed Witness verdict per check so the export rests
on evidence Release OS observed itself, never a supplied verdict.
Export refuses anything but fresh approve + cleared + approval on
that check event. The export performs no release action, signs
nothing, and contacts no transparency log.
