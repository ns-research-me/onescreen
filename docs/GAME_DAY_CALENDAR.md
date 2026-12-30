# Game-Day Calendar & Quarterly Re-Audit Procedure

This is a living program, not a one-off audit. GitHub's nightly workflow is the
only currently automated calendar trigger; weekly/monthly/quarterly events are
owned calendar entries (repo maintainer/on-call) with report templates. They
are documented here so the program runs without a new prompt.

## Weekly — persona rotation (30–60 min)

| Week | Persona | Required output |
|---|---|---|
| 1 | Script kiddie | Attack harness + grammar fuzz run; new payload families or written exhaustion note |
| 2 | Abusive consumer | Proxy load/soak + rate-limit/edge cost check; report tried/survived/changed |
| 3 | Compromised upstream / upstream attacker | Differential + grammar fuzz + hostile fixture mutation; report |
| 4 | Supply-chain attacker | `npm audit`/OSV, lockfile/CI SHA review, snapshot tamper probes; report |
| 5 | Privacy observer | Network egress/CSP/localStorage/country-detection review; report |
| 6 | DOM specialist | Mutation/HTML payload pass; CSP/report review; report |
| 7 | Impatient power user | Autocomplete/loading race, rapid filter/country switching stress; report |
| 8 | Careless deployer | `npm run verify:deploy` + config/env review on preview; report |

Each weekly game day writes a short report: **tried / survived / changed**
(link payloads/report JSON). Rotate through existing personas and add one new
attack per cycle; add new payload families to `security/harness/` and update
coverage matrix/novelty metric.

## Monthly — chaos game day (2–3 h, preview deployment)

Inject one or more Round-5 chaos scenarios into a preview/shadow deployment or
local test harness (never production without rollback ready): upstream
500/timeout/429/malformed JSON, corrupt gzip snapshot, quota-exceeded storage,
concurrent-tab writes, build failure mid-script, offline→online transitions.
Run `npm run audit:regime`, `npm run soak`, `npm run verify:deploy` against
preview. Record tried/survived/changed; update `docs/RUNBOOKS.md` triggers if a
scenario was not auto-detected, and add a test/mutation if survived.

## Quarterly — full re-audit (use this procedure; dry-run already produced)

1. Freeze a baseline SHA; record metrics from `security/reports/metrics.json`
   (bugs/KLOC, AQS, mutation/meta scores, payload-family growth, bundle budget,
   perf, deploy verification).
2. Run the full evidence regeneration from a clean checkout: `npm ci &&
   npm run audit:full` (regime, attack harness, grammar fuzz, soak, 40-fault
   mutation, 10-fault meta-audit, metrics). External tools: Semgrep pinned
   + gitleaks pinned (CI workflow or local install).
3. Review the Risk Register (`security/risk-register.json`): confirm owner and
   review date for every risk; any overdue risk forces a decision
   (mitigate/accept/renew with new date). No risk expires silently.
4. Re-verify Round 1–3 claims against fresh runs (do not trust old reports):
   threat model cells → tests, coverage ledger for files added since last
   quarter, differential fixture, state matrices, deploy verification.
5. Re-read new/changed files through security/correctness/performance lenses;
   update ledgers, threat model version, ASVS gap table, runbooks, developer
   guide DoD.
6. Run the seeded-fault meta-audit (`npm run meta-audit`) and confirm ≥90%
   detection; any miss becomes a regime gap with a new test/rule, then rerun.
7. Produce the quarterly report: metrics trend, findings/fixes commits, residual
   risks, calendar for next quarter, and a developer summary.

`node scripts/quarterly-dryrun.mjs` executes a dry-run of steps 1/3/5/7 against
current artifacts and writes `security/reports/quarterly-dryrun.json` +
`docs/QUARTERLY_REAUDIT_DRYRUN.md` listing the concrete work items it produced.
This proves the procedure generates work without a new prompt.

## Game-day report template

- Date/persona or scenario/operator:
- Tried (commands + payload families):
- Survived (failures/survivors with evidence path):
- Changed (tests/rules/harness/runbooks/register updated):
- Follow-up owner + date:
