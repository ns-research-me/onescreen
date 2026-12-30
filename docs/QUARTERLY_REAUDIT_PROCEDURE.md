# Quarterly Re-Audit Procedure

The canonical 7-step procedure is in
[`docs/GAME_DAY_CALENDAR.md`](GAME_DAY_CALENDAR.md#quarterly--full-re-audit-use-this-procedure-dry-run-already-produced).
Quick reference:

1. Freeze baseline SHA and read `security/reports/metrics.json`.
2. Clean-checkout regenerate: `npm ci && npm run audit:full`; run pinned Semgrep
   + gitleaks (CI workflow or local install).
3. Review `security/risk-register.json` (owners/review dates; overdue items force
   mitigate/accept/renew).
4. Re-verify Round 1–3 claims with fresh runs (tests, attack, differential,
   state matrices, mutation, meta-audit, deploy verification).
5. Re-read changed files through security/correctness/performance lenses;
   update coverage ledger, threat model, ASVS mapping, runbooks, DoD.
6. Run seeded-fault meta-audit (≥90%); any miss becomes a new rule/test and is
   re-verified.
7. Publish the quarterly report (metrics trend, fixes/commits, residual risks,
   next-quarter calendar, developer summary).

Dry run: `node scripts/quarterly-dryrun.mjs` writes
`docs/QUARTERLY_REAUDIT_DRYRUN.md` + `security/reports/quarterly-dryrun.json`.
