# External-Review Handoff Package

Everything needed to reproduce and extend this audit from a clean checkout with
**no conversation history**.

## One-command reproduction

```bash
npm ci
npm run audit:full          # ~5 min: regime + attack + grammar + soak + mutation + meta-audit + metrics
npm run verify:deploy       # network: live deployment verification (will fail until redeployed)
```

`npm run audit` (~25 s) regenerates local evidence (regime: catalog verify,
typecheck/build, bundle budget, 136 tests incl. 3-pass attack suite; attack
harness JSON; 79-family grammar fuzz; accelerated soak/load; metrics) and states
any missing external tool instead of silently skipping. `audit:full` also
re-runs the 40-fault mutation suite (~95 s) and 10-fault meta-audit (~90 s).
External scanners are pinned in `.github/workflows/security.yml` (Semgrep
1.190.0 + custom rules; gitleaks 8.30.1 checksum-verified).

## Manifest of artifacts

| Area | Artifacts |
|---|---|
| Threat model / taint | `docs/THREAT_MODEL.md`, `docs/DATA_FLOW_TAINT_MAP.md` |
| Coverage & static ledgers | `docs/COVERAGE_LEDGER.md`, `docs/ROUND2_BUG_AUDIT.md`, `docs/FINDINGS.md` |
| SAST / secrets / deps | `docs/SAST_RECONCILIATION.md`, `docs/GIT_HISTORY_SECRET_SCAN.md`, `security/reports/*` |
| Attack evidence | `security/reports/attack-results.json`, `docs/ATTACK_REPORT.md`, `security/harness/*`, `security/reports/grammar-fuzz-results.json` |
| Differential | `docs/DIFFERENTIAL.md`, `security/tests/differential.test.ts`, `security/reports/live-differential-probe.json` |
| State verification | `docs/STATE_EVENT_MATRICES.md`, `security/tests/state-matrix.test.tsx` |
| Mutation / meta-audit | `docs/MUTATION_AND_META_AUDIT.md`, `security/mutation/*`, `security/reports/{mutation-results,meta-audit-results}.json` |
| Soak / load / scale | `docs/SOAK_AND_LOAD.md`, `security/soak.mts`, `security/load/k6-proxy.js`, `security/reports/soak-summary.json` |
| Benchmarks | `docs/FINDINGS.md`, `security/reports/benchmark-comparison.json` |
| Failure modes / risks | `docs/FAILURE_MODE_HONESTY.md`, `docs/RISK_REGISTER.md`, `security/risk-register.json` |
| Incident response | `docs/RUNBOOKS.md` |
| Program / calendar | `docs/GAME_DAY_CALENDAR.md`, `docs/QUARTERLY_REAUDIT_PROCEDURE.md`, `docs/QUARTERLY_REAUDIT_DRYRUN.md`, `scripts/quarterly-dryrun.mjs` |
| Framework mapping / metrics | `docs/ASVS_MAPPING.md`, `docs/METRICS.md`, `security/reports/metrics.json` |
| Deploy verification | `docs/DEPLOY_VERIFICATION.md`, `scripts/verify-deploy.mjs`, `security/reports/deploy-verification.json` |
| Docs audit / reports | `docs/DOCS_AS_CODE_AUDIT.md`, `docs/ROUNDS_2_6_VERIFICATION.md`, `docs/FORTRESS_SCORECARD_V2.md`, `docs/REAUDIT_REPORT.md`, `docs/LIVE_VALIDATION.md` |
| Developer guidance | `SECURITY.md`, `docs/DEVELOPER_SECURITY_GUIDE.md` |
| Code delivery | local branch `security/fortress-hardening` + binary-safe `git format-patch` series in `deliverables/patches/` (prior Round 1 patches + new Round 2–6 commits) |

## Clean-environment notes / stated skips

- Node 22+ (tested Node 26.15.1), npm 11; `npm ci` from lockfile.
- Semgrep/gitleaks are not required for `npm run audit`; if absent on PATH the
  script prints `SKIPPED (not on PATH...)` and exits 0 only if local regime
  passes. CI installs pinned binaries.
- Network is needed only for `npm run verify:deploy` and real-upstream probes;
  all unit/attack/differential/mutation/meta-audit runs are offline/mocked.
- Live redeploy, GitHub Actions first run, wall-clock 4h/24h browser soak and
  Playwright viewport E2E are scheduled/owner items, listed in the risk register
  with owners and review dates.
