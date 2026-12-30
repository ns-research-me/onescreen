# Independent Re-Verification — Rounds 2–6 (fresh pass, 2026-12-25)

Every claim in Rounds 2–6 was re-executed from the final source tree (not copied
from earlier reports). Commands run in `onescreen-git` with Node 26.15.1 / npm
11.21.3; evidence regenerated under `security/reports/`.

## Fresh run matrix

| Check | Command | Fresh result |
|---|---|---|
| Catalog integrity | `npm run verify:catalog` | PASS — 1,651 titles, 207 providers, 539,598 B, SHA-256 `37ad562c…` |
| Typecheck + production build | `scripts/audit-regime.mjs` (`tsc -b`, `vite build`) | PASS — exit 0; bundle JS 280,929 B raw / 87,588 B gzip (+7.15% raw / +7.58% gzip vs baseline; within +10%) |
| Bundle budget | `scripts/check-bundle-budget.mjs` | PASS — jsRaw ≤295,000; jsGzip ≤92,000; css/html/catalog within budgets |
| Permanent suite | `vitest run security/tests --reporter=json` | PASS — **10 files, 136/136 tests**, 0 failed; `security/reports/test-results.json` |
| Attack harness (in suite + CLI) | `npm run security:attack` | PASS — 3/3 consecutive zero-survivor passes; 10,761 payloads; 0 survivors; 108 explicit families |
| Grammar/schema fuzz | `npx tsx security/grammar-fuzz.mts` | PASS — **79 families, 79 executed, 0 survivors** |
| Differential | `security/tests/differential.test.ts` (inside 136 tests) | PASS — 4-way oracle/live/catalog/trending, 0 unexplained divergences; 3 intentional documented |
| State matrices | `security/tests/state-matrix.test.tsx` (inside 136 tests) | PASS — 8 states × 12 events defined, 300 fast-check sequences, all states reachable; App integration boot/live/catalog/empty states |
| Round-3 mutation gate | `npm run mutation` | PASS — **40/40 caught = 100%** (api 9/9, shared 6/6, security 5/5, catalog 6/6, live 3/3, App 6/6, config 5/5); initially 38/40 → 2 test gaps fixed and rerun |
| Meta-audit | `npm run meta-audit` | PASS — **10/10 seeded faults caught = 100%** by automated `audit-regime` alone |
| Accelerated soak/load | `npx tsx security/soak.mts --cycles 4000 --requests 2000 --concurrency 50` | PASS — 0 invariant failures; 583 cycles/s; heap plateau; 2,000 load requests 18,006 req/s all 200; same-IP burst 60×200+40×429 |
| Live deploy verification | `npm run verify:deploy` | **6/27 pass, 21 fail** against pre-hardening live builds (expected; redeploy pending, R9); report saved |
| Semgrep | `semgrep scan --config security/semgrep/rules.yml --config p/javascript --config p/typescript …` | PASS — 81 rules, 33 tracked targets, **0 findings** (7 custom rules validate; 2 excluded paths + 10 `.semgrepignore` test/harness files covered by Vitest) |
| Gitleaks | `gitleaks git --redact --log-opts=--all .` + `gitleaks dir --redact .` | PASS — post-commit **81 non-merge commits / 3.48 MB** history, 0 leaks; working tree **1.32 MB**, 0 leaks |
| npm audit | `npm audit --audit-level=high` | PASS — 0 vulnerabilities |
| OSV | querybatch against lockfile | PASS — 0 vulnerabilities |
| Quarterly dry-run | `node scripts/quarterly-dryrun.mjs` | PASS — **6 actionable work items** generated (`QUARTERLY_REAUDIT_DRYRUN.md`) |
| Metrics artifact | `npm run metrics` | PASS — `metrics.json`, AQS **98/100**, 136 tests, 40/40, 10/10, 191 families, deploy 6/27 |
| Docs-as-code | `docs/DOCS_AS_CODE_AUDIT.md` | Clone URL drift fixed; SECURITY.md count drift fixed; live deploy status documented; no remaining conflicting claim |

## What changed since Round 1 (fresh proof)

- 6 Round-2 correctness bugs fixed (R2-BUG-01..06) + accessibility focus fix +
  README drift; all have regression tests that were mutation-verified.
- New permanent tests: `robustness.test.tsx` (8), `differential.test.ts` (4),
  `state-matrix.test.tsx` (6) — suite 117 → **136 tests**.
- New automation: 40-fault mutation suite, 10-fault meta-audit, grammar/schema
  fuzz (79 families), accelerated soak/load, bundle budget, deploy verification,
  metrics, quarterly dry-run, nightly workflow.
- No prior claim failed to reproduce. The only discrepancy found was the
  Round-1 mock-only handler microbenchmark/Mutation anchor note already
  disclosed; no new source vulnerability.

## Honest gaps carried forward (register IDs)

- R9 live redeploy pending (no deploy credentials; GitHub token read-only 403).
- R10 CI workflow not yet executed on GitHub; Dependabot/branch protection are
  owner actions.
- R14 wall-clock 4h/8h/24h browser soak + Playwright viewport E2E not executed
  in-session (accelerated soak + nightly workflow instead).
- Family target 191/500 → AQS 98/100 (explicit deduction); k6 script provided
  but not executed (k6 absent; Node load simulation executed).
- R15 nightly auto-issue filing not wired (artifact retention + runbook triage).

No untriaged fuzz crash/divergence: grammar fuzz 79/79 clean; attack 0
survivors; differential divergences all documented; mutation/meta misses fixed.
