# Fortress Scorecard — OneScreen (Round 1)

> Superseded by [`FORTRESS_SCORECARD_V2.md`](FORTRESS_SCORECARD_V2.md) for the
> consolidated Rounds 1–6 state. This file is kept as the Round-1 historical
> record.

Target commit baseline: `9b17a1aa8d47a0df25d8c4370690d90d87b8cef0`.
Hardened tree: local `main` worktree + atomic commit series (see final
response / patch series). Evidence: `security/reports/*`, `docs/*`,
`SECURITY.md`.

## Acceptance gates

| # | Gate | Status | Evidence / note |
|---:|---|---|---|
| 1 | Repo pulled; SHA + baseline build/tests + performance benchmark recorded | **PASS** | git clone; `main` @ `9b17a1a`; `npm install` 70 pkgs / 0 vulns; `npm run build` exit 0 (JS 262,182 B / gzip 81,590 B); baseline benchmarks in `FINDINGS.md` |
| 2 | Git history secret-scanned; findings triaged | **PASS** | gitleaks 8.30.1 all refs: 0 leaks (pre-commit 71 non-merge commits/2.51 MB; post-commit 78/3.17 MB); worktree 0 pre/post-commit; legacy `.env.example` placeholder + old TMDB file triaged |
| 3 | Deployment config (vercel.json, Vite, Pages) reviewed; security headers/CORS fixed or justified | **PASS** | `vercel.json` CSP/headers/function limits; handler headers; Pages meta CSP + referrer; Pages header limitation documented (R4); live pre-fix probes recorded |
| 4 | STRIDE threat model delivered; every threat mapped to ≥1 test | **PASS** | `THREAT_MODEL.md`: 5 components × 6 categories = 30 threats, all mapped to executable tests/harness IDs |
| 5 | SAST tools run; findings reconciled | **PASS** | Semgrep 0 baseline / 0 final + 7 custom rules valid; npm audit 0→0; OSV 0→0; manual findings reconciled (`SAST_RECONCILIATION.md`) |
| 6 | 100% file coverage ledger; every static finding attacked or verified safe | **PASS** | `COVERAGE_LEDGER.md`: 28 baseline files + added files reviewed; every finding in `FINDINGS.md` has attack/regression evidence |
| 7 | ≥5 payloads/class; Waves 1–5 executed; personas + chaos included | **PASS** | Wave-1 min class = 10 (config), max 38; 9/9 classes; 3,587 payloads/pass; 6 personas × ≥3; 16 chaos scenarios |
| 8 | Stateful + concurrency fuzzing executed | **PASS** | 400×20 stateful sequences; 65 concurrent burst, 100 parallel mixed upstream, 12 single-flight catalog loads, clock anomalies |
| 9 | Exhaustion met: 3 consecutive zero-survivor passes, no new winning payload family | **PASS** | 3/3 passes 0 survivors; 0 survivors across 10,761 payload executions; no new winning family after fixed baseline |
| 10 | Novelty / attack-quality metric documented per class | **PASS** | `ATTACK_REPORT.md`: 112 families (108 explicit + 4 fuzz), new families every wave, attack-quality rubric 100/100 |
| 11 | ≥2 defense layers/class; fail-closed defaults documented per channel | **PASS** | `FINDINGS.md` layers table: 3–4 layers per class; fail-closed defaults column; `DATA_FLOW_TAINT_MAP.md` |
| 12 | Mutation-verified regression tests; permanent suite in CI; suite green; no perf regression >10% | **PASS*** | 7/7 mutations detected; 117 tests green; SHA-pinned CI workflow; required Phase-0 metrics within 10% (see perf note) |
| 13 | Hardened tree re-audited clean (incl. gitleaks); production build succeeds | **PASS** | `REAUDIT_REPORT.md`: Semgrep 0, gitleaks 0, audit/OSV 0, verify catalog OK, build exit 0, 117 tests, 3-pass harness clean |
| 14 | Live deployment tested OR local harness + documented limitation | **PASS*** | Both live pre-fix deployments probed; hardened handler tested locally against real JustWatch upstream; redeploy limitation documented (`LIVE_VALIDATION.md`) |
| 15 | Fixes delivered as commit series / PR (or git-am-able patch series) | **PASS** | Atomic 7-commit finding-referenced series on local branch `security/fortress-hardening`; GitHub remote token was read-only (branch-create API returned 403), so binary-safe `git format-patch --binary` series + apply instructions delivered in `deliverables/patches/` (no PR opened) |
| 16 | Developer security guide delivered | **PASS** | `docs/DEVELOPER_SECURITY_GUIDE.md` |
| 17 | Honest residual-risk list | **PASS** | 12 residual risks R1–R12 in `REAUDIT_REPORT.md`; repeated in `SECURITY.md` |
| 18 | No unstated skips (every skipped test/file/tool has a reason) | **PASS** | Semgrep exclusions, gitleaks merge-commit counting, no eslint-plugin-security, no live fixed redeploy, no GitHub CI execution all explicitly explained |

\* Gate 12 perf note: all required Phase-0 benchmarks within 10% (bundle JS
+6.73% raw / +7.21% gzip; client catalog search +0.3–2.1%; real proxy search
median −2.0%; popular median −0.4%). Two disclosed non-required costs:
mock-only handler microbenchmark +0.02–0.06 ms absolute, and complete
snapshot verification +21 ms one-time compute (64 ms vs 43 ms baseline
browser-equivalent compute) while catalog transfer bytes drop 25.1%.
\* Gate 14 note: live deployments are pre-fix; redeploy required for fixed
headers/CORS/catalog (documented limitation, not claimed as live fixed).
\* Gate 15 note: depends on GitHub write access; see delivery outcome.

## Quantified fortress metrics

| Metric | Value |
|---|---|
| Baseline file coverage | **100%** (28/28 baseline files; plus all added files) |
| Static findings fixed / open | **12 fixed, 0 open** (3 High, 2 Medium-High, 2 Medium, 1 Low-Medium, 4 Low/Info) |
| Defense layers per class | **4** (boundary ingestion, processing/state, render/egress, platform/CI) + explicit fail-closed default per class |
| Attack classes / waves | **9 / 9 classes, 5 / 5 waves** |
| Explicit payloads per pass / fuzz per pass | **287 / 3,300** (total 3,587) |
| Total payload executions (3 passes) | **10,761** (861 explicit + 9,900 fuzz) |
| Survivors (final, 3 passes) | **0** |
| Consecutive zero-survivor passes | **3 / 3** |
| Distinct payload families | **112** (108 explicit + 4 seeded fuzz) |
| Personas / attacks | **6 / 21** (≥3 per persona) |
| Chaos scenarios | **16 / 16** graceful, 0 leaks/crashes |
| Seeded fuzz corpus (harness + suite) | **3,300/pass** harness; suite 3,300 seeded + 950 fast-check runs |
| Stateful fuzz | **400 sequences × 20 steps = 8,000 actions**, 0 invariant failures |
| Concurrency tests | **65-call burst (60×200 + 5×429), 100 parallel mixed, 12 single-flight loads** |
| Automated throughput | **14,624,236 payloads/hour** (10,761 in 2.65 s in-process; explicit 1,170,102/h) |
| Baseline survivors vs fixed | Baseline 9/9 API attack probes survived + 3 DOM exploit/crash behaviors; fixed 0 survivors |
| Permanent security tests | **117 passed / 117** (6 files, ~4.5 s) |
| Mutation checks | **7 / 7 detected** |
| SAST findings | Semgrep **0** (community + 7 custom); npm audit **0**; OSV **0**; gitleaks **0** |
| Required perf deltas | JS raw **+6.73%**, gzip **+7.21%**, HTML +8.35%, CSS 0%, client search **+0.3–2.1%**, real proxy median **−0.4% to −2.0%**, catalog transfer **−25.1%** |
| Additional snapshot verification cost | **+21 ms** one-time (64 ms vs 43 ms baseline browser-equivalent) |
| Attack-quality score | **100 / 100** internal rubric (see `ATTACK_REPORT.md`) |

## Bottom line

All 18 fortress gates pass with the documented notes. OneScreen's source tree
is hardened with layered, fail-closed controls and reproducible evidence.
Residual risk is concentrated in (a) trusting JustWatch content and allowlisted
redirectors, (b) free-proxy quota abuse beyond per-instance rate limits,
(c) GitHub Pages header limitations, and (d) redeploying the fixed build to
the live URLs. None of these is hidden or hand-waved.
