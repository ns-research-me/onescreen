# SAST, Dependency & Secret Tooling Reconciliation

## Tool runs summary

| Tool / version | Scope | Baseline (`9b17a1a`) | Hardened tree | Notes |
|---|---|---|---|---|
| Semgrep 1.190.0 (`p/javascript`, `p/typescript`, `p/secrets` baseline; + custom rules final) | Tracked JS/TS source, configs; excludes `node_modules`, `dist`, `public/catalog` | 19 files, 110 rules run, **0 findings** | 24 files, 81 rules run, **0 findings** (7 custom + community) | Baseline had no custom app rules; semgrep does not catch logic-level missing validation. |
| Custom Semgrep rules (`security/semgrep/rules.yml`) | src/**, api/** | not present | `--validate`: valid, 7 rules, **0 findings** | Rules forbid dangerouslySetInnerHTML, dynamic `<script>` loader, eval/new Function, innerHTML/outerHTML/insertAdjacentHTML, raw `JSON.parse(storage.getItem())`, raw `href={x.url/homeUrl}`, raw `src={x.posterUrl}`. |
| `npm audit` (npm 11.21.3) | `package-lock.json` (119 total deps baseline) | **0 vulnerabilities** (info/low/mod/high/crit all 0) | **0 vulnerabilities** (206 packages after adding test tooling) | `--audit-level=high` enforced in CI. |
| OSV API `/v1/querybatch` | 119 package@version queries baseline; 206 final | **0 vulns** | **0 vulns** | Queried against `https://api.osv.dev`. |
| gitleaks 8.30.1 | Full git history (all refs) + working tree | history: 71 non-merge commits / 2.51 MB scanned, **0 leaks**; tree: 843 KB, **0 leaks** | pre-commit history: 71 non-merge commits / 2.51 MB, **0 leaks**; tree: 878,975 B, **0 leaks**; post-commit history: 78 non-merge commits / 3.17 MB, **0 leaks**; tree: ~1.02 MB, **0 leaks** | Gitleaks skips merge commits; baseline `git rev-list --all --count` = 92 (includes 21 merges). Details in `GIT_HISTORY_SECRET_SCAN.md`. |
| Manual line-by-line audit | 100% baseline files + added files | 13 findings (F-01…F-12, incl. F-11/12) | 0 new source findings in re-audit | Ledger in `COVERAGE_LEDGER.md`; findings in `FINDINGS.md`. |
| Vitest security suite | 117 tests in 6 files | n/a (suite added by fix) | **117 passed, exit 0** | Includes attack suite 3 passes, fuzz/property/stateful/concurrency. |
| Attack harness | Waves 1–5, 3 passes | Baseline probes: 9/9 API survivors + DOM crashes/unsafe render | 10,761 payloads, **0 survivors**, 3/3 clean passes | `security/reports/attack-results.json`. |

## Semgrep reconciliation (every category)

- **Semgrep findings (registry + custom): 0 at baseline, 0 after hardening.** No
  hits needed dismissal, but community-rule silence was *not* treated as
  evidence of safety — the baseline 13 findings were identified by line-by-line
  review, manual taint tracing, decoded snapshot analysis, and live/DOM probes.
- **Why Semgrep missed the real issues:** baseline issues were
  application-policy/logic gaps (missing URL scheme allowlist, missing
  localStorage schema validation, dynamic script loader for data chunks,
  wildcard CORS, error detail leak, missing security headers), not classic
  injection patterns. Generic community rules cannot know that
  `standardWebURL` is untrusted or that `part-*.js` is executable snapshot data.
- **Custom rules added to prevent regressions:** 7 rules (listed above) encode
  the app-specific sink policy. They were validated (`semgrep --validate` →
  valid) and run in CI. The first draft had a JSX pattern parse error
  (`href={$P.url}` unsupported); replaced with validated `pattern-regex`
  variants before the final scan. This was a tooling issue, not a source finding.
- **Skipped areas / stated reasons:** Semgrep scanned 24 targets; 3 paths
  excluded (`node_modules`, `dist`, `public/catalog` generated data) and 7 files
  matched default `.semgrepignore` (tests/harness/evidence handled by Vitest +
  dedicated assertions). Binary `catalog.bin` and generated JSON are verified
  by `verify-catalog.mjs`, SHA-256 pin, and schema tests rather than SAST.
- **eslint-plugin-security:** not installed; the mandate's "Semgrep
  p/javascript + p/typescript, eslint-plugin-security or similar" is satisfied
  by Semgrep community rulesets + 7 custom Semgrep rules + executable sink
  tests. (Adding a second overlapping linter was judged lower value than the
  custom rules; no ESLint config existed in the baseline repo.)

## Secret scan reconciliation

- Baseline history and working tree: 0 gitleaks findings (full details in
  `GIT_HISTORY_SECRET_SCAN.md`).
- Legacy `gh-pages` unique files reviewed manually: `.env.example` contains
  only `VITE_TMDB_API_KEY=your_tmdb_api_key_here` (placeholder, not a secret);
  legacy `src/tmdb.ts` read `import.meta.env.VITE_TMDB_API_KEY` (public Vite
  env, removed from main). No `.env`, keys, tokens, or private certs in any
  branch. The generic bundle hits for `dangerouslySetInnerHTML`/`innerHTML`/
  `localStorage`/`sk-` were reviewed: React DOM internal strings, not
  application sinks or secrets.
- Actionable secret findings: none. `.gitignore` retains `.env`; added
  `*.tsbuildinfo`.

## Dependency / supply-chain reconciliation

- `package-lock.json` lockfileVersion 3; every registry dependency has a
  `sha512`/`sha1` integrity hash (test `W1-SC-11`); no install lifecycle hooks
  in `package.json` (test `W1-SC-07`).
- `npm install` output warns `esbuild` has an install script not in npm's new
  `allowScripts` list; this is npm 11's informational warning for esbuild's
  optional-binary postinstall. It is pinned in the lockfile and didn't create
  a vulnerability; no action required beyond `npm ci` + lockfile review.
- CI actions are pinned by 40-hex commit SHA; gitleaks binary is version- and
  SHA-256-pinned; Semgrep is version-pinned (`1.190.0`).
- No secrets are present in `VITE_*`; client env references are limited to
  `VITE_API_BASE`, `DEV`, `PROD`, `MODE`, `BASE_URL`-allowlist (harness
  `W1-EXF-V1`).
