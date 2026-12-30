# 100% File Coverage & Static Audit Ledger

Baseline commit: `9b17a1aa8d47a0df25d8c4370690d90d87b8cef0` (`main`).
Every file present in the baseline repository was reviewed. Line counts are
from the baseline tree. "Clean" means reviewed with no security finding in
that file; it does not mean untested. Severity: C/H/M/L/I (Critical/High/
Medium/Low/Informational).

## Baseline repository files (100% coverage)

| File | Lines | Reviewed | Finding(s) / issue | Severity / disposition |
|---|---:|---|---|---|
| `api/search.js` | 252 | Line-by-line + tests | F-01 `cleanUrl` accepts any scheme and returns raw invalid input; `posterUrl` accepts any `http*` URL. F-04 wildcard `ACAO: *`, no origin policy, no rate limit, unknown/duplicate params accepted, request modes not validated. F-05 error `detail` leaks upstream error text; no upstream timeout/size cap; upstream fields not type/range validated; no security headers. F-07 overlong q silently sliced, CRLF/control chars accepted. GraphQL country interpolation and `variables.q` verified safe (allowlisted country, parameterized search). | H/M fixed |
| `src/App.tsx` | 986 | Line-by-line + DOM tests | F-02 `load<T>` casts `JSON.parse` without validation → watchlist crash (`watchlist.map is not a function`), stored URLs, `__proto__` country crash via offers lookup. F-01 raw `href={href}`, `src={t.posterUrl!}`; only `rel="noreferrer"`; no `referrerPolicy`. F-07 no `maxLength`/clamping on search/service/country filters. F-06 dependency on external Google Fonts in `index.html` (not this file). `pickSuggestion`/`choose` state transitions reviewed; trailer URL uses `encodeURIComponent` (safe). | H/M fixed |
| `src/live.ts` | 123 | Line-by-line + tests | F-08 raw `VITE_API_BASE` interpolated into fetch URL; response cast to `LiveResult[]`/`Suggestion[]` without runtime validation; no response size cap. `rankSuggestions` pure string logic, no ReDoS. | M/L fixed |
| `src/catalog.ts` | 119 | Line-by-line + tests | F-03 `loadScript` creates executable `<script>` elements, trusts `window.__CATALOG_MANIFEST.parts` unbounded, `atob`/gunzip/JSON without integrity or schema validation, decompression unbounded. F-02 `loading` availability? `availabilityFor` uses `title.offers[country]` (inherited access), crashes for `__proto__`. `searchCatalog` normalizes unbounded query (linear regex, no user-built regex; no classic ReDoS). | H/M fixed |
| `src/services.ts` | 119 | Line-by-line + tests | F-02 defense: `serviceForProvider` called `provider.providerName.toLowerCase()` on potentially non-string upstream/local state → TypeError; hardened with defensive coercion. Service `homeUrl`s all HTTPS (verified); matching patterns no regex. | L fixed (defense) |
| `src/countries.ts` | 210 | Line-by-line + tests | F-09 `detectCountry` reads timezone + `navigator.language` locally (no network); privacy note only, no vulnerability. `flagEmoji` regex `/^[A-Z]{2}$/` safe. Country list matches API COUNTRIES set (tested). | I documented |
| `src/types.ts` | 42 | Line-by-line | Type-only definitions; no runtime behavior. | Clean |
| `src/main.tsx` | 10 | Line-by-line | React root creation; no sinks. | Clean |
| `src/styles.css` | 1708 | Full scan + targeted search | No `url()`, `@import`, `expression()`, `behavior`, `javascript:` or `data:`; only visual CSS. Inline style attributes in TSX are the reason for `style-src 'unsafe-inline'` (documented residual). | Clean |
| `scripts/fetch-catalog.mjs` | 228 | Line-by-line + tests | F-03 non-atomic `rmSync(OUT_DIR)` before write (partial failure corrupts snapshot); no timeout/response cap on upstream; unvalidated `popularCount`; no validation of titles/URLs; `cleanUrl` returns raw/schemes; `gql` retry/JSON handling gaps. F-12/F-11 existing data included 94 `http:` links and 1 `intranet.justwatch.com` link. | H/M fixed |
| `index.html` | 27 | Line-by-line + config tests | F-06 no CSP/meta referrer; Google Fonts CSS (third-party request, no SRI). | M fixed |
| `vercel.json` | 1 | Line-by-line + config tests | F-06 no security headers (CSP, XFO, nosniff, Referrer-Policy, Permissions-Policy, COOP, HSTS), no function `maxDuration`. | M fixed |
| `vite.config.ts` | 7 | Line-by-line | React plugin, `base: './'`; no secrets, no source maps enabled, no custom plugins. | Clean |
| `tsconfig.json` | 22 | Line-by-line | Strict TS; updated `include` with `shared`; no security issue. | Clean |
| `package.json` | 23 | Line-by-line + audit | No lifecycle scripts; caret ranges resolved by lockfile. Hardened: added test/verify/attack scripts and pinned dev tooling. | I hardened |
| `package-lock.json` | 1838 | Automated + metadata review | `lockfileVersion` 3, integrity hashes present; `npm audit` 0 and OSV 0 at baseline. | Clean |
| `.gitignore` | 3 | Line-by-line | Ignores `node_modules`, `dist`, `.env`; added `*.tsbuildinfo`. | Clean |
| `README.md` | 108 | Line-by-line | Docs only; outdated catalog format/security guidance updated. | Clean |
| `LICENSE` | 21 | Line-by-line | MIT license text. | Clean |
| `public/catalog/manifest.js` | 1 | Generated data review | F-03 executable script chunk assigning `window.__CATALOG_MANIFEST`; replaced by `manifest.json`. | H fixed |
| `public/catalog/part-0.js` … `part-7.js` | 1 each (8 files, 720,608 B) | Decoded and audited (~1,651 titles, 207 providers, 30,461 offer URLs) | F-03 executable JS chunks; F-11 94 `http:` URLs (upgraded to https), 1 `intranet.justwatch.com` URL (dropped), 172 unique hosts reviewed; replaced by `catalog.bin` + `manifest.json`. | H fixed |

Total baseline files: 28 (counting 8 part files, verified with
`git ls-tree -r --name-only 9b17a1a`). 100% reviewed. No baseline file is
omitted.

## Legacy `gh-pages` branch (unique files; dual-deployment review)

The `gh-pages` branch (`79be548`) is an older deployed artifact with unique
files not in `main`. Audited separately:

| File | Review result |
|---|---|
| `.env.example` | Placeholder `VITE_TMDB_API_KEY=your_tmdb_api_key_here` only; no real secret. Note `VITE_*` is bundled publicly by design. Removed later from main history. |
| `src/tmdb.ts` (legacy) | Reads `import.meta.env.VITE_TMDB_API_KEY`, passes `api_key` in query string to TMDB; if a real key had been embedded it would be public in the bundle (inherent Vite behavior). No key present; file removed in commit `99158ea`. No URL validation on TMDB ids was present in this dead prototype. |
| `app-data.js`, `assets/index-ByvlVkko.js`, `app.css`, `src/demo.ts` | Static data/bundle; gitleaks 0 secrets; no `sk-`/token findings (generic `dangerouslySetInnerHTML` hits are React DOM internals). |
| `catalog/manifest.js`, `catalog/part-*.js` | Same old executable chunk design as main baseline (F-03); served live by Pages during audit (verified 200) until redeploy. |
| `index.html` | Pre-fix built page; no CSP meta, no security headers on Pages. |

Gitleaks history scan (all refs, 71 non-merge commits / 2.51 MB): 0 leaks.

## Added / changed files in hardened tree (all reviewed & tested)

| File | Purpose | Verification |
|---|---|---|
| `shared/security.js` + `.d.ts` | Shared URL/text/id/query/response-cap policy | `security-core.test.ts`, fuzz, harness |
| `shared/link-hosts.js` + `.d.ts` | Pinned 244-host + 79-suffix provider allowlist (derived from snapshot + live samples + services home URLs; excludes `intranet.justwatch.com`) | `security-core`, catalog tests, harness URL classes |
| `shared/catalog-schema.js` + `.d.ts` | Strict manifest/raw snapshot validation, fast canonical URL check, title conversion | `catalog-config-security.test.ts`, harness |
| `api/search.js` | Hardened proxy: CORS allowlist, strict params, rate limit, timeout/size caps, normalization, generic errors, headers | `api-security.test.ts` (24 tests), harness |
| `api/_rate-limit.js` + `.d.ts` | Bounded per-instance fixed-window limiter | API tests, fuzz concurrency, harness chaos |
| `scripts/lib/catalog-format.mjs` | Serialize + atomic swap writer with rollback | catalog tests, harness `W5-CH-13` |
| `scripts/fetch-catalog.mjs` | Validated, bounded, atomic snapshot fetcher | invalid-argv tests, harness `W1-SC-08` |
| `scripts/verify-catalog.mjs` | Offline SHA/pin/schema verifier | test + CI + harness `W1-SC-01` |
| `src/security.ts` | localStorage/live/title validators & state loaders | `client-security.test.tsx`, fuzz/stateful |
| `src/live.ts` | Validated API base, response envelope/field parsing, size cap | client tests, harness |
| `src/catalog.ts` | Data-only fetch, compiled pin + SHA-256, bounded streaming decompress, schema validation, single-flight cache, own-property availability | catalog/client tests, harness, concurrency test |
| `src/App.tsx` | Uses validated loaders, safe render sanitizers, input caps, safe link rel/referrer | client DOM tests, mutation M7 |
| `src/services.ts` | Defensive provider-name handling | client tests |
| `src/catalogMeta.generated.json`, `public/catalog/{catalog.bin,manifest.json}` | Integrity-pinned snapshot (SHA `37ad562c…`, 539,598 B, 1,651 titles/207 providers; 30,460 URLs kept, 94 upgraded, 1 intranet dropped) | `npm run verify:catalog`, tests |
| `index.html`, `vercel.json` | CSP meta + headers, removed Google Fonts | config tests, harness config class |
| `.github/workflows/security.yml` | SHA-pinned CI: build/tests/audit/catalog verify, Semgrep, gitleaks | config test, harness `W1-SC-10` |
| `security/semgrep/rules.yml` | 7 custom regression rules | Semgrep validate + scan |
| `security/tests/*` (6 files), `security/harness/*`, `security/attack-harness.mts`, `vitest.config.ts` | Permanent suite, attack harness, fuzzers | 117 tests / 10,761 harness payloads |
| `security/reports/*` | Machine-generated evidence | Regenerated by `npm run security:attack` |
| `docs/*`, `SECURITY.md`, `README.md` | Binaries/docs deliverables | n/a |

No file in the hardened tree is unreviewed. Generated evidence JSON and the
binary snapshot are covered by automated verification rather than line-by-line
reading; that is stated explicitly, not counted as manual review.

## Round 2–6 added/changed files (all reviewed through security + correctness + performance lenses)

| File | Purpose | Verification |
|---|---|---|
| `src/countries.ts` (TZ map), `src/security.ts` (health tracking/saveStored), `src/App.tsx` (loading/source/race/focus) | R2-BUG-01..06 + R2-A11Y-01 fixes | `robustness.test.tsx` (8 tests), state-matrix, mutations APP-03..06 |
| `src/catalog.ts` (`__resetCatalogCacheForTests`) | Test isolation hook only | catalog tests, state-matrix |
| `security/tests/robustness.test.tsx`, `differential.test.ts`, `state-matrix.test.tsx` | Round 2–4 regression, 4-way differential, state×event model/integration | 10 test files, see test-results.json |
| `security/mutation/catalog.mjs`, `security/mutation/run.mjs` | 40-fault mutation suite + 10-fault meta-audit runner | `mutation-results.json` 40/40, `meta-audit-results.json` 10/10 |
| `security/harness/run-attacks.ts`, `security/harness/fuzz.ts` | Attack harness (reused; unchanged ABI) | attack-results.json 3 clean passes |
| `security/grammar-fuzz.mts`, `security/soak.mts`, `security/load/k6-proxy.js` | 79-family JustWatch grammar/schema fuzzer; accelerated soak/load; k6 external script (not executed) | grammar-fuzz-results.json 79/0; soak-summary.json; k6 skipped reason in SOAK_AND_LOAD.md |
| `scripts/audit-regime.mjs`, `scripts/audit.mjs`, `scripts/metrics.mjs`, `scripts/check-bundle-budget.mjs`, `scripts/verify-deploy.mjs`, `scripts/quarterly-dryrun.mjs` | One-command regime/audit, metrics, bundle budget, deploy verification, quarterly dry-run | executed; metrics.json, deploy-verification.json, quarterly-dryrun.json |
| `.github/workflows/security.yml` (updated), `.github/workflows/nightly.yml` | Mutation/meta/bundle gates; nightly attack/grammar/soak/metrics/artifact | config test (all actions SHA-pinned, schedule present); not yet run on GitHub |
| `api/_rate-limit.d.ts`, `shared/security.d.ts`, `shared/link-hosts.d.ts`, `shared/catalog-schema.d.ts` | Type declarations for shared JS/rate-limit modules | TypeScript strict build (`tsc -b`) |
| `security/risk-register.json`, `docs/*` (Round 2–6 docs) | Living register, audits, runbooks, handoff, ASVS, metrics, calendar, dry-run | docs-as-code audit + dry-run |
| `security/reports/*.json` (new) | metrics, grammar-fuzz, soak-summary, deploy-verification, live-differential-probe, mutation, meta-audit, quarterly-dryrun, test-results | generated evidence, not hand-edited |
