# Findings, Fixes, Defense Layers, Mutation & Benchmark Evidence

Baseline: `9b17a1aa8d47a0df25d8c4370690d90d87b8cef0`.
Evidence sources: `security/reports/baseline-api-probe.json`,
`security/reports/baseline-react-evidence.md`, `security/reports/attack-results.json`,
`security/reports/mutation-results.json`, benchmark logs captured during the
engagement.

## Findings table

| ID | Severity | Finding | Baseline evidence | Root-cause fix | Regression tests | Mutation check |
|---|---|---|---|---|---|---|
| **F-01** | High | Unsafe external URL/deep-link policy: API accepted any scheme (`javascript:`, `data:`, `vbscript:`, `http:`), returned raw strings on URL parse failure, allowed arbitrary poster `http*` hosts; snapshot/localStorage URLs unvalidated; UI rendered raw `href`/`src` with only `rel="noreferrer"`. React 19 rewrites `javascript:` hrefs to a `javascript:throw new Error('React has blocked…')` marker (click-time error, not direct payload execution), while `data:`/`http:`/evil-host links and poster beacons still render. | API probe: JS deep link + evil poster survived (`javascript:alert(document.domain)` and `https://evil.example/poster.png`). React probe: evil poster rendered; anchor href was `javascript:throw new Error('React has blocked a javascript: URL as a security precaution.')`, evil HTTPS + `http://` links rendered. Catalog: 94 `http:` links + `intranet.justwatch.com` link. | Shared `sanitizeProviderUrl`/`sanitizePosterUrl` (HTTPS-only, http upgrade at ingestion, no creds/non-default port, 244-host/79-suffix allowlist, tracking strip, 2048 cap); enforced at API, catalog build/loader, localStorage/live parsing, and again at render; canonical poster id URL; anchors `noopener noreferrer nofollow` + `referrerPolicy=no-referrer`; CSP `img-src`/`connect-src`; `VITE_API_BASE` origin validation. | `security-core.test.ts` URL sections + fast-check; `api-security.test.ts` offer/poster tests; `client-security.test.tsx` hostile live/localStorage render; harness W1-RED (42), W2-RED, W1/W2-TB, W1/W2-EXF; 117-test suite. | **M1** (`sanitizeProviderUrl` passthrough): 26 tests fail. |
| **F-02** | High | Unvalidated `localStorage` state + inherited-property offers lookup: `load<T>` cast `JSON.parse`; poisoned non-array watchlist crashes render; `__proto__`/`constructor` offers keys and ids; stored `javascript:` URLs/posters; wrong-typed rating/year; unbounded lists; `offers[country]` reads inherited properties (`__proto__` country → `offers.filter is not a function`); `serviceForProvider` assumed string. | React probe: non-array watchlist → `watchlist.map is not a function`; stored `__proto__` country + opening stored title → uncaught `TypeError: offers.filter is not a function`; baseline input maxLength `-1`. | `src/security.ts` typed loaders: raw-size cap (512 KB), try/catch parse, top-level shape, known service IDs, supported country, `sanitizeTitle` rebuild (allowed fields/types, reserved-id rejection, country-key regex + support check, own-property-safe maps, 200 item/12 offer caps, URL/poster sanitization, dedupe); `availabilityFor` own-property + `Array.isArray`; App uses validated loaders, sanitizes before save, caps list; defensive `serviceForProvider`. | `client-security.test.tsx` state validator + React tests (12); `fuzz-stateful.test.ts` 800 structured titles + fast-check `sanitizeTitle` + 400×20 stateful sequences; harness W1-INT-L/LS/LC, W2-INT-01/02, W5-CH-07/08/11. | **M4** (`loadWatchlist` raw parse): 3 tests fail. |
| **F-03** | High | Catalog supply chain: snapshot shipped as eight executable JS chunks loaded via dynamic `createElement('script')`; `window.__CATALOG_MANIFEST/PARTS` trusted; no integrity, no schema validation, unbounded gzip output, no build atomicity (rmSync before writing), upstream reads unbounded/no timeout, unvalidated argv; any tamper of a part file gave origin-level script execution. | Source review (`loadScript`, `window.__CATALOG_PARTS`), `public/catalog/part-*.js` present, dynamic script loading live on Pages (200). | Replaced JS chunks with data-only `catalog.bin` + `manifest.json` + compiled pin `src/catalogMeta.generated.json`. Loader fetches manifest (≤4 KB), requires exact match to compiled pin, fetches blob (≤2 MB), verifies SHA-256, streams gzip with 8 MB cap + fatal UTF-8 + JSON parse, strict schema validation (canonical HTTPS allowlisted URLs, no `__proto__` keys, caps, duplicate check), single-flight with retry; build script validates argv, timeout (30 s), 2 MB response cap, shared sanitization, retries, atomic swap with rollback; `verify-catalog.mjs` in CI. | `catalog-config-security.test.ts` (20 tests: integrity, tamper, corrupt gzip/UTF-8/JSON, bomb, schema, atomic writer, config/CI); harness W1-SC-01..11, W1-INT-C/S/X, W2-SC, W4-P4, W5-CH-09/10/13/14/15. | **M5** (skip digest check): 1 test fails. |
| **F-04** | Medium-High | Open CORS + unthrottled proxy: `Access-Control-Allow-Origin: *` on all methods/preflight; any site could call proxy; no rate limit; unknown/duplicate params accepted (cache-busting), no mode/flag validation, OPTIONS unconditionally 204. | API probe: evil Origin → 200 + `ACAO: *`; POST 405 with `ACAO: *`; live Vercel confirmed `ACAO: *` on GET/POST/OPTIONS; wildcard root too (platform). | Origin policy: no wildcard; same-origin (exact `scheme://host`), default Pages origin, optional exact HTTPS `ALLOWED_ORIGINS`; disallowed → 403 before work; `Vary: Origin`; scoped preflight; per-IP bounded fixed-window limiter (60/60 s, 5000 keys, `Retry-After`, `X-RateLimit-*`); strict parameter allowlist/no duplicates/mode validation; canonical cache only after validation. | `api-security.test.ts` CORS/validation/rate-limit tests (24 total); `fuzz-stateful.test.ts` concurrency (65 concurrent → 60/5; 100 parallel mixed); harness W1-SSRF-O/D/M, W1-EXF-C, W1-DOS-B, W2-SSRF, W2-CFG, W4-P2, W1-CFG-09. | **M2** (`ACAO: *`): 4 tests fail. |
| **F-05** | Medium-High | Upstream failure leaks + DoS/typing gaps: error response included `detail: String(err.message)` (could expose upstream GraphQL errors); no timeout → hung function; unbounded `res.json()`; malformed shape 502 with detail; no field validation/caps. | API probe: `detail: "SECRET_UPSTREAM_DETAIL_42"` leaked. Live API showed missing headers/no timeout config. | 8 s `AbortSignal.timeout` (env-bounded, overridden to 10 s maxDuration + buffer), streamed 2 MB reader cap, generic 502/504 `{error, requestId}` with `no-store`, server-only code log (no message/q), typed normalization with caps/drop, error bodies/headers never forwarded. | `api-security.test.ts` normalization/error/timeout tests; harness W1-EXF-E, W1-EXF-V3, W1-DOS-T1/U1, W2-EXF-01, W4-P3-A2/A3, W5-CH-01/03/06/16. | **M3** (restore `detail`): 2 tests fail. |
| **F-06** | Medium | Missing security headers/CSP + third-party font supply chain/privacy: Vercel config had none; Pages HTML no CSP; Google Fonts CSS external request leaks IP/referrer and adds third-party dependency. | Live probe: Vercel root/API no CSP/XFO/nosniff/Referrer/Permissions; Pages no CSP; `index.html` Google Fonts links. | `vercel.json` global headers (CSP with `default-src 'self'`, `script-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`, `frame-src 'none'`, `frame-ancestors 'none'`, pinned `img-src`, limited `connect-src`, `style-src` only `'unsafe-inline'` for React styles; `X-Frame-Options: DENY`, nosniff, Referrer-Policy, Permissions-Policy, COOP, HSTS; immutable asset cache; function `maxDuration` 10); handler headers; matching CSP + referrer meta in `index.html` for Pages; removed Google Fonts (system fallbacks already in CSS); no inline/eval scripts. | `catalog-config-security.test.ts` config tests; harness W1-CFG-01..10, W1-SC-06/09, W2-SC-04, W2-CFG, W4-P5-A1. | **M6** (remove CSP header): 1 test fails. |
| **F-07** | Low-Medium | Weak client/input bounds: no `maxLength` on search/service/country filters; API silently truncated q >100 and accepted CRLF/control chars; client normalize on arbitrary query; no ReDoS (regexes linear/fixed) but unbounded input/freeze surface. | React probe: input maxLength `-1`; API probe: 5,000-char q → 200 with 100-char truncation; live CRLF q → 200. | `clampQueryInput` (strip controls, 100 chars) in all inputs + `maxLength` attrs; API rejects blank/>100/controls; `searchCatalog` clamps query & limit; filter maxLength 60; state updates cap. | `client-security.test.tsx` input bounds test; `security-core` query tests; `fuzz-stateful` 800 text + 500 API fuzz; harness W1-DOS-Q/C/S, W2-INJ-Q, W2-DOS-01, W4-P2-A3. | **M7** (`maxLength` 100→1000): 1 test fails. |
| **F-08** | Medium/Low | Unvalidated `VITE_API_BASE` + live API payload trust: env string interpolated directly into fetch; response cast to TS types; malformed upstream fields (rating string → `.toFixed` crash, provider non-string → `.toLowerCase` crash, hostile poster/URL) could break UI. | Source review `src/live.ts` (cast, raw env). | `resolveApiBase` (HTTPS origin only; HTTP localhost only in dev; rejects creds/path/query/hash; fallback same-origin); `parseLivePayload`/`parseSuggestPayload` envelope + per-field sanitization + caps (60/8/24) + 1 MB response cap; `toTitle` sanitized; render re-sanitization; defensive `serviceForProvider`. | `security-core` `resolveApiBase` tests; `client-security.test.tsx` live response validation + malformed live render tests; harness W1-EXF-V1, W2-CFG, W4-P3-A1. | Covered by M1/M4 mutation detection and client tests. |
| **F-09** | Low/I | Privacy: Google Fonts third-party requests; country detection fingerprinting via timezone/language; poster loads hit `images.justwatch.com` directly. | index.html preconnect/fonts; `countries.ts` detectCountry. | Removed Google Fonts/CDN links; referrer metadata + `referrerPolicy=no-referrer` on images/anchors; country detection stays local, sends only validated country code; external origins enumerated in CSP; documented residual IP leak to JustWatch image CDN. | Config tests no third-party fonts; harness W4-P5-A1/A2/A3, W1-EXF-V1/V2. | n/a (tested) |
| **F-10** | Low/Medium | Supply-chain/CI maturity: no security CI, no automated catalog verify, no custom SAST rules, no test suite; semgrep community rules missed app-specific sinks. | Baseline had no `.github/workflows`, no test script; Semgrep 0 findings (no custom rules). | SHA-pinned GitHub Actions workflow (read-only perms, no `pull_request_target`), `npm ci`, `verify:catalog`, build, `test:security`, `npm audit --audit-level=high`, Semgrep pinned 1.190.0 with community+custom rules, gitleaks 8.30.1 with SHA-256-verified Linux binary/full history. 7 custom Semgrep rules. Lockfile integrity test; no lifecycle hooks. | `catalog-config-security.test.ts` CI/package tests; harness W1-SC-05..11, W4-P4; mutation checks. | n/a (CI config tested) |
| **F-11** | I/Low | Upstream snapshot data hygiene: 94 legacy `http:` deep links; 1 internal `intranet.justwatch.com` dashboard URL labeled "Disney Plus" in catalog. | Decoded snapshot audit (30,461 URLs, 172 hosts). | Migration via shared sanitizer: 94 upgraded to https, 1 dropped (badge falls back to service home), 30,460 kept; `intranet.justwatch.com` explicitly denied; host list reviewed/documented; 30,460 URLs revalidated idempotent. | `catalog-config-security.test.ts` snapshot hygiene test; harness W1-SC-01/02. | n/a |
| **F-12** | Low/I | Release/deployment drift: live Vercel runs older build (`assets/index-BNBdOnMG.js`, old API cache/error behavior), live Pages serves pre-fix executable `part-*.js`/`manifest.js`; `gh-pages` branch is stale legacy TMDB prototype. No secrets found in legacy branch; `VITE_TMDB_API_KEY` placeholder only. | Live probes (`LIVE_VALIDATION.md`), git history scan. | Source tree fixed; pages meta CSP/CSP config in repo; requires redeploy to take effect. Legacy branch documented as unsupported; no secret remediation needed. | `LIVE_VALIDATION.md`, gitleaks history/worktree scans. | n/a (operational) |

## Defense-in-depth layers per class

| Attack class | Layer 1 (ingestion/boundary) | Layer 2 (processing/state) | Layer 3 (render/egress) | Layer 4 (platform/CI) | Fail-closed default |
|---|---|---|---|---|---|
| Injection / GraphQL | Strict param + q validation; country allowlist before interpolation; variables for q | Normalize strings (strip controls/caps); React text nodes | CSP `script-src 'self'`; nosniff; JSON content type | Semgrep custom no-HTML-sink/eval rules; mutation tests | 400 on invalid q/country/params; no raw HTML sinks |
| URL / deep link / redirect | `sanitizeProviderUrl` at API, build script, catalog loader, live parser, localStorage loader | Host/scheme/creds/port policy in one shared module | Re-sanitize at ProviderRow; fixed YouTube base; CSP `img-src`/`connect-src`; safe rel/referrer | 42+ URL payload tests; mutation M1 | Unknown host → `null` link (home fallback/non-clickable); errors never raw URL |
| Catalog supply chain | Manifest + compiled pin match | SHA-256 + streaming gzip cap + strict schema | Data-only fetch; CSP no inline/eval; React text | Atomic build + offline verify + CI; mutation M5 | Any mismatch/schema error rejects catalog; retry possible; old snapshot preserved on build failure |
| localStorage / integrity | Raw length cap + try/catch parse | Shape validation + `sanitizeTitle` rebuild + reserved keys + caps | Own-property lookup; render sanitizers | Stateful fuzz; mutation M4 | Invalid entries dropped; non-array → `[]`/defaults; no partial poisoned object |
| Proxy abuse / DoS | Origin allowlist + strict params | Rate limiter bounded map; 8 s timeout; 2 MB cap | Generic errors, no-store; cache only validated; `maxDuration` 10 s | Concurrency tests; harness burst/timeouts | 403/400/429/502/504; no upstream call on bad input |
| Headers / privacy / cross-deployment | Vercel headers + handler headers | CSP meta on Pages HTML | Referrer policy + image/API origin restrictions | Config tests + live validation; semgrep/gitleaks CI | Missing route/header fails config tests; invalid `VITE_API_BASE` → same-origin |

## Mutation verification

Each mutation temporarily reintroduced the pre-fix behavior, ran the targeted
test file, and restored the hardened source. All 7 were detected (exit code 1).

| ID | Mutation | Target test | Result |
|---|---|---|---|
| M1-F01 | `sanitizeProviderUrl` returns raw string | `security-core.test.ts` | **DETECTED** — 26 failed / 22 passed |
| M2-F04 | API echoes `Access-Control-Allow-Origin: *` | `api-security.test.ts` | **DETECTED** — 4 failed / 20 passed |
| M3-F05 | API 502 includes `detail: err.message` | `api-security.test.ts` | **DETECTED** — 2 failed / 22 passed |
| M4-F02 | `loadWatchlist` returns raw `JSON.parse` | `client-security.test.tsx` | **DETECTED** — 3 failed / 11 passed |
| M5-F03 | Skip SHA-256 digest comparison in loader | `catalog-config-security.test.ts` | **DETECTED** — 1 failed / 19 passed |
| M6-F06 | Rename CSP header key in `vercel.json` | `catalog-config-security.test.ts` | **DETECTED** — 1 failed / 19 passed |
| M7-F07 | Search input `maxLength` 100 → 1000 | `client-security.test.tsx` | **DETECTED** — 1 failed / 13 passed |

Baseline pre-fix probes (separate from mutations): 9/9 API probes survived
(`baseline-api-probe.json`); React probes demonstrated watchlist crash, evil
poster render, React-19 `javascript:` guard href, poison-country crash
(`baseline-react-evidence.md`).

## Performance benchmark (baseline vs hardened)

Baseline commit `9b17a1a` vs hardened tree; same machine, same Node 26.15.1.
Phase-0 required benchmarks are marked ★.

| Metric | Baseline | Hardened | Delta | Verdict |
|---|---:|---:|---:|---|
| ★ Bundle JS raw | 262,182 B | 279,827 B (built `index-BqyxPsJP.js`) | **+6.73%** | within 10% |
| ★ Bundle JS gzip (gzip -9 measured; Vite report 81.59→87.44 kB) | 81,414 B | 87,286 B | **+7.21%** | within 10% |
| ★ Bundle CSS raw/gzip | 22,414 / 5,160 B | 22,414 / 5,160 B | 0% | unchanged |
| HTML (raw) | 1,413 B | 1,531 B | +8.35% | within 10% |
| ★ Catalog client search (same-process A/B, mean "the" / "interstellar" / "harry potter" / "zzzzzz" / 100-char) | 1.594 / 1.600 / 1.483 / 1.646 / 1.376 ms | 1.622 / 1.634 / 1.494 / 1.651 / 1.383 ms | **+0.3% to +2.1%** | within 10% |
| ★ Proxy end-to-end real upstream search `Interstellar` (direct handler, 3 runs) | 86.3 / 92.5 / 91.4 ms (median 91.4) | 90.2 / 87.6 / 89.6 ms (median 89.6) | **−2.0%** (faster/noise) | within 10% |
| ★ Proxy end-to-end real upstream popular (3 runs) | 249.9 / 104.4 / 97.4 ms (median 104.4) | 320.6 / 104.0 / 101.8 ms (median 104.0) | **−0.4%** (median; first run cold network outlier) | within 10% |
| Proxy handler mock-only microbenchmark (popular/search/suggest) | 0.076 / 0.036 / 0.030 ms | 0.139 / 0.063 / 0.044 ms | +0.02–0.06 ms absolute (relative +49–82%) | negligible vs network; documented |
| Catalog transfer bytes (`public/catalog`) | 720,702 B (8 JS chunks + manifest.js) | 539,824 B (`catalog.bin` + manifest.json) | **−25.1%** | improvement |
| Catalog first-load compute (browser-equivalent: baseline chunks/atob/DecompressionStream/JSON+map vs fixed pinned fetch/SHA/streamed decompress/schema+map) | 43.0 ms | 64.0–64.8 ms | +21 ms (+49%) | **additional security verification cost**; ~0.06 s one-time per session; transfer bytes −25% |
| Catalog raw decode benchmark (baseline Node `zlib.gunzipSync`+JSON.parse only) | 27.7 ms | 64.0 ms (full verified pipeline with SHA + schema + title build) | +36 ms | not apples-to-apples; reported for transparency |

No required Phase-0 benchmark regressed more than 10%. The complete snapshot
verification adds 21 ms of compute once per page session (after the ~25%
smaller snapshot transfer) and is reported as a deliberate security trade-off.
Mock-only handler microbenchmark overhead is absolute 0.02–0.06 ms per request
(rate limiter, header hardening, field validation) and end-to-end latency is
within noise.

## Fix delivery

Fixes are delivered as an atomic commit series referencing finding IDs (see
the final response / `git log`; if the repository is not writable, a
`git-am`-able patch series with binary diffs is produced under
`deliverables/patches/`). Each commit is grouped by finding:

1. `fix(F-01): add shared URL/text sanitizers and pinned provider allowlist`
2. `fix(F-03,F-11,F-12): replace executable catalog chunks with integrity-pinned snapshot`
3. `fix(F-02,F-08): validate localStorage state and live API responses`
4. `fix(F-04,F-05): harden search proxy (CORS allowlist, rate limit, timeouts, validation)`
5. `fix(F-01,F-02,F-06,F-07): render-safe client, CSP and security headers`
6. `test(F-10): add permanent security suite, attack harness and SHA-pinned CI`
7. `docs: add security policy, developer guide, threat model and audit ledgers`
