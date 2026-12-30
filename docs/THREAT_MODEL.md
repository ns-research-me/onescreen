# STRIDE Threat Model — OneScreen

Version: 1.1 (Round 1 baseline; Round 2–6 additions mapped in
`ROUND2_BUG_AUDIT.md` and `MUTATION_AND_META_AUDIT.md`). Review cadence:
quarterly (see `GAME_DAY_CALENDAR.md`); update this version each round and on
any new provider/data source/state/deployment change.

## Scope and assets

In scope: `api/search.js` (Vercel proxy), React frontend (`src/*`),
catalog build pipeline (`scripts/*`, `public/catalog/*`), `localStorage`
state, and deployment/hosting config (`vercel.json`, `index.html`,
`vite.config.ts`, `.github/workflows/*`, GitHub Pages copy).

Assets: users' availability/watchlist data and local preferences, integrity
of displayed streaming deep links/posters, upstream JustWatch quota/function
availability, integrity of the static build and catalog snapshot, and user
privacy (no unnecessary third-party requests or fingerprint leakage).

Actors: anonymous internet caller, malicious website abusing CORS, user with a
poisoned `localStorage` (shared device/XSS elsewhere), script-kiddie payload
spammer, compromised/MITM'd upstream API, supply-chain attacker (dependency,
CI action, catalog snapshot), privacy observer, DOM mutation specialist.

Trust boundaries:

1. Browser ↔ Vercel serverless proxy (`/api/search`).
2. Proxy ↔ JustWatch GraphQL (`https://apis.justwatch.com/graphql`).
3. Static site/catalog snapshot ↔ client loader/UI.
4. `localStorage`/URL inputs ↔ application state.
5. Build/CI/supply chain ↔ deployed artifacts.
6. Vercel vs GitHub Pages hosting edge.

Test references are executable:
- `api-security.test.ts`, `client-security.test.tsx`, `security-core.test.ts`,
  `catalog-config-security.test.ts`, `fuzz-stateful.test.ts`,
  `attack-suite.test.ts` under `security/tests/`.
- Harness case IDs (`W1-*`, `W2-*`, `W4-P*`, `W5-CH-*`) run in
  `security/attack-harness.mts` and `attack-suite.test.ts`.

## STRIDE matrix

### A. Vercel API proxy (`api/search.js`, `api/_rate-limit.js`)

| Threat | Description | Executable test mapping |
|---|---|---|
| **S**poofing | Attacker origin impersonates an allowed site to consume the proxy; spoofed IP/host/origin headers bypass CORS or rate limits. | `api-security.test.ts` (CORS origin suite; `honours ALLOWED_ORIGINS...`; `rejects disallowed origins`), harness `W1-SSRF-O1..5`, `W2-SSRF-01..04`, `W1-DOS-B3` |
| **T**ampering | Caller manipulates query params (`q`, `country`, duplicated/unknown params, CRLF, absolute request target) or upstream data to alter the GraphQL query, cache key, or normalized output. | `api-security.test.ts` (`strictly validates query parameters`; `sanitizes every offer URL`; `pins posters`; `normalizes hostile...`), harness `W1-INJ-Q1..8`, `W1-INJ-C1..6`, `W1-SSRF-D1..5`, `W2-INJ-Q1..5`, `W1-TB-*` |
| **R**epudiation | No trace for upstream failures; errors leak input/upstream details or cannot be correlated. | `api-security.test.ts` (`returns generic 502 ... without leaking details`), harness `W1-EXF-E1..5`, `W2-EXF-01`: generic error + server-only logged `requestId`/code (no user input or detail logged) |
| **I**nformation disclosure | Upstream error bodies, headers, stack traces or `detail` leak env/upstream internals; wildcard CORS exposes responses to any website; `q` echoed unescaped in HTML. | `api-security.test.ts` (`never emits a wildcard ACAO`; `returns generic 502...`; `rejects oversized...`), harness `W1-EXF-E1..5`, `W1-EXF-C1..4`, `W1-EXF-V1..3`, `W4-P3-A2` |
| **D**enial of service | Proxy flooding, overlong/control queries, hung/oversized upstream, cache-busting params, memory growth of limiter buckets. | `api-security.test.ts` (`limits each client ip...`; `createRateLimiter is bounded`; `times out hung upstream requests`; `rejects oversized upstream bodies`), harness `W1-DOS-Q1..4`, `C1..6`, `B1..B3`, `T1`, `U1`, `W4-P2-A1..A3`, `W5-CH-01` |
| **E**levation of privilege | SSRF via arbitrary target parameter or q-as-URL; method override; CORS-credentialed access (none granted); unauthorized origin gets response. | `api-security.test.ts` (CORS/method/unknown-param tests), harness `W1-SSRF-P1..8`, `Q1..5`, `M1..6`, `W2-SSRF-02`, `04`, `W1-CFG-09`, `10` |

### B. React frontend (`src/App.tsx`, `src/live.ts`, `src/security.ts`)

| Threat | Description | Executable test mapping |
|---|---|---|
| **S**poofing | Malicious live API response or misconfigured `VITE_API_BASE` makes the UI trust a lookalike backend or upstream-shaped data. | `client-security.test.tsx` (`liveSearch/livePopular/liveSuggest...`; `parseLivePayload enforces the envelope`), `security-core.test.ts` (`resolveApiBase only accepts HTTPS origins`), harness `W1-EXF-V1`, `W2-CFG-*` |
| **T**ampering | Upstream fields (title, provider, rating, year, poster, offer URL) or stored state inject markup, break types, exceed caps, or alter links. | `client-security.test.tsx` (`renders hostile live + poisoned localStorage data...`; `does not crash on structurally malformed live results`), harness `W1-TB-U1..8`, `P1..5`, `F1..10`, `W1-INJ-X1..8`, `W2-TB-1..4`, `W4-P6-A1..6` |
| **R**epudiation | UI silently falls back to catalog without telling the user when live search fails; no visible source indicator. | `client-security.test.tsx` (catalog fallback notice rendered; malformed live results test), baseline live UI has `dataSource === 'catalog'` notice; harness `W5-CH-03`, `04`, `05` |
| **I**nformation disclosure | Third-party Google Fonts/external images leak IP/referrer; country/timezone fingerprinting sends more than a country code; unsanitized offer URLs send data to attacker hosts. | `catalog-config-security.test.ts` (`index.html ... no third-party fonts`), harness `W1-EXF-P1..5`, `U1..4`, `W1-EXF-V1`, `W4-P5-A1..A3` |
| **D**enial of service | Huge search/filter inputs freeze client search; hostile response crashes React; corrupted state crashes render. | `client-security.test.tsx` (`bounds search, service-filter and country-filter inputs`), `fuzz-stateful.test.ts` (seeded API/stateful/title fuzz), harness `W1-DOS-S1`, `W1-DOS-L1`, `W4-P6-A1..6`, `W5-CH-08` |
| **E**levation of privilege | `javascript:`/`data:`/open-redirect offers or posters escape the app origin; DOM mutation payloads become executable markup. | Baseline probe shows React-19 blocked `javascript:` marker + evil poster; fixed: `client-security.test.tsx` (`renders hostile live ... safe links only`), `security-core.test.ts` URL policy, harness `W1-RED-*` (42), `W2-RED-1..8`, `W4-P6-A1..6` |

### C. Catalog build pipeline (`scripts/fetch-catalog.mjs`, `scripts/lib/catalog-format.mjs`, `public/catalog/*`, `src/catalog.ts`)

| Threat | Description | Executable test mapping |
|---|---|---|
| **S**poofing | Tampered/partial deployment serves a fake `catalog.bin`/`manifest.json`; build runs with bad argv causing unintended data set. | `catalog-config-security.test.ts` (`rejects manifest tampering...`; `rejects corrupted / truncated / unavailable blobs`; `rejects invalid popularCount arguments`), harness `W1-INT-C1..6`, `W1-SC-01..04`, `08`, `W2-SC-01..04`, `W4-P4-A1..A3` |
| **T**ampering | Snapshot bytes altered in transit/at rest; executable JS chunks execute attacker code; URLs/HTML in snapshot not validated. | `catalog-config-security.test.ts` (all loader tests; `every snapshot offer URL...`; schema tests), harness `W1-INT-C*`, `S1..4`, `W1-SC-*`, `W2-INT-03/04`, `W5-CH-09/10/13/15` |
| **R**epudiation | Build failure mid-run leaves partial snapshot or silently overwrites previous good snapshot; no offline integrity proof. | `catalog-config-security.test.ts` (`writes atomically and preserves the previous snapshot...`), harness `W5-CH-13`, `W1-SC-08`; `npm run verify:catalog` + `W1-SC-01/02` |
| **I**nformation disclosure | Upstream internal URLs leak into snapshot (baseline: `intranet.justwatch.com` link) or build logs leak secrets. | Baseline data audit + fix migration (1 URL dropped, 94 http upgraded); harness `W1-SC-02`, `W1-SC-11`, `W1-EXF-V1/V2`; gitleaks scan |
| **D**enial of service | Gzip decompression bomb, oversized manifest, >5000 titles, oversized upstream body, hung fetch, non-atomic write corrupting catalog. | `catalog-config-security.test.ts` (`decodeCatalogGzip fails gracefully...`), harness `W1-DOS-G1/G2`, `W2-DOS-02`, `W5-CH-09/10/15`, `W2-SC-02` |
| **E**levation of privilege | Snapshot data executed as JavaScript in page origin (baseline `loadScript` + `part-*.js`); schema allows `__proto__`/malicious URLs. | Baseline `public/catalog/part-0.js` + `loadScript` removed; `catalog-config-security.test.ts` (`old executable part-*.js chunks are gone`; `source has no raw HTML sinks or dynamic script loaders`), harness `W1-INT-X1`, `W1-SC-05/06`, `W2-SC-03/04`, `W4-P4-A3` |

### D. localStorage state (`onescreen.services`, `onescreen.watchlist.v2`, `onescreen.country`)

| Threat | Description | Executable test mapping |
|---|---|---|
| **S**poofing | Another same-origin script/extension writes counterfeit state; loaders must not trust it. | `client-security.test.tsx` (`loadWatchlist survives corrupt JSON...`; `sanitizeTitle rebuilds only known fields...`), harness `W1-INT-L1..5`, `LS1..4`, `LC1..5`, `W2-INT-01/02` |
| **T**ampering | Poisoned watchlist/title offers with `javascript:` URLs, hostile posters, wrong types, arbitrary ids/keys. | `client-security.test.tsx` (sanitation + React render tests), harness `W2-INT-01/02`, `W4-P1-A3`, `W1-INT-L2/L3` |
| **R**epudiation | No versioning/deduping of stored state; stale poisoned entries cause silent misbehavior. | `client-security.test.tsx` (`caps at 200, drops invalid items and dedupes`; `loadServices` preserves explicit empty; corrupt JSON tests), harness `W1-INT-L4`, `W1-INT-LS1..4` |
| **I**nformation disclosure | User data cached beyond need, exposed to same-origin scripts; secrets stored. | `client-security.test.tsx` + harness `W4-P5-A2`: storage keys are exactly three preference keys, no secrets/passwords; `SECURITY.md` residual risk |
| **D**enial of service | Non-array watchlist crashes render (baseline: `watchlist.map is not a function`); `__proto__` country crashes offer lookup (baseline: `offers.filter is not a function`); multi-MB storage value. | Baseline probe log (`baseline-react-probe.log`); fixed tests `client-security.test.tsx` (`does not crash when every localStorage key holds corrupt JSON`), `fuzz-stateful.test.ts` (400×20 stateful sequences), harness `W1-DOS-L1`, `W5-CH-07/08/11` |
| **E**levation of privilege | Prototype pollution via `__proto__`/`constructor` keys in offers or ids; inherited-property offer lookup. | `client-security.test.tsx` (`does not pollute Object.prototype via __proto__ keys`; `sanitizeTitle...`), `catalog-config-security.test.ts` (`availability never reads inherited keys`), harness `W1-INT-L2`, `S1`, `W2-INT-02`, fuzz structured titles |

### E. Deployment / hosting config (`vercel.json`, `index.html`, `vite.config.ts`, `.github/workflows/*`, Pages copy)

| Threat | Description | Executable test mapping |
|---|---|---|
| **S**poofing | Unpinned CI actions/dependencies run attacker code; Pages copy uses stale/mismatched security headers. | `catalog-config-security.test.ts` (`CI workflow pins every action...`; `package.json ... lockfile`), harness `W1-SC-07`, `10`, `11`, `W4-P4-A1..A3`; baseline gh-pages branch audit in `GIT_HISTORY_SECRET_SCAN.md` |
| **T**ampering | Missing CSP/headers allow injected content; mutable action tags; `.env` or build script exposure; source maps enabled. | `catalog-config-security.test.ts` (vercel CSP/headers tests; index CSP; no raw sinks; package hooks), harness `W1-CFG-01..10`, `W1-SC-05/06/09`, `W2-SC-04`, `W2-CFG-1..5` |
| **R**epudiation | No CI security jobs or reproducible verification; live deploy drift undetected. | `.github/workflows/security.yml` + test above; `docs/LIVE_VALIDATION.md`; harness `W1-SC-01`, `10` |
| **I**nformation disclosure | `VITE_*` exposure, third-party font/CDN requests, insecure CORS on root/API, upstream headers. | `security-core.test.ts` (`resolveApiBase...`), `catalog-config-security.test.ts` (index no fonts; CSP connect/img), harness `W1-EXF-V1..3`, `W4-P5-A1..A3`, `W1-CFG-01..10` |
| **D**enial of service | Function has no duration cap; cache poisoning via unknown params; missing rate limit; clickjacking/iframe abuse. | `catalog-config-security.test.ts` (`vercel.json ... maxDuration`), `api-security.test.ts` (rate limit/params), harness `W1-DOS-B1..B3`, `W1-CFG-03..08`, `10` |
| **E**levation of privilege | Wildcard CORS lets arbitrary sites use proxy; misconfigured `ALLOWED_ORIGINS` (HTTP, path, garbage) grants access; Pages origin suffix spoofing. | `api-security.test.ts` (CORS env tests), harness `W1-SSRF-O1..5`, `W1-CFG-09`, `W2-CFG-1..5`, `W2-SSRF-01`, `W1-EXF-C1..4` |

All 30 STRIDE cells map to at least one executable test; 27 are exercised by
the permanent Vitest suite and all 30 by either that suite or the harness
(which the suite runs for three passes). Live-only checks are documented in
`LIVE_VALIDATION.md`.
