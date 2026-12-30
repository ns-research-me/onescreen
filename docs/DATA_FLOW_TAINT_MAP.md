# Data-Flow / Taint Map

## Input channels (sources)

| ID | Source | Trust | Entry points |
|---|---|---|---|
| U1 | User search text / autocomplete text / service filter | Untrusted | Search input, service filter, country filter (`src/App.tsx`) |
| U2 | Country picker / detected country / URL query `country` | Untrusted | `CountryPicker`, `loadCountry`, `detectCountry`, API query params |
| U3 | URL query params (`q`, `popular`, `suggest`, `country`, unknown/duplicate) | Untrusted | `api/search.js` handler URL parsing |
| U4 | `Origin`/Host/IP headers | Untrusted (network) | API CORS + rate-limit keying |
| U5 | `localStorage` values (`onescreen.*`) | Untrusted | `loadServices`, `loadWatchlist`, `loadCountry`, `sanitizeTitle` |
| U6 | JustWatch GraphQL response | Untrusted third party | `api/search.js` `justWatch()` → `normalizeNode` / `normalizeOffers`; client `parseLivePayload` / `parseSuggestPayload` |
| U7 | Catalog snapshot bytes (`catalog.bin`, `manifest.json`) | Untrusted-at-rest (integrity-pinned) | `src/catalog.ts` fetch → hash → gzip decode → schema validate |
| U8 | Build-time `VITE_API_BASE` | Build config (public) | `src/live.ts` `resolveApiBase` |
| U9 | Provider deep-link targets & poster URLs from U5/U6/U7 | Untrusted | `sanitizeProviderUrl` / `sanitizePosterUrl` at ingestion and render |

## Sinks and enforced controls (after hardening)

| Sink | Where | Control |
|---|---|---|
| S1 GraphQL query template | `api/search.js` `fields(country)`, `searchTitles`, `suggestTitles`, `popularTitles` | `country` validated against 139-code `COUNTRIES` set before interpolation; user `q` sent only as GraphQL variable (`variables.q`), never concatenated; exported helpers re-validate country/q. |
| S2 Outbound fetch | `api/search.js` `justWatch()`; `src/live.ts` `fetchLiveJson`; `src/catalog.ts` manifest/bin fetch | Fixed upstream constant `https://apis.justwatch.com/graphql`; `API_BASE` resolved to an HTTPS origin (or dev localhost); catalog URLs are same-origin relative; timeouts + 2 MB / 1 MB / size caps; no user-supplied URL. |
| S3 React text rendering | Titles, overview, provider names, query echo, suggestion highlight | React JSX text nodes (auto-escaped); `sanitizeText` strips controls/caps length; no `dangerouslySetInnerHTML`/`innerHTML` anywhere in `src/` (Semgrep + test). |
| S4 `href` / `src` attributes | `ProviderRow` anchor, trailer link, poster `<img>`, hero wall, suggestion posters | `href = sanitizeProviderUrl(p.url) ?? sanitizeProviderUrl(svc?.homeUrl)`; anchors `target=_blank rel="noopener noreferrer nofollow" referrerPolicy=no-referrer`; posters `sanitizePosterUrl` (canonical `images.justwatch.com` id URL) at ingestion, render, hero, and suggestions; trailer URL built from fixed YouTube base + `encodeURIComponent`. |
| S5 `localStorage` writes | `save()` in `src/App.tsx` | Only sanitized state is persisted: services filtered to known IDs with no duplicates; watchlist items set via `sanitizeTitle` and capped at 200; country only set via validated picker/loader. Keys are fixed constants. |
| S6 JSON API response | `api/search.js` `sendJson` | Response is a rebuilt object of validated primitives/arrays; `q` is validated/echoed as plain JSON with `Content-Type: application/json`, `X-Content-Type-Options: nosniff`, CSP `default-src 'none'`; errors are generic `{error, requestId}` with `Cache-Control: no-store`. |
| S7 Executable DOM script injection | Removed from catalog loader | No `createElement('script')`/`loadScript`; catalog is fetched as data; CSP `script-src 'self'` (no inline/eval); legacy `public/catalog/part-*.js` deleted. |
| S8 `innerHTML`/HTML sinks | None in application code | Semgrep custom rules + static test forbid them. |

## Critical taint paths (special attention)

### 1. User search → GraphQL query → JustWatch
`U1 (query input)` → `clampQueryInput` (strips controls, max 100) →
`liveSearch` `URLSearchParams` → `/api/search?q=...` → `sanitizeQuery`
(rejects >100, controls, blank; collapses whitespace) → `searchTitles` →
`justWatch(queryTemplate, { q })` → JSON `variables.q`. The template string
contains only allowlisted `country`, fixed limits and `$q`; payloads such as
`' OR 1=1 --`, `"} ) { __typename } #`, `$q` remain in `variables.q`.
`country` from `U2/U3` goes through `sanitizeCountryCode` before reaching
`fields(country)`. **Pre-fix gap:** overlong q silently truncated to 100,
CRLF/controls accepted, unknown/duplicate params accepted (F-04/F-05/F-07);
template interpolation itself was already variableized (verified safe).

### 2. JustWatch response → API normalization → React render
`U6 upstream JSON` → `readJsonLimited(res, 2 MB)` with 8 s timeout →
`normalizeNode`/`normalizeOffers` (per-field `sanitizeText`/`sanitizeId`/
`sanitizeRating`/`sanitizeYear`/`sanitizePosterUrl`/`sanitizeProviderUrl`,
caps 8/5/5 offers, 100 edges inspected) → JSON response → client
`parseLivePayload`/`parseSuggestPayload` (envelope check, field re-validation,
caps 60/8/24) → `toTitle` → React state → JSX text nodes + sanitized `href`/
`src` at render. **Pre-fix:** `cleanUrl` returned any scheme and raw input on
parse failure; `posterUrl` returned any `http*` URL; `normalizeNode` accepted
wrong types; client cast response to `LiveResult[]` without validation.
Payload examples now neutralized: `javascript:alert(1)`, `data:text/html,...`,
`https://evil.example/track`, `https://user:pass@www.netflix.com/...`,
`:8443`, `https://intranet.justwatch.com/...`, hostile HTML in title/provider
(kept as inert text), ratings 99/"9.5", years 9999.

### 3. `localStorage` → UI state
`U5 raw string` → `readRaw` (≤512 KB) → try/catch `JSON.parse` →
shape check → `sanitizeTitle`/ID filters → React state. Offer maps rebuilt
with keys limited to `/^[A-Z]{2}$/` + `isSupportedCountry` (never
`__proto__`/`constructor`); ids reject reserved words; poster/offer URLs
sanitized; rating/year typed; list caps enforced. `availabilityFor` uses
`Object.prototype.hasOwnProperty.call` and `Array.isArray` (fixes baseline
`offers.filter is not a function` crash when country `__proto__` was stored).
**Pre-fix:** `load<T>` cast raw JSON (`watchlist.map is not a function` crash;
stored `javascript:` URLs accepted), country unvalidated. `save()` writes
only validated state.

### 4. Catalog snapshot → loader → UI
`U7 manifest.json` → JSON ≤4 KB → `validateCatalogManifest` + exact equality
with compiled pin (`src/catalogMeta.generated.json`: version, file, sha256,
bytes, titles, providers, generatedAt) → `catalog.bin` ≤2 MB → SHA-256 equals
compiled pin → native `DecompressionStream('gzip')` capped at 8 MB output →
UTF-8 fatal decode → JSON parse → `validateCatalogRaw` (strict: HTTPS-only
canonical provider URLs on allowlist, no credentials/ports/controls, country
keys in 12-country set so no `__proto__`, duplicate id check, caps 5000
titles/500 providers/12 offers, rating/year/poster checks) → `Title[]`.
**Pre-fix:** `loadScript` injected 8 executable `part-*.js` files into the
page; `window.__CATALOG_PARTS` trusted; no integrity, no schema validation,
unbounded `parts`; build script non-atomic `rmSync`; URL policy absent
(94 http + 1 intranet URL present). Semgrep/static tests ensure no dynamic
script loader or raw HTML sink returns.

### 5. URLs → deep links / posters
`U5/U6/U7 offer URL or poster URL` → `sanitizeProviderUrl` at API/catalog
build/loader/localStorage/live parse → re-sanitized again at `ProviderRow`
render; `sanitizePosterUrl` at every `<img>` path. Scheme allowlist is HTTPS
only (legacy `http:` upgraded at ingestion; snapshot validator accepts only
canonical HTTPS), credentials rejected, default port only, pinned host
allowlist (244 hosts + 79 suffixes, `intranet.justwatch.com` denied),
tracking params `utm_*`/`ref` stripped, 2048-char cap. `VITE_API_BASE`
(`U8`) → `resolveApiBase`: HTTPS origin only (HTTP localhost allowed only in
dev), no credentials/path/query/hash; invalid values fall back to same-origin.

## Taint status summary

| Path | Pre-fix status | Post-fix status | Verification |
|---|---|---|---|
| U1→S1 search→GraphQL | Safe (variables); weak input validation | Validated both ends; reject overlong/controls | W1-INJ-Q/C/H, W2-INJ-Q, fuzz API |
| U6→S3/S4 upstream→UI | **Unvalidated** URL scheme/host/poster/fields | Rebuilt at API and client; sanitized at render | W1-TB-*, W2-TB-*, W4-P3/P6, client tests |
| U5→S3/S4/S5 storage→UI | **Unsafe cast**; crashes, stored URLs | Schema rebuild, caps, own-property lookup, render sanitization | W1-INT-L*, W2-INT-01/02, stateful fuzz |
| U7→S3/S4/S7 catalog→UI | **Executable JS chunks**, unsigned, unvalidated | Data-only fetch, dual hash pin, schema, bounded decompress | W1-SC-*, W1-INT-C/S, W2-SC-*, W5-CH-* |
| U9→S4 deep links/posters | **Any scheme/host**, React-19 blocks only `javascript:` | HTTPS + host allowlist + CSP/referrer/safe rel | W1-RED-*, W2-RED-*, W1-TB-U/P, client tests |
| U3/U4→S6 API response | Wildcard CORS, detail leak, unknown params | Origin allowlist, strict params, generic errors, rate limit | API tests, W1-SSRF/EXF/CFG, W4-P2 |
| U8→S2 build env | Raw `VITE_API_BASE` interpolation | Validated HTTPS origin, dev localhost only | `resolveApiBase` tests, W1-EXF-V1 |
