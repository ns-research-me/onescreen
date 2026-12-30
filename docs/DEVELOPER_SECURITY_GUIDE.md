# Developer Security Guide — Extending OneScreen

OneScreen handles untrusted search text, untrusted third-party JSON, a
committed data snapshot, and browser storage. Keep these invariants when you
change it. The security suite (`npm run test:security`) enforces most of them;
run `npm run security:attack` before merging anything that touches data flow.

## Golden rules

1. **Data is never code.** Do not inject `<script>` tags, `eval`, `new Function`,
   `innerHTML`, `dangerouslySetInnerHTML` or `insertAdjacentHTML` with remote
   or stored data. Render strings as React text nodes.
2. **Allowlist, don't denylist.** All external URLs go through
   `sanitizeProviderUrl` / `sanitizePosterUrl` (`shared/security.js`) at every
   ingestion point AND at render time.
3. **Fail closed.** Bad input is rejected with 400/403 or dropped (`null`),
   never truncated silently or passed through. Unknown provider hosts produce
   a non-clickable badge / service home fallback.
4. **Validate at the boundary, rebuild the object.** Never cast `JSON.parse` or
   `fetch().json()` to a TypeScript type. TypeScript types vanish at runtime.
5. **No secrets in `VITE_*` or the repo.** Vite inlines `VITE_*` into the public
   bundle. Client code may only read `VITE_API_BASE`, `DEV`, `PROD`, `MODE`,
   `BASE_URL` (checked by the env-exposure test). `.env` is gitignored; never
   commit a populated `.env`.
6. **Every fix needs a regression test** and a harder-variant test; add
   Semgrep custom rules in `security/semgrep/rules.yml` when a pattern should
   never reappear.

## Adding a streaming provider

1. Add the service to `src/services.ts` with an `https://` `homeUrl` and a
   conservative `namePatterns` list. The host of `homeUrl` (and common
   subdomains) becomes an allowed suffix automatically via
   `shared/link-hosts.js`; verify with `isAllowedProviderHost`.
2. If JustWatch returns deep links on a new host, add the exact hostname to
   `ALLOWED_PROVIDER_HOSTS` in `shared/link-hosts.js` (see the header comment)
   and add a functional test that a real offer URL is retained and a
   lookalike (`https://newhost.example.evil.example/`) is rejected.
3. Do **not** add wildcard suffix rules for shared hosting or redirectors
   unless you accept the open-redirect risk. Prefer exact hosts.
4. Never add a new link host that serves user-controlled redirects without
   documenting it in the residual-risk list.
5. Provider names coming from JustWatch are untrusted text:
   `String(provider.providerName)` is normalized in `serviceForProvider`; keep
   that defensive conversion.

## Adding a data source (API / proxy route)

- The proxy target must be a **fixed constant URL**, not derived from query
  parameters. Never add `?url=`, `?target=`, or similar.
- Use GraphQL **variables** for user text; only allowlisted enum-like values
  (`country`) may be interpolated, and only after
  `sanitizeCountryCode(raw, ALLOWED_SET)`.
- Validate every parameter strictly: allowed names, no duplicates, no unknown
  keys (cache-key hygiene), length caps, control-character rejection.
- Bound upstream I/O: `AbortSignal.timeout(...)`, `readJsonLimited(res, MAX)`
  and a hard edge cap. Treat non-OK statuses, malformed JSON, GraphQL `errors`,
  and unexpected shapes as generic 502/504 errors with a request id. **Never**
  return `err.message`, upstream body/headers, stack traces, or a `detail`
  field to clients.
- Validate and rebuild every upstream field: strings via `sanitizeText` with
  explicit max lengths, ids via `sanitizeId`, ratings via `sanitizeRating`,
  years via `sanitizeYear`, URLs via `sanitizeProviderUrl`, posters via
  `sanitizePosterUrl`. Drop invalid items; cap arrays.
- CORS: never use `*`. Add exact HTTPS origins to `DEFAULT_ALLOWED_ORIGINS` or
  the `ALLOWED_ORIGINS` env var, echo only the validated origin, always send
  `Vary: Origin`, and reject disallowed origins with 403 before doing work.
- Rate-limit and cache only validated, whitelisted-parameter requests; errors
  are `Cache-Control: no-store`.

## Adding client state

- Define a loader in `src/security.ts` that reads the raw string (bounded),
  parses JSON in try/catch, checks the top-level shape, and rebuilds every
  object through a `sanitize*` function. Never `JSON.parse(raw) as T`.
- Bound collection sizes (e.g. watchlist 200, 12 offers per country, 512 KB raw
  storage). Deduplicate by validated id.
- Restrict map keys (country codes `/^[A-Z]{2}$/` + `isSupportedCountry`) and
  reject `__proto__`, `constructor`, `prototype` ids so keys can never hit
  prototype accessors. Read maps with own-property checks.
- Update state only through validated values (see `toggleWatchlist` calling
  `sanitizeTitle` before adding, and `choose` checking `isSupportedCountry`).
- If you add a new storage key, add it to the storage-key test in the harness
  (persona privacy-observer) and document its contents.

## URLs, links and images

- Provider deep links: `sanitizeProviderUrl(url)` — HTTPS only (http upgraded
  at ingestion), no credentials, default port only, allowlisted host, tracking
  params stripped, 2048-char cap.
- Posters: `sanitizePosterUrl(url)` — extracts digits after `/poster/` and
  rebuilds `https://images.justwatch.com/poster/<id>/s592/poster.jpg`. Any
  other host is discarded. Dynamic poster URLs need a new pinned helper, not
  an ad-hoc `<img src={remote}>`.
- External anchors: `target="_blank" rel="noopener noreferrer nofollow"
  referrerPolicy="no-referrer"`.
- Never build a URL with string concatenation from untrusted input; use
  `encodeURIComponent`/`URLSearchParams` and validate the base
  (`resolveApiBase`).

## Catalog snapshot pipeline

- The snapshot is data only: `public/catalog/catalog.bin` (gzip JSON) and
  `manifest.json`, plus the compiled pin `src/catalogMeta.generated.json`.
- Refresh with `node scripts/fetch-catalog.mjs [popularCount]` (validated
  count 1–5000). The script shares `shared/security.js`, caps upstream
  reads/timeouts, validates the raw catalog, and writes atomically via temp
  paths; a failed run leaves the previous snapshot intact.
- Never reintroduce `public/catalog/part-*.js` or `window.__CATALOG_*` script
  chunks. The loader (`src/catalog.ts`) fetches manifest + blob, compares the
  manifest to the compiled pin, SHA-256s the blob, streams decompression with
  an 8 MB cap, then schema-validates (`shared/catalog-schema.js`).
- Snapshot provider URLs must already be canonical HTTPS on an allowed host
  (the build script upgrades `http:` and strips tracking before writing). The
  validator is strict: bad URLs, unknown countries, duplicate ids, oversized
  lists and embedded `__proto__` keys fail the whole snapshot closed.
- Run `npm run verify:catalog` after any snapshot change; CI fails on drift
  between `catalog.bin`, `manifest.json` and the compiled pin.

## CSP and headers

- Vercel headers live in `vercel.json`; the Pages fallback uses the meta CSP
  in `index.html`. Keep both in sync:
  - `default-src 'self'`, `script-src 'self'` (no inline/eval),
  - `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`,
    `frame-src 'none'`,
  - `img-src 'self' https://images.justwatch.com data:`,
  - `connect-src 'self' https://onescreen-inky.vercel.app`,
  - `font-src 'self'`, `style-src 'self' 'unsafe-inline'` (React inline style
    props only; see residual risks).
- Do not add third-party scripts/fonts/CDNs without updating CSP, privacy
  notes, and the network-egress test. Self-host assets instead.
- Vercel HTTP headers add `frame-ancestors 'none'`, `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy`,
  `Permissions-Policy`, COOP and HSTS. GitHub Pages cannot set these (documented
  residual risk); do not remove the meta CSP from `index.html`.

## Tests and CI expectations

- Add regression tests under `security/tests/` for every change touching
  inputs, HTML, URLs, storage, network or build scripts. Prefer table-driven
  payloads plus a fast-check property where an invariant can be expressed.
- The attack harness (`security/harness/run-attacks.ts` + `fuzz.ts`) must keep
  passing 3 consecutive zero-survivor passes; add new payload families for new
  features (do not just re-run old payloads).
- CI (`.github/workflows/security.yml`) pins every action by full commit SHA,
  runs `npm ci`, catalog verification, build, the full security suite,
  `npm audit --audit-level=high`, Semgrep (community + custom rules) and
  gitleaks over full history. Keep `permissions: contents: read`; do not use
  `pull_request_target`.
- Before opening a PR: `npm run audit` (runs catalog verify, build, bundle
  budget, full security suite + attack passes, soak, metrics) or at minimum
  `npm run verify:catalog && npm run build && npm run test:security &&
  npm run security:attack`. Run `npm run verify:bundle` after UI changes; the
  bundle budgets live in `scripts/check-bundle-budget.mjs`.

## Definition of Done (DoD) for any new provider, filter, page or data source

A change is not done until every applicable box is checked:

- [ ] **Input validation**: every new user/URL/localStorage/upstream field is
      length/type/control-char validated at the boundary; reject or drop invalid
      input (no silent truncation, no raw casts).
- [ ] **Escaping/rendering**: new text renders through React text nodes only;
      no `dangerouslySetInnerHTML`, `innerHTML`, `eval`, dynamic `<script>`.
- [ ] **URL allowlist**: new links/posters/images go through a pinned sanitizer
      (extend `shared/security.js` + `shared/link-hosts.js` deliberately, with
      lookalike/blocked tests); HTTPS only, safe `rel`/`referrerPolicy`.
- [ ] **State**: new persisted state has a typed loader/sanitizer in
      `src/security.ts`, bounded size/counts, reserved-key protection, and a
      corruption/quota health notice path.
- [ ] **CSP/headers**: update `vercel.json` and `index.html` meta CSP together;
      no inline/eval scripts; no new third-party origin without CSP + privacy
      review + bundle/output budget.
- [ ] **Tests**: add at least one regression test that fails on pre-fix code
      and one harder variant; add fast-check property/stateful case where an
      invariant applies; update `docs/THREAT_MODEL.md`, `docs/COVERAGE_LEDGER.md`
      and (if new attack class/family) the attack/grammar harnesses.
- [ ] **Gates**: `npm run audit` green (bundle budget, 95%+ mutation on touched
      critical modules, 3-pass zero-survivor attack suite, catalog verify if
      snapshot touched, metrics regenerated).
- [ ] **Docs**: update README/`SECURITY.md` claims so docs match behavior; add
      residual risks to `docs/RISK_REGISTER.md` with owner + review date.
- [ ] **Deploy**: run `npm run verify:deploy` after deploy; do not mark a
      release deployed until it exits 0.

## Standing security program

This repo is audited continuously, not once. The calendar, triggers and
quarterly procedure live in `docs/GAME_DAY_CALENDAR.md`,
`docs/RUNBOOKS.md`, `docs/RISK_REGISTER.md` and
`docs/QUARTERLY_REAUDIT_PROCEDURE.md`; run `node scripts/quarterly-dryrun.mjs`
to prove the quarterly process still produces work. Dependency policy: update
within one minor release for security advisories (npm audit/OSV + Dependabot
required), keep lockfile integrity and SHA-pinned CI actions, review Vite/React
EOL before upgrading majors, and rerun the full audit regime after any major
upgrade. Threat model and ledgers are versioned every audit round.
