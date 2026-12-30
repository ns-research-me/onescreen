# Incident Response Runbooks (5, each with an automated trigger)

Common steps: preserve evidence under `security/reports/` / nightly artifacts;
never paste secrets into tickets; postmortem template at the end. Triggers are
commands or tests that fail automatically (CI/nightly/local) — they are not
manual opinions.

## (a) XSS via poisoned upstream JustWatch content

**Automated trigger:** `npm run test:security` fails
(`client-security.test.tsx`, `differential.test.ts`) or `npm run security:attack`
reports survivors > 0 (e.g., `W1-TB-*`, `W1-INJ-*`, `W4-P3-*`), or
`npm run meta-audit` fails to catch META-01/02/04/05/06, or nightly workflow
fails/artifact shows survivors. Runtime signal: catalog/live fallback notice,
user report of unexpected DOM/link.

- **Detect:** run `npm run audit:regime`; inspect `security/reports/attack-results.json`
  and nightly artifact; identify payload family/title/offer fields; check CSP
  reports if available.
- **Contain:** if confirmed live, pin/deploy last known-good commit; optionally
  tighten `ALLOWED_PROVIDER_HOSTS` / reject affected provider or upstream
  region; CSP already blocks inline/remote scripts (`script-src 'self'`).
- **Eradicate:** fix sanitizer/render root cause with defense-in-depth
  (ingestion + render + CSP); add regression test + mutation (see
  `security/mutation/catalog.mjs`), update threat model/ledger.
- **Recover:** redeploy; run `npm run verify:deploy`; monitor survivors.
- **Postmortem:** payload, trust boundary, time-to-detect, missing test/rule.

## (b) Open-proxy abuse / Vercel invocation cost exhaustion

**Automated trigger:** `npm run soak` same-IP burst assertion fails
(expected `60×200 + 40×429`), `npm run security:attack` `W4-P2-*`/rate-limit
cases fail, `npm run verify:deploy` CORS checks fail, or platform usage/429
metric crosses the billing/abuse threshold (Vercel dashboard alert — configure
as external metric trigger; reported in `docs/METRICS.md`).

- **Detect:** inspect `soak-summary.json`, `attack-results.json`,
  `deploy-verification.json`; check Vercel invocation logs/usage and 429/403
  ratio; confirm upstream target remains fixed JustWatch.
- **Contain:** add offending origins to deny via `ALLOWED_ORIGINS` exact list
  (remove if previously allowed); lower `RATE_LIMIT_MAX`; enable Vercel
  WAF/edge rate limit or temporarily pause project; block abusive IPs at edge.
- **Eradicate:** move to shared edge/KV rate limiter if abuse is distributed;
  add cache-friendly query limits; update tests/harness.
- **Recover:** restore service, verify `npm run verify:deploy`, monitor cost
  and 429 rate; document residual R3.
- **Postmortem:** attack volume, source IPs, cost, limiter gaps.

## (c) Corrupt catalog snapshot breaking Pages search

**Automated trigger:** `npm run verify:catalog` exits non-zero; CI
`verify:catalog` step fails; `npm run test:security`
(`catalog-config-security.test.ts`) fails; `verify:deploy` catalog checks
(`manifest-json-200`, `bin-200`, `old-*-404`) fail.

- **Detect:** run `npm run verify:catalog`; error identifies manifest/pin/hash/
  schema mismatch; UI shows catalog error notice on Pages (fail-closed).
- **Contain:** Pages serves previous good commit; roll back deploy to last
  verified commit/tag; loader rejects tampered bytes (SHA mismatch) without
  rendering partial data.
- **Eradicate:** re-run `node scripts/fetch-catalog.mjs` (atomic writer keeps
  old snapshot on failure) or restore last good `catalog.bin`/`manifest.json`/
  `catalogMeta.generated.json`; run verify + tests.
- **Recover:** rebuild/redeploy Pages + Vercel; `npm run verify:deploy`.
- **Postmortem:** what changed the snapshot/CI, why atomic/hash gates didn't
  prevent exposure, refresh cadence.

## (d) CORS / deploy misconfiguration breaking Vercel live search

**Automated trigger:** `npm run verify:deploy` fails
(`vercel.root.csp`, `vercel.root.x-frame-options`, `vercel.api.evil-origin-403`,
`vercel.api.pages-origin-exact`, `vercel.api.no-wildcard`, `nosniff`,
`vary-origin`, `*-param-400`), or CI `security.yml` config tests fail
(`vercel.json` CSP/headers, `index.html` meta CSP).

- **Detect:** run `npm run verify:deploy`; compare `deploy-verification.json`
  with expected checks; confirm whether `vercel.json`/env `ALLOWED_ORIGINS`
  or deployment changed.
- **Contain:** roll back to last passing deployment; remove wildcard/bad
  `ALLOWED_ORIGINS` entries; if headers lost, restore `vercel.json` and redeploy.
- **Eradicate:** fix config, add/refresh config regression tests; check env
  vars for wrong `VITE_API_BASE` (must be exact HTTPS origin).
- **Recover:** redeploy; `npm run verify:deploy` must exit 0; replay live
  probes in `docs/LIVE_VALIDATION.md`.
- **Postmortem:** deploy diff, missing CI/manual verification moment.

## (e) localStorage poisoning corrupting watchlist/state

**Automated trigger:** `npm run test:security` fails
(`robustness.test.tsx` storage-corruption/write-failure tests,
`client-security.test.tsx` loaders/prototype tests); `npm run security:attack`
`W1-INT-L*`, `W2-INT-01/02` survivors > 0; `npm run meta-audit` META-04 missed.

- **Detect:** inspect failing report; reproduce with poisoned
  `onescreen.watchlist.v2` / `onescreen.services` / `onescreen.country`;
  runtime signal: storage health notice ("Some saved browser data was invalid...
  reset safely" / "Browser storage is unavailable").
- **Contain:** loaders discard invalid state → safe defaults and App persists
  sanitized values; users can clear `onescreen.*` keys if needed; no server
  state exists.
- **Eradicate:** fix sanitizer/reserved-key/cap logic; add regression + mutation;
  check `Object.prototype` pollution and offer keys.
- **Recover:** reload cleans state; confirm health notice clears after next
  load; run suite.
- **Postmortem:** poisoning vector (extension/other script/shared profile),
  validation gap, notice effectiveness.

## Postmortem template (use for each incident/game day)

1. Summary & severity; 2. Timeline (UTC) from trigger to recovery; 3. Impact
(user-visible, data, cost); 4. Root cause & contributing factors; 5. What the
automated trigger caught/missed; 6. Fix + regression/mutation added; 7.
Residual risk register updates (owner/review date); 8. Action items with owners
and dates; 9. Link to evidence JSON/artifacts and commit(s).
