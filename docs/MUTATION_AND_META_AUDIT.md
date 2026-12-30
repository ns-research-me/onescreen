# Mutation Testing, Seeded-Fault Meta-Audit & Platform/Human Threat Mapping

## Round 3/4 mutation suite — 40 injected faults, 100% caught

Runner: `node security/mutation/run.mjs --suite round3` (`npm run mutation`),
catalog `security/mutation/catalog.mjs`, report
`security/reports/mutation-results.json` (fresh final run: 94.4 s, 2026-12-25).

| Module | Injected | Caught | Score |
|---|---:|---:|---:|
| `api/search.js` (CORS, origin reject, rate limit, q length, unknown params, error detail, offer URL, poster, nosniff) | 9 | 9 | **100%** |
| `shared/security.js` (http upgrade, host allowlist, credentials, suffix confusion, poster host, clamp) | 6 | 6 | **100%** |
| `src/security.ts` (service filter, watchlist cap, raw parse, `__proto__` key, offer URL) | 5 | 5 | **100%** |
| `src/catalog.ts` (digest, manifest pin, schema, own-property lookup, search limit, decompression cap) | 6 | 6 | **100%** |
| `src/live.ts` (envelope source, offer URL, results cap) | 3 | 3 | **100%** |
| `src/App.tsx` state/UI (maxLength, onChange clamp, autocomplete invalidation, loading state, stale source reset, dialog focus) | 6 | 6 | **100%** |
| config/build (vercel CSP, meta CSP, Google Fonts, postinstall hook, unpinned CI action) | 5 | 5 | **100%** |
| **Total** | **40** | **40** | **100%** (gate ≥95% overall & critical modules) |

**Test gaps found by mutation (treated as findings, then fixed):**
- First run caught 38/40. `APP-04` originally mutated removal of
  `setSearchLoading(false)` on clear — proved **equivalent** because the
  derived loading flag uses `trendingLoading` when not searching. Mutation was
  replaced with the non-equivalent "collapse search loading to trending loading"
  fault, which the robustness test catches (skeleton missing during search).
- `APP-05` (cleared query no longer resets search data source) was initially
  missed because the notice is hidden while not searching; the robustness test
  was strengthened to start a new pending search after clearing and assert the
  stale catalog notice cannot resurrect. Re-run caught both; final 40/40.

## Round 5 meta-audit — 10 seeded faults, 10/10 caught by the regime alone

Runner: `node security/mutation/run.mjs --suite meta` (`npm run meta-audit`),
report `security/reports/meta-audit-results.json` (fresh final run: 91.5 s). The automated
regime (`scripts/audit-regime.mjs`: verify catalog → tsc/build → bundle budget
→ full security/attack suite) ran with no manual re-review for each seeded
fault:

| Seed | Fault | Caught by |
|---|---|---|
| META-01 | XSS in title rendering via `dangerouslySetInnerHTML` | Security suite (client DOM title-inert test) |
| META-02 | GraphQL string interpolation of `q` | API tests (`W1-INJ-Q*` query-variable checks) |
| META-03 | Missing CSP header in `vercel.json` | Config tests |
| META-04 | localStorage `__proto__` offers prototype pollution | Client state tests |
| META-05 | Open redirect: `sanitizeProviderUrl` passthrough | URL policy + client/API tests |
| META-06 | Stale-closure/autocomplete race | Robustness autocomplete race test |
| META-07 | Corrupt snapshot accepted (digest skipped) | Catalog loader tamper tests |
| META-08 | CORS wildcard | API CORS tests |
| META-09 | Rate-limit bypass | API rate-limit tests / attack suite |
| META-10 | Bundle bloat (`build.minify=false`) | Bundle budget gate |

Result: **10/10 (100%)**, exceeding the ≥90% target. No regime gaps found; any
future miss fails `npm run meta-audit` and must be fixed by adding a test/rule
before rerun.

## Platform, network & human layer

| Layer | Threat | Control / test |
|---|---|---|
| Browser | CSP bypass/XSS, CORS data theft, storage isolation, third-party posters | Strict CSP (vercel + meta), exact CORS, localStorage validation + health notice, pinned image host/no-referrer; tests + harness W1/W2/W4/W5 |
| Vercel platform | Invocation/cost abuse, regions, response headers, function timeout | `maxDuration: 10`, 8 s upstream timeout, cached validated responses, per-instance limit, headers tests; residual R3/R12 with owner |
| GitHub Pages | No server code (fallback notice/catalog), CNAME/custom-domain takeover surface, missing HTTP headers | Data-only pinned snapshot, fail-closed loader, notice, `DEPLOY_VERIFICATION.md` custom-domain checklist; residual R4/R9 |
| Network | Open-proxy abuse, SSRF (egress scope), upstream 429/backoff, CDN cache poisoning | Fixed JustWatch target, no user URL params (W1-SSRF), retry/429 only in build script, cache only validated/whitelisted params, `Vary: Origin`; tests + soak burst |
| Human/organizational | Deployer phishing/account takeover, wrong `VITE_API_BASE`, committed secrets, wrong CORS, privacy expectations, accessibility | `resolveApiBase` validation tests, gitleaks, SHA-pinned read-only CI, exact-origin allowlist tests, no third-party fonts/connect-src limited, privacy docs; focus-managed modal + keyboard tests. Account takeover/EOL policy in risk register/DoD; phishing remains org control |
| Accessibility as robustness | Modal focus, keyboard navigation, picker dismissal | R2-A11Y-01 focus/restore + Escape + ARIA combobox/listbox tests |

## Self-monitoring implemented in code (Round 5)

1. **Storage health checks**: loaders detect corrupt/oversized/repaired storage
   and `saveStored` detects quota/unavailable writes; App surfaces a safe-reset
   or session-only notice instead of silently discarding state. Tests:
   `robustness.test.tsx > surfaces a health notice...`, `> warns when browser
   storage writes fail...`.
2. **Catalog/live fallback + error surfacing**: per-surface catalog notice
   (correctly scoped after R2-BUG-03), catalog-load failure alert, stale-source
   prevention, and search fallback empty state. Tests: `state-matrix.test.tsx`,
   `robustness.test.tsx`.

## New Round-3 personas mapped to executable tests

| Persona | Attacks | Evidence |
|---|---|---|
| (g) Impatient power user | Rapid autocomplete typing, clear-while-pending, stale suggestion/search responses, filter/input clamping | `robustness.test.tsx` (race/skeleton/source tests), `client-security.test.tsx` input bounds; mutations APP-02..05 |
| (h) Careless deployer | Wrong/HTTP/credential `VITE_API_BASE`, missing CSP/XFO, unpinned CI action, postinstall hook, third-party font | `security-core.test.ts` resolveApiBase; config tests; mutations CFG-01..05; `verify-deploy.mjs` |
| (i) Upstream attacker | Hostile upstream payloads, type swaps, grammar/schema fuzz, differential compromised fixture | `api-security.test.ts`, `grammar-fuzz.mts` (79 families, 0 survivors), differential tests, harness W4-P3 |
