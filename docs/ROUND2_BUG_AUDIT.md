# Round 2 — Line-by-Line Bug Hunt, Multi-Lens Review & Fixes

Target: hardened Round-1 tree (`4b6a176`, based on `9b17a1a`). Every source file
was re-read through three lenses — **security**, **correctness/logic**, and
**performance/maintainability** — plus accessibility/robustness where UI is
involved. "Clean" below means each lens was checked for the stated ranges.

## Multi-lens file ledger (re-read on Round-2 tree)

| File | Range / lens annotations | Result |
|---|---|---|
| `api/search.js` | L1–L110 config/limiter; L111–L225 upstream/normalizers; L226–L350 origin/params/CORS; L351–L480 handler/errors | Security clean; correctness reviewed (mode conflicts, error mapping, cache headers). No new bugs. Round-2 mutation tests cover 9 faults. |
| `src/App.tsx` | L1–L130 state/effects/storage; L131–L290 loaders/persistence/pick/watchlist; L291–L520 render/notices/trending/watchlist; L521–L760 cards/providers/detail; L761–L930 SearchBox/autocomplete; L931–L1010 CountryPicker | Found **R2-BUG-01..04**, **R2-BUG-06**, **R2-A11Y-01**, key-collision risk (ProviderBadges). Fixed + tests. |
| `src/live.ts` | L1–L60 env/envelope; L61–L135 parsers; L136–L200 fetch/ranking | Clean; response caps/validation verified. Mutation LIVE-01..03 caught. |
| `src/catalog.ts` | L1–L100 pin/hash/decompress; L101–L180 loader/cache; L181–L235 search/availability | Clean; added `__resetCatalogCacheForTests` only for test isolation (no runtime behavior change). |
| `src/security.ts` | L1–L80 storage issues/sanitize; L81–L205 loaders | Clean; extended with health tracking (**R2-BUG-06**), loaders' sanitization invariants unchanged. |
| `src/countries.ts` | L1–L166 list/helpers; L167–L210 TZ map/detect | Found **R2-BUG-05** (`Asia/Shanghai` → unsupported `CN`); fixed to `HK`, exported map, test asserts every TZ value is supported. |
| `src/services.ts`, `src/types.ts`, `src/main.tsx`, `src/styles.css` | Full file; security/correctness/perf lenses | Clean; CSS has no URL/external sink; no unbounded animation/interval. |
| `scripts/fetch-catalog.mjs`, `scripts/lib/catalog-format.mjs`, `scripts/verify-catalog.mjs` | Full file; pagination, partial-failure, atomicity, validation | Reviewed clean; noted existing product behavior: snapshot stores deep-link URLs for **stream** offers only (rent/buy providers/kind kept, UI falls back to homeUrl) — documented divergence in `DIFFERENTIAL.md`; partial seed failures are logged and snapshot still validates (no silent corruption; atomic swap). |
| `shared/security.js`, `shared/catalog-schema.js`, `shared/link-hosts.js` | Full file; URL/text/schema policy + perf hot path | Clean; URL fast-path validator tested with bypass variants. |
| `vite.config.ts`, `tsconfig.json`, `vercel.json`, `index.html`, `package.json`, workflows, `.gitignore` | Full file; config/supply-chain/docs claims | Clean; README drift fixed (**R2-DOC-01**). |
| `public/catalog/*`, `src/catalogMeta.generated.json` | Generated data; verified offline | Clean; SHA/pin verified. |

## Bugs found and fixed (regression tests in `security/tests/robustness.test.tsx`)

| ID | Class | Bug (pre-fix behavior) | Root cause | Fix | Test |
|---|---|---|---|---|---|
| **R2-BUG-01** | Correctness/race | Clearing the autocomplete box (or dropping below 2 chars) while a suggest request is in flight allowed the stale response to reopen the dropdown with results for the old query. | `requestId` was incremented only on the non-empty branch; early-return branch did not invalidate in-flight requests. | Increment `requestId` at the top of the effect on every query/country/catalog change before the early return. | `robustness.test.tsx > in-flight autocomplete response cannot reopen the listbox...`; mutation APP-03. |
| **R2-BUG-02** | Correctness/robustness | Clearing a query while a search was pending left the page on loading skeletons; a single `loading` flag was also shared/overwritten by trending and search effects (country switch vs clear race). | One `loading` state mutated by two independent effects. | Separate `trendingLoading` and `searchLoading`; derived `loading = searching ? searchLoading : trendingLoading`; search effect clears its loading flag; trending effect owns its own. | `robustness.test.tsx > clearing a pending search clears the skeleton...`; mutation APP-04. |
| **R2-BUG-03** | Correctness/UI | A global `dataSource` flag mislabelled the page: after a live-search fallback to catalog, clearing the query still showed "Live search unavailable" over live trending; a new pending search could also inherit the old catalog source. | One shared source string for both surfaces. | Per-surface `trendingSource`/`searchSource`; `activeSource` derived from what is displayed; clearing resets search source. | `robustness.test.tsx > search fallback while trending is live...` (incl. new pending search); mutation APP-05. |
| **R2-BUG-04** | Correctness | With a non-empty query and no live/catalog result yet (e.g., live failed and catalog still loading or failed), `searching = results !== null` was false, so the **trending wall replaced search results** under a "Results for …" mismatch / wrong heading. | `searching` derived from `results`, which is `null` until catalog loads. | `searching = query.trim().length > 0`; while searching, missing results render as empty/loading state, never trending. | `robustness.test.tsx > search fallback...` asserts trending title is hidden during fallback; `state-matrix.test.tsx` fallback path. |
| **R2-BUG-05** | Correctness/data | `TZ_COUNTRY['Asia/Shanghai'] = 'CN'`, but `CN` is not in JustWatch's 139-country list; `loadCountry` rejected it and Chinese-timezone users fell back to `LB` and had no pinned "Detected" row. | Timezone map not checked against country allowlist. | Map Shanghai → `HK`; export `TZ_COUNTRY`; regression test iterates every timezone entry and asserts `isSupportedCountry(code)`. | `robustness.test.tsx > timezone map only maps to supported...` |
| **R2-BUG-06** | Robustness/observability | Corrupt/oversized localStorage or `QuotaExceededError` writes failed silently; users could lose state with no notice. | Loaders/save swallowed all errors; no health state. | `src/security.ts` records bounded storage issues (`consumeStorageIssues`, `saveStored`); App surfaces a safe-reset notice and a storage-unavailable warning. | `robustness.test.tsx > surfaces a health notice...` and `> warns when browser storage writes fail...` |
| **R2-A11Y-01** | Robustness/accessibility | Detail dialog neither moved focus on open nor restored it on close, and its `useEffect` depended on an inline `onClose`, re-registering key listeners on every parent render. | Missing focus management; unstable effect dependency. | Mount-only effect with `onCloseRef`, focus Close button on open, restore opener focus on unmount/close. | `robustness.test.tsx > Detail dialog focuses Close... and restores focus`; mutation APP-06. |
| **R2-MINOR-01** | Maintainability | Provider badge list keyed only by `providerName` (duplicate names possible across offers); `pickSuggestion`/search source updates shared global source. | React key collision risk; shared source state. | Keyed with index suffix; per-surface source updates. | Existing DOM tests + typecheck. |
| **R2-DOC-01** | Docs-as-code | README instructed cloning `github.com/Nibalslim/onescreen.git` while the target repo is `ns-research-me/onescreen`; README lacked new audit commands/live-deploy status. | Stale docs. | Corrected URL; documented audit/mutation/meta/soak/deploy-verify commands and live pre-fix deployment status. | `docs/DOCS_AS_CODE_AUDIT.md` |

## Differential testing & divergences

Fixture-based four-way differential (oracle / live proxy / catalog snapshot /
trending wall) is green with zero **unexplained** divergences
(`security/tests/differential.test.ts`, `docs/DIFFERENTIAL.md`). Intentional,
documented divergences:

1. **Ranking**: live search keeps JustWatch's upstream order; catalog/oracle
   rank exact matches first. Title sets and offers agree.
2. **Catalog country coverage**: snapshot covers 12 countries; live supports
   139. For `IN`, catalog titles appear with empty availability while live
   returns real offers (and the UI shows the documented 12-country notice).
3. **Catalog rent/buy deep links**: snapshot contract stores URLs for stream
   offers only; rent/buy entries carry provider/kind and fall back to the
   provider home page. Live carries rent/buy deep links. Documented product
   limitation, tested explicitly.
4. **Snapshot staleness**: live JustWatch probe on 2026-12-25 matched snapshot
   stream providers for 4/4 US probe titles and differed for 4/4 LB probe
   titles (snapshot generated 2026-12-14); recorded in
   `security/reports/live-differential-probe.json`.
5. **Live vs catalog caps**: live caps 8 stream/5 rent/5 buy per title; catalog
   caps 5/3/3 at build time. Not exercised at boundary by the fixture but
   documented and asserted in unit tests.

## Residual Round-1 items closed/accepted

- Per-instance rate limiting, upstream JustWatch trust/affiliate redirectors,
  GitHub Pages header limitation, `style-src 'unsafe-inline'`, poster CDN IP
  visibility, live deployments not redeployed and dependency-chain risk remain
  **accepted with owners/review dates** in `docs/RISK_REGISTER.md`; no Round-1
  residual item is silently dropped.
- Executed re-verification of Round-1 claims: 117→134 tests (after new tests),
  attack harness, Semgrep/gitleaks/npm audit/OSV, build, catalog verify all
  re-run (see `docs/ROUNDS_2_6_VERIFICATION.md`).

## Targets vs actual (honest gaps)

- **Unique payload families**: 191 deterministic families (108 explicit +
  4 fuzz + 79 grammar/schema) plus 40 mutation faults + 10 meta-audit faults =
  241 security test families; below the aspirational 250/500 family targets
  (deduplicated by semantic family, not inflated by renaming variants). Metrics
  and AQS explicitly deduct for the 500-family gap. **Gap accepted/documented.**
- **Soak**: accelerated in-process soak (4,000 cycles, 2,000 proxy requests)
  executed; wall-clock 4h/8h/24h browser soak not executed in this session
  (nightly workflow + `docs/SOAK_AND_LOAD.md` define longer runs). Stated
  limitation.
- **Browser E2E/visual viewport**: jsdom integration tests used; Playwright not
  installed in this environment, so cross-browser/mobile viewport E2E is
  provided as a scheduled gap, not claimed as executed.
- **k6**: not installed; Node load simulation executed and a k6 script is
  provided for external load testing.
- **New Round-3 personas (g/h/i)**: mapped to executable tests (impatient
  power user → autocomplete/loading races; careless deployer → invalid
  `VITE_API_BASE`, CSP/header/config tests; upstream attacker → differential
  hostile fixture + api tests). They are not separate harness persona IDs; this
  distinction is recorded in `docs/ROUND5_META_AUDIT.md`.
