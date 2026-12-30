# Formal State × Event Matrices

Two layers back these matrices:
1. **Pure transition model** `reduceSearch` in
   `security/tests/state-matrix.test.tsx`: all 8 states × 12 events resolve to a
   defined state; a fast-check property runs 300 random sequences (≤80 events);
   BFS proves every state is reachable from `idle`.
2. **App integration tests** in `state-matrix.test.tsx` and
   `robustness.test.tsx` drive the real React component through the cells below
   with controlled deferred fetches/catalog runtime.

Legend: `→ state` transition; `=` state unchanged (event is ignored/no-op in
that state). Every non-`=` cell is mapped to a test below; `=` cells are
covered by the model property plus the cited no-op integration checks.

## 1. Search lifecycle (query/search/detail)

States: `idle`, `typing_pending`, `loading_live`, `live_results`, `live_empty`,
`catalog_results`, `catalog_unavailable`, `detail_open`.
Events: `TYPE` (non-empty query), `CLEAR`, `DEBOUNCE` (350 ms timer fires),
`LIVE_OK_NE` (live results non-empty), `LIVE_OK_EMPTY`, `LIVE_FAIL`,
`CAT_OK_MATCH`, `CAT_OK_EMPTY`, `CAT_FAIL`, `COUNTRY` (country change),
`OPEN_TITLE`, `CLOSE_TITLE`.

| State \ Event | TYPE | CLEAR | DEBOUNCE | LIVE_OK_NE | LIVE_OK_EMPTY | LIVE_FAIL | CAT_OK_MATCH | CAT_OK_EMPTY | CAT_FAIL | COUNTRY | OPEN_TITLE | CLOSE_TITLE |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `idle` | → typing_pending | = | = | = | = | = | = | = | = | → typing_pending | = | = |
| `typing_pending` | → typing_pending | → idle | → loading_live | = | = | = | = | = | = | → typing_pending | = | = |
| `loading_live` | → typing_pending | → idle | = | → live_results | → live_empty | → catalog_unavailable | = | = | = | → typing_pending | = | = |
| `live_results` | → typing_pending | → idle | = | = | = | = | = | = | = | → typing_pending | → detail_open | = |
| `live_empty` | → typing_pending | → idle | = | = | = | = | = | = | = | → typing_pending | = | = |
| `catalog_results` | → typing_pending | → idle | = | = | = | = | = | = | = | → typing_pending | → detail_open | = |
| `catalog_unavailable` | → typing_pending | → idle | = | = | = | = | → catalog_results | → live_empty | → catalog_unavailable | → typing_pending | = | = |
| `detail_open` | → typing_pending | → idle | = | = | = | = | = | = | = | → typing_pending | = | → live_results* |

\* Detail is an overlay over the underlying result state; the model normalizes
close back to `live_results`. In App, closing returns to whichever result list
is underneath (live or catalog), verified by the Modal focus test and Detail
close tests.

### Cell → evidence map

| Cell group | Evidence |
|---|---|
| `idle → typing_pending → loading_live → live_results → detail_open → close` | `state-matrix.test.tsx > boot → typing_pending → loading_live → live_results → detail_open` |
| `typing_pending/loading_live → idle` via CLEAR; stale `LIVE_OK_NE` arriving after CLEAR is ignored (`loading_live → idle`, late event =) | `robustness.test.tsx > clearing a pending search clears the skeleton and ignores the stale response`; mutation APP-04 |
| `LIVE_FAIL → catalog_unavailable → catalog_results` via real snapshot, and `CAT_FAIL` stays `catalog_unavailable` with error notice | `state-matrix.test.tsx > live failure → catalog_unavailable → catalog_results ...` and `> catalog_unavailable when both live and catalog fail...`; `robustness.test.tsx > search fallback while trending is live...`; mutation APP-05 |
| `LIVE_OK_EMPTY → live_empty`: empty search result message and no trending substitution | `state-matrix.test.tsx > live success with zero results reaches live_empty and shows the no-results state (not trending)`; `robustness.test.tsx > search fallback while trending is live...` |
| `OPEN_TITLE → detail_open`, `CLOSE_TITLE` via Escape/overlay and focus restore | `robustness.test.tsx > Detail dialog focuses Close on open, closes on Escape and restores focus...`; mutation APP-06 |
| All `=` cells | Pure model property (all 312 cells defined, 300 random sequences) + ignored-event integration checks: stale autocomplete response after clear (`robustness.test.tsx`), stale search response after clear; catalog events while not in fallback have no renderer path (covered by model). |
| Reachability of all 8 states from `idle` | BFS closure assertion in `state-matrix.test.tsx` (`all states are reachable from idle`). |

## 2. Data-source mode (per surface: trending / search)

States per surface: `unknown` (not yet resolved or query cleared for search),
`live`, `catalog`. Events: `LIVE_OK`, `LIVE_FAIL` (then catalog load),
`CATALOG_LOADED`, `CLEAR_QUERY` (search only), `COUNTRY_CHANGE`, `RETRY_LIVE_OK`.

| Surface-state \ Event | LIVE_OK | LIVE_FAIL | CATALOG_LOADED | CLEAR_QUERY | COUNTRY_CHANGE | RETRY_LIVE_OK |
|---|---|---|---|---|---|---|
| `unknown` | → live | → catalog | = (no fallback active) | = | → unknown (then loading) | → live |
| `live` | = | → catalog | = (catalog not requested for this failure) | → unknown (search only) | → unknown (then live/catalog) | = |
| `catalog` | → live | = | = | → unknown (search only) | → unknown (then live/catalog) | → live |

Evidence:
- Boot trending live vs catalog fallback: `state-matrix.test.tsx` both paths;
  `client-security.test.tsx` catalog fallback/error notice tests.
- Search fallback sets only the search surface to catalog; live trending
  remains live; clearing query resets search surface to unknown and the notice
  disappears; starting a new search shows no stale catalog notice; live success
  returns to live: `robustness.test.tsx > search fallback while trending is
  live...` + mutations APP-05.
- Country change restarts both effects with separate loading flags:
  `robustness` loading/clear test + mutation APP-04; model coverage of
  `COUNTRY_CHANGE → typing_pending`.
- Retry after failure: catalog loader failure resets in-flight promise and
  retries (`fuzz-stateful.test.ts > concurrent loadCatalog calls share one
  in-flight fetch pair; failure allows retry`).

## 3. App boot

Stages: `config` (`resolveApiBase(VITE_API_BASE)`), `storage_load`
(services/watchlist/country loaders), `country_detect` (TZ/language), `render`,
`trending_fetch`, `catalog_load` (only when live fails).

| Boot state \ Event | CONFIG_OK | CONFIG_INVALID | STORAGE_OK | STORAGE_CORRUPT | STORAGE_UNAVAILABLE | STORAGE_WRITE_FAIL | COUNTRY_OK | COUNTRY_UNSUPPORTED_TZ | LIVE_OK | LIVE_FAIL | CATALOG_OK | CATALOG_FAIL |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `config` | → storage_load | → storage_load (fallback same-origin) | — | — | — | — | — | — | — | — | — | — |
| `storage_load` | — | — | → country_detect | → country_detect (sanitized defaults + health notice) | → country_detect (defaults; save warning on write) | → render (notice) | — | — | — | — | — | — |
| `country_detect` | — | — | — | — | — | — | → render | → render (fallback LB; TZ map only supported codes) | — | — | — | — |
| `render` | — | — | — | — | — | — | — | — | → trending live | → trending catalog + catalog_load | — | — |
| `trending_fetch` | — | — | — | — | — | — | — | — | → live | → catalog (notice) | — | — |
| `catalog_load` | — | — | — | — | — | — | — | — | → live search/trending | — | → catalog results | → error notice + catalog-unavailable state |

Evidence:
- `CONFIG_OK`/`CONFIG_INVALID`: `security-core.test.ts > resolveApiBase only
  accepts HTTPS origins (or localhost in dev)` (invalid → `''` same-origin).
- `STORAGE_OK`: all normal App tests; loaders unit tests.
- `STORAGE_CORRUPT`: `robustness.test.tsx > surfaces a health notice when saved
  localStorage data was corrupt...`.
- `STORAGE_UNAVAILABLE`/`STORAGE_WRITE_FAIL`: `robustness.test.tsx > warns when
  browser storage writes fail...`; loader throwing-storage tests.
- `COUNTRY_OK`/`COUNTRY_UNSUPPORTED_TZ`: `robustness.test.tsx > timezone map
  only maps to supported...`.
- `LIVE_OK`/`LIVE_FAIL`/`CATALOG_OK`/`CATALOG_FAIL`: `state-matrix.test.tsx`
  boot/fallback tests; `catalog-config-security.test.ts` loader failure/corrupt
  and missing `crypto.subtle` fail-closed tests.

No undefined state is reachable in the model; every state in the search matrix
is reachable from `idle`; every boot state is reached by the integration tests
above or is an immediate deterministic fallback transition (documented).
