# Soak, Load & Scale Testing

## Executed here: accelerated soak + proxy load simulation

`security/soak.mts` (run via `npm run soak -- --cycles 4000 --requests 2000
--concurrency 50`) executes real hardened code paths:
`decodeCatalogGzip` (1,651 titles), `searchCatalog`, `sanitizeTitle`,
`loadWatchlist`/`loadServices`/`loadCountry` (corrupt/poisoned inputs every 50
cycles), `availabilityFor`, and `api/search.js` with mocked upstream.

Recorded in `security/reports/soak-summary.json` (2026-12-25):

| Measure | Result |
|---|---|
| Soak cycles | 4,000 cycles in 6.86 s (583 cycles/s) |
| Invariant failures | **0** (search cap ≤60, watchlist ≤200, idempotent reload, services filtered, country fallback, storage ≤512 KB, no prototype pollution) |
| Watchlist / storage size | ≤200 items; max mock storage 58,462 bytes |
| Heap | start 38.44 MB → end 54.15 MB, peak 55.22 MB (stable plateau; catalog + state resident) |
| Proxy load | 2,000 requests, concurrency 50, 111 ms → **18,006 req/s** in-process, all 200 |
| Same-IP burst (100 requests) | **60×200 + 40×429** (per-instance limiter exact) |
| Upstream calls | 2,060 (2,000 load + 60 burst) |

## Honest wall-clock limitation

The accelerated soak is **not** a 4-hour / 8-hour / 24-hour wall-clock browser
soak. Those cannot be executed inside a single audit session; instead:

- `.github/workflows/nightly.yml` runs the attack harness (3 passes),
  grammar/schema fuzz (79 families), a larger accelerated soak
  (`--cycles 8000 --requests 5000 --concurrency 100`), and uploads
  `security/reports/*.json` for 30-day trend/corpus retention.
- Weekly e2e/soak scheduling (Playwright/browser, 4h+) and a 24h quarterly
  soak are defined in `docs/GAME_DAY_CALENDAR.md` as standing work items, not
  claimed as executed.
- No headless browser (Playwright) is installed in this environment; cross-
  browser/mobile viewport and real-tab multi-hour memory profiling remain a
  scheduled gap. jsdom integration tests + the accelerated state soak cover
  logic/state invariants; CSS responsive rules were reviewed statically.

## Load / scale tools

- **k6 script**: `security/load/k6-proxy.js` provided for external load testing
  (`k6 run -e BASE_URL=... security/load/k6-proxy.js`). Not executed here
  because k6 is not installed; the executed Node simulation above is the
  evidence for this session.
- **Catalog scale**: 1,651 titles (>1,000 target); full snapshot verified load
  ~64 ms.
- **Large watchlist**: capped at 200; stateful fuzz exercises 400×20 actions
  and caps; soak reloads a full watchlist repeatedly.
- **Multi-device/mobile**: responsive CSS exists; viewport E2E not executed
  (Playwright gap above); API/auth is device-agnostic (no accounts).

## Nightly corpus accumulation

Nightly workflow uploads JSON evidence per run keyed by `github.run_id`;
downstream trend comparison uses `scripts/metrics.mjs`. Automatic GitHub Issue
filing on failure is not enabled (would require `issues: write`); on-call
triage uses the runbook triggers in `docs/RUNBOOKS.md`. This is a documented
automation gap, not a silent skip.
