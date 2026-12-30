# Differential Testing — Four Implementations + Live Probe

## Deterministic four-way differential (CI gate)

`security/tests/differential.test.ts` compares four independently derived
"where can I watch this" results over one controlled fixture:

1. **Reference oracle** — hand-written expected availability from the fixture
   definition (provider, kind, URL per title/country), independent of the app
   code paths.
2. **Live proxy** — real `api/search.js` handler with mocked JustWatch
   upstream, then client `parseLivePayload` → `Title`.
3. **Catalog snapshot** — fixture converted through the real
   `validateCatalogRaw` → `titlesFromCatalog` → `searchCatalog` /
   `availabilityFor` path.
4. **Trending wall** — live `popular=1` proxy path and catalog snapshot order.

Queries: `interstellar`, `inception`, `matrix`, `zzzz`; countries: `LB`, `US`,
`IN`. Results:

- **Zero unexplained divergences**: for every shared title/country, live and
  oracle agree exactly on stream/rent/buy offers; catalog agrees on stream
  offers and provider/kind for rent/buy; posters agree after canonical
  sanitization; sets of matching title ids agree. 12 comparisons across shared
  cases + trending/popularity checks.
- **Intentional divergences (documented + asserted)**:
  1. Ranking: live/upstream order for `interstellar` is
     `[Interstellar: The Science, Interstellar]`; catalog ranks exact match
     first `[Interstellar, Interstellar: The Science]`; oracle agrees with
     catalog relevance. Title sets identical.
  2. 12-country catalog: for `IN`, catalog returns matching titles with empty
     availability (and App displays the 12-country notice), live returns real
     IN offers.
  3. Catalog rent/buy URLs: snapshot contract stores deep-link URLs for stream
     offers only; rent/buy entries have `url: null` (UI falls back to service
     homeUrl). Explicit test asserts the divergence and oracle URLs.
- **Trending wall**: live popular order equals catalog snapshot order equals
  oracle popularity order `[tm2, tm1, tm3, tm4]` in the fixture; offers match.

## Live probe (non-deterministic, documented)

`security/reports/live-differential-probe.json` compares snapshot `LB`/`US`
stream providers against the hardened local handler calling **real JustWatch**
on 2026-12-25 for `Interstellar`, `Inception`, `The Matrix`, `Parasite`:

- US: stream provider set matched for **4/4** probe titles.
- LB: stream provider set differed for **4/4** probe titles (snapshot generated
  2026-12-14; live availability changed in 11 days).

This is expected snapshot staleness, not an implementation divergence; the
snapshot refresh script + `verify:catalog` are the operational control. The
CI gate is the deterministic fixture test so it never flakes on upstream data.

## What is not compared

- Live JustWatch `IN` countries vs snapshot (snapshot carries 12 countries by
  design; fixture covers IN).
- Exact ranking between live and catalog (intentional difference; sets checked).
- Non-stream deep link URLs in current snapshot (known limitation; fixture test
  asserts fallback behavior).
