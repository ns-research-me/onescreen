# Phase 7 — Live Deployment Validation

Tested on 2026-12-23 (UTC) from this environment. Raw probe output:
`security/reports/live-validation-probes.json` and
`security/reports/local-real-upstream-probe.json`.

## Deployments and their revision state

| Deployment | URL | Observed build | State during audit |
|---|---|---|---|
| Vercel live search | `https://onescreen-inky.vercel.app/` | `assets/index-BNBdOnMG.js` (older than `main` `9b17a1a`'s built `index-ByvlVkko.js`; API lacks newer cache/error behavior) | Reachable, **pre-fix** |
| GitHub Pages catalog copy | `https://ns-research-me.github.io/onescreen/` | `assets/index-ByvlVkko.js` + `catalog/manifest.js` + `catalog/part-0..7.js` (matches baseline `main` build) | Reachable, **pre-fix** |
| Hardened code (local) | `api/search.js` handler invoked from Node 26.15.1 with real JustWatch upstream; Vitest/jsdom for UI; built `dist` inspected | fixed tree (`index-BqyxPsJP.js`, `catalog.bin` + `manifest.json`) | Verified locally; **not redeployed** (no deployment credentials used) |

## Live headers (pre-fix deployments)

| Probe | Vercel live | GitHub Pages live |
|---|---|---|
| Status | 200 | 200 |
| `Content-Security-Policy` | **absent** | **absent** |
| `X-Frame-Options` | **absent** | **absent** |
| `X-Content-Type-Options` | **absent** | **absent** |
| `Referrer-Policy` | **absent** | **absent** |
| `Permissions-Policy` | **absent** | **absent** |
| `Access-Control-Allow-Origin` on HTML | `*` (platform) | `*` (GitHub Pages) |
| `Strict-Transport-Security` | present (Vercel, max-age 63072000) | present (GitHub, 31556952) |
| `Cache-Control` | `public, must-revalidate, max-age=0` | `max-age=600` |
| `/api/search` exists | yes | **404** (static host; expected) |

Catalog fallback on Pages currently serves the **executable** chunk scheme:
`catalog/manifest.js` and `catalog/part-0.js` returned 200 with
`window.__CATALOG_PARTS` script content. The hardened tree replaces these with
`catalog.bin` + `manifest.json` after redeploy.

## Live API behavior (pre-fix Vercel)

| Probe | Observed live result | Matches baseline finding |
|---|---|---|
| `GET /api/search?q=Interstellar&country=LB` with `Origin: https://evil.example` | `200`, `ACAO: *`, results returned | F-04 wildcard CORS |
| `OPTIONS` with evil origin | `204`, `ACAO: *`, `ACAM: GET, OPTIONS` | F-04 |
| `POST /api/search?...` | `405`, `ACAO: *` | F-04 |
| Unknown param `&cachebust=123` | `200` (accepted) | F-04/F-07 cache-key laxity |
| Duplicate `q=a&q=b` | `200`, `query: "a"` | F-04 parameter pollution |
| 500-char `q` | `200`, `query` truncated to 100 chars | F-07 silent truncation |
| `q=a%0d%0ab` | `200`, `query: "a\r\nb"` | F-07 controls accepted |
| `country=XX` | `400`, `{"error":"Unsupported country: XX"}` | expected reject (country allowlist worked) |
| Response headers on API | no CSP/XFO/nosniff/Referrer/Permissions; `Cache-Control: public` | F-06/F-05 |
| Catalog `/catalog/part-0.js` on Pages | `200` executable script | F-03 |

## Hardened handler verified locally against the real JustWatch upstream

Called `api/search.js` directly from Node (no mock fetch; real
`https://apis.justwatch.com/graphql` responses):

| Probe | Status | Time | Result |
|---|---:|---:|---|
| `q=Interstellar&country=LB` | 200 | 248 ms | 29 results; canonical JustWatch poster URLs; offer URLs HTTPS/allowlisted |
| `popular=1&country=LB` | 200 | 158 ms | 48 results |
| `popular=1&country=IN` | 200 | 155 ms | 48 results (real upstream works beyond snapshot) |
| `suggest=1&q=inter&country=LB` | 200 | 97 ms | 8 suggestions |
| Evil `Origin: https://evil.example` | 403 | 0 ms | `Origin not allowed`, no ACAO, no-store, CSP/nosniff/XFO/Vary headers |
| Allowed Pages origin with Vercel host | 200 | 352 ms | `ACAO: https://ns-research-me.github.io`, Vary Origin, CSP/nosniff/XFO, cache policy |
| `q` length 500 | 400 | 0 ms | `q must be 1-100 printable characters`, no-store |
| Unknown param `cachebust=1` | 400 | 0 ms | `Unsupported query parameter` |
| Duplicate q params | 400 | 0 ms | `Duplicate query parameter` |
| Bad country `XX` | 400 | 0 ms | `Unsupported country` |

Built `dist/` was inspected: `index.html` carries meta CSP + referrer policy;
`dist/catalog/` contains only `catalog.bin` + `manifest.json`;
`dist/assets/index-BqyxPsJP.js` is self-contained (no Google Fonts; no
executable catalog chunks). `vercel.json` headers were validated by config
tests (`X-Frame-Options: DENY`, CSP with `frame-ancestors 'none'`, nosniff,
Referrer-Policy, Permissions-Policy, COOP, HSTS, immutable assets). Local
`vite preview` does not apply `vercel.json` headers; `vercel dev`/deploy is
needed to observe them over HTTP, so this is documented as a limitation rather
than claimed as a live header test of the fixed code.

## Limitations / required follow-up

1. **Redeploy required.** Live Vercel and GitHub Pages instances were not
   updated during this audit; all live header/CORS/behavior probes above
   reflect the pre-fix builds. After merging, redeploy Vercel and GitHub Pages
   and re-run the same probes: expect CSP + XFO + nosniff + Referrer-Policy +
   Permissions-Policy on Vercel, evil origin 403, unknown/duplicate/overlong q
   400, `catalog.bin`/`manifest.json` on Pages (no JS chunk), and 404 for old
   `part-*.js` once replaced.
2. **GitHub Pages cannot set HTTP headers.** Even after redeploy, Pages will
   still lack `frame-ancestors`/X-Frame-Options/nosniff HTTP headers; meta CSP
   and referrer meta apply. This is a hosting limitation recorded in
   `SECURITY.md` and residual risks.
3. **No live fixed Vercel deployment** was possible without deployment
   credentials; local direct-handler real-upstream tests plus built-artifact
   inspection are the evidence for fixed behavior.

## Live status summary

- Deployed Vercel (pre-fix): **FAIL** header/CORS/validation checks (as
  expected from baseline findings).
- Deployed Pages (pre-fix): **FAIL** header checks; serves executable chunks.
- Local hardened handler (real upstream) + built dist + config tests: **PASS**.
- Post-deploy live verification: **pending redeploy**, scripted probes in
  `security/reports/live-validation-probes.json` can be replayed verbatim.
