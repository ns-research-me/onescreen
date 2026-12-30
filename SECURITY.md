# Security Policy — OneScreen

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the repository maintainer
(`ns-research-me`) via GitHub Security Advisories ("Report a vulnerability" on
the repository's Security tab). Include the affected commit/deployment, a
minimal reproduction, and impact. Do not open a public issue with exploit
details before a fix is available. We aim to acknowledge reports within
3 business days.

## Supported versions

Only the `main` branch and deployments built from it are supported.
The `gh-pages` branch is a legacy deployment artifact and is not a supported
source tree (it still contains an old TMDB prototype; see
`docs/GIT_HISTORY_SECRET_SCAN.md`).

## Security model (what OneScreen does and does not trust)

OneScreen is a static React app plus one Vercel serverless proxy.

- **Untrusted inputs:** user search text, URL query parameters, `Origin`
  headers, `localStorage` values, JustWatch GraphQL responses, and the
  committed catalog snapshot bytes.
- **Fixed upstream:** `api/search.js` only talks to
  `https://apis.justwatch.com/graphql`. It is not an open URL proxy.
- **Fail-closed policy:** invalid search queries, countries, origins and
  provider URLs are rejected or dropped (`null`), never passed through.
- **Catalog snapshot:** data, never executable script. `manifest.json` +
  `catalog.bin` are fetched, SHA-256 verified against the hash compiled into
  the app bundle, decompressed with a hard output cap, and strictly
  schema-validated before UI state is built.
- **URL policy:** provider deep links must be HTTPS on a pinned provider
  host allowlist, with no credentials and only the default port. Legacy
  `http:` provider links are upgraded to `https:`; unknown hosts are dropped
  (the UI falls back to the service home page or shows a non-clickable badge).
  Posters are rebuilt as `https://images.justwatch.com/poster/<digits>/s592/poster.jpg`.
- **Rendering:** React text nodes only. No `dangerouslySetInnerHTML`, no
  dynamic script loading for data, no `eval`/`new Function`. All external
  anchors use `target="_blank"` with `rel="noopener noreferrer nofollow"` and
  `referrerPolicy="no-referrer"`.
- **Network egress at runtime:** same-origin `/api/search`, catalog fetch from
  the same origin, `https://onescreen-inky.vercel.app` (only when the Pages
  build sets `VITE_API_BASE`), and `https://images.justwatch.com` posters.
  Google Fonts was removed so no third-party CSS/font request is made.
- **State:** `localStorage` holds only non-secret preferences/watchlist. It is
  fully re-validated on load; malformed values fall back safely and cannot
  trigger prototype pollution or crashes.

## Deploying securely

### Vercel (live search)

`vercel.json` sets CSP, `X-Frame-Options: DENY` (plus `frame-ancestors 'none'`),
`X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`,
`Cross-Origin-Opener-Policy`, HSTS, long-lived asset caching, and a 10 s
function `maxDuration`. The API handler additionally sets no-store error
caching, `Vary: Origin`, restrictive CORS, and a per-instance rate limit.

Environment variables (all optional):

- `ALLOWED_ORIGINS`: comma-separated exact HTTPS origins allowed to call
  `/api/search` cross-origin. Same-origin requests and
  `https://ns-research-me.github.io` are allowed by default.
- `RATE_LIMIT_MAX` / `RATE_LIMIT_WINDOW_MS`: tune the per-instance limit
  (defaults: 60 requests per 60 s per client IP).

After deploying, verify headers on `/` and `/api/search` (CSP present,
no wildcard ACAO, disallowed origins get 403). The current hosted Vercel
deployment predates the hardening commit; redeploy is required to pick it up
(see `docs/LIVE_VALIDATION.md`).

### GitHub Pages (catalog fallback)

GitHub Pages cannot send custom HTTP headers. The built HTML therefore carries
a `<meta http-equiv="Content-Security-Policy">` (strict `script-src 'self'`,
`object-src 'none'`, `base-uri 'none'`, `form-action 'none'`, limited
`connect-src`/`img-src`) and a referrer meta tag. **Residual limitation:**
`frame-ancestors`/`X-Frame-Options` and `nosniff` cannot be enforced by meta
tags on Pages, so clickjacking protection there is best-effort; front it with
a header-capable CDN/proxy if that matters for your deployment.

If a Pages build should call the Vercel API, build with
`VITE_API_BASE=https://onescreen-inky.vercel.app` (validated: HTTPS origins
only, or localhost in dev; invalid values are ignored and the app falls back to
same-origin/catalog mode).

## Security verification commands

```bash
npm ci
npm run verify:catalog      # offline SHA-256 + schema check of the snapshot
npm run build               # tsc -b && vite build
npm run test:security       # permanent suite: unit, regression, differential, state matrices, fuzz/property/stateful/concurrency, attack suite
npm run security:attack     # 3 full passes, writes security/reports/attack-results.json
npm run audit:full          # regime + attack + grammar fuzz + soak + mutation + meta-audit + metrics
npm audit --audit-level=high
```

Current test/metrics counts are regenerated into `security/reports/metrics.json`
by `npm run metrics` (the suite grows each round; no hard-coded count here).

CI (`.github/workflows/security.yml`) runs the above plus Semgrep
(`p/javascript`, `p/typescript`, `security/semgrep/rules.yml`) and gitleaks
(full git history, SHA-256-verified binary). Every action is pinned by commit
SHA and the workflow has read-only permissions.

## Residual risks (honest list)

See `docs/REAUDIT_REPORT.md` and the living owner/review-date register
`docs/RISK_REGISTER.md` (`security/risk-register.json`) for details. Summary:

1. **Upstream data is trusted for content.** JustWatch is an unauthenticated
   third party; a compromised upstream can still choose any *allowlisted*
   provider host, title text, and poster id (scheme/host/type/caps are
   enforced, but content truth is not verifiable).
2. **Allowlisted affiliate redirectors.** Some legitimate JustWatch links use
   redirectors (`crunchyroll.pxf.io`, `awin1.com`, `tradedoubler.com`,
   `disneyplus.bn5x.net`, `onelink.me`, `app.link`). A compromised upstream
   could abuse an allowed redirector to reach another site.
3. **Free proxy abuse.** Rate limiting is per serverless instance and
   in-memory; distributed clients changing IPs, cold starts, and origin-less
   `curl` traffic can still consume JustWatch quota. Use Vercel WAF/edge rate
   limiting for hard guarantees.
4. **GitHub Pages headers.** Meta CSP is not a full substitute for HTTP
   headers (clickjacking/nosniff limitations above).
5. **Inline style attribute.** CSP allows `style-src 'unsafe-inline'` because
   React uses a few dynamic inline styles for service colors; scripts remain
   strictly `'self'`.
6. **Client-side storage is not a trust boundary.** Anyone with same-origin
   script execution can read the watchlist/services preferences; no secrets
   or credentials are stored.
7. **Live deployments were not redeployed by this audit** (no deployment
   credentials were used). Live probes document the pre-fix posture and the
   hardened handler was verified locally against real JustWatch.
8. **Dependency/tooling supply chain.** Lockfile integrity, `npm audit`, OSV,
   pinned CI actions and checksum-verified gitleaks reduce but do not
   eliminate npm registry / CI compromise risk.
9. **Allowlist maintenance.** New providers outside the pinned host allowlist
   fail closed: their deep links render non-clickable / fall back to the
   service home page until the allowlist is updated.
