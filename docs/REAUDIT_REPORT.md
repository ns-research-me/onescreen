# Phase 6 — Re-Audit Report & Residual Risk Register (Round 1)

> Rounds 2–6 updates: [`ROUNDS_2_6_VERIFICATION.md`](ROUNDS_2_6_VERIFICATION.md),
> [`RISK_REGISTER.md`](RISK_REGISTER.md), [`FORTRESS_SCORECARD_V2.md`](FORTRESS_SCORECARD_V2.md).

Re-audit run after all fixes and docs were assembled (final gate run also
repeated after the commit series; see `security/reports/` for machine output).

## Re-audit results

| Gate / check | Result |
|---|---|
| Phase-2 static checklist (XSS sinks, schemes, injection, SSRF/CORS, localStorage, deep links, supply chain, config, info leaks) | **PASS** — 0 unresolved source findings; all original files + added files reviewed (`COVERAGE_LEDGER.md`) |
| Semgrep 1.190.0 `p/javascript` + `p/typescript` + 7 custom rules | **PASS** — 81 rules, 24 targets, **0 findings**; custom config validates |
| gitleaks 8.30.1 full history (all refs) + working tree | **PASS** — **0 leaks** (pre-commit history 71 non-merge commits/2.51 MB, tree 878,975 B; post-commit 78 non-merge commits/3.17 MB, tree ~1.02 MB) |
| `npm audit --audit-level=high` | **PASS** — **0 vulnerabilities** (206 packages) |
| OSV querybatch | **PASS** — 206 package@version queries, **0 vulnerabilities** |
| `npm run verify:catalog` | **PASS** — 1,651 titles, 207 providers, 539,598 B, SHA-256 `37ad562c…` |
| Production build `tsc -b && vite build` | **PASS** — exit 0; JS 279,827 B (gzip 87,286 B), CSS 22,414 B, HTML 1,531 B; `dist/catalog` only `catalog.bin` + `manifest.json` |
| Permanent security suite (`npm run test:security`) | **PASS** — **117/117 tests** in 6 files (~4.5 s) including attack suite |
| Attack harness 3 passes (`npm run security:attack`) | **PASS** — 3/3 consecutive zero-survivor passes; 10,761 payloads; 0 survivors |
| Mutation verification | **PASS** — 7/7 reintroduced pre-fix behaviors detected by regression tests |
| CI workflow config | **PASS** locally — SHA-pinned actions, read-only perms, all required jobs/steps verified; workflow execution on GitHub pending push (not run here) |
| Live deployments | **Documented limitation** — pre-fix builds probed; hardened handler verified locally with real JustWatch; redeploy required |

**New findings during re-audit:** none in hardened source. Two test/harness
self-corrections (not product vulnerabilities) were made during harness
development: a country payload `LB%0A` is legitimately trimmed/accepted as
`LB`, and a harness regex matched `globalThis` for `glob`. Both were corrected
in tests; no product weakness.

## Performance gate

All Phase-0 required benchmarks within 10% of baseline:

- Bundle JS: **+6.73% raw / +7.21% gzip** (HTML +8.35%; CSS unchanged).
- Client catalog search (same-process A/B): **+0.3% to +2.1%**.
- Proxy real-upstream search median: **−2.0%** (89.6 ms vs 91.4 ms);
  popular median **−0.4%** (104.0 ms vs 104.4 ms).
- Catalog transfer bytes: **−25.1%** (720,702 → 539,824 B).

Disclosed additional cost: complete snapshot verification (manifest pin +
SHA-256 + bounded streaming decompress + strict schema) is **64.0 ms** vs
**43.0 ms** baseline browser-equivalent compute (**+21 ms, +49%**, one-time
per page session); mock-only handler overhead is +0.02–0.06 ms/request
(relative >10% on a sub-0.1 ms microbenchmark, negligible end-to-end). Both
are deliberate security trade-offs, not hidden.

## Residual risk register (honest, not eliminated)

| # | Residual risk | Why it remains | Mitigation / recommendation |
|---|---|---|---|
| R1 | **Upstream JustWatch content trust** | Unauthenticated third-party GraphQL; a compromised upstream controls title/overview text, rating/year, provider names, poster ids, and which *allowlisted* host/link is returned. Types/schemes/hosts/caps are enforced; truth of content is not. | Accept as product trust assumption; monitor data quality; optional future: server-side allowlist/signature or cached canonical mapping. |
| R2 | **Allowlisted affiliate redirectors / allowed-host open redirects** | Legitimate JustWatch links use redirect networks (`crunchyroll.pxf.io`, `awin1.com`, `tradedoubler.com`, `disneyplus.bn5x.net`, `onelink.me`, `app.link`, `9now.app.link`). A compromised upstream can pick an allowed redirector URL with an arbitrary destination. | Exact-host allowlist narrows attack surface; strip tracking; consider interstitial/outbound warning or an interstitial redirect page for redirector hosts; periodic host review. |
| R3 | **Free proxy abuse / distributed quota exhaustion** | In-memory per-instance fixed-window limiter; cold starts/multiple Vercel instances and botnets with many IPs or origin-less clients can still spend JustWatch quota; no-Origin requests are allowed for same-origin/curl use; edge cache reduces repeat calls. | Add Vercel WAF/Edge Config rate limiting or a shared Redis/KV limiter; restrict origin-less requests or require signed same-origin token if abuse occurs; monitor JustWatch usage/costs. |
| R4 | **GitHub Pages header limitations** | Static host cannot send custom HTTP headers; meta CSP can enforce `script-src`/`object-src`/`connect-src`/`img-src`/`frame-src` restrictions but **not** `frame-ancestors`, `X-Frame-Options`, `nosniff`, or `Permissions-Policy`. | Use Vercel/custom CDN in front of Pages if clickjacking protection is required; avoid embedding sensitive actions in framed context; documented in `SECURITY.md`. |
| R5 | **CSP `style-src 'unsafe-inline'`** | React inline `style` props for dynamic service colors require inline style attributes; scripts are strictly `'self'`, no `unsafe-eval`. | CSS remains script-safe; could migrate dynamic colors to CSS custom properties/classes and drop `'unsafe-inline'`; style injection impact is limited (no script execution). |
| R6 | **Upstream poster CDN privacy** | Posters load directly from `https://images.justwatch.com`; request reveals user IP/User-Agent and poster/title interest to JustWatch; referrer is suppressed via `referrerPolicy=no-referrer` and CSP pins host. | Accept product dependency; image proxy/CDN could hide client IP if stronger privacy required. |
| R7 | **Client-side storage is not confidential** | Watchlist/services/country in `localStorage` are readable by any same-origin script/XSS/extension; no secrets stored, integrity validation is defense against crashes/prototype/URL poisoning, not tamper-proof storage. | Do not store tokens/PII; treat as untrusted on every load (implemented). |
| R8 | **Allowlist maintenance / functional fail-closed** | New providers/country hosts outside the 244-host/79-suffix allowlist have deep links dropped (fallback home/badge). Redirectors/regional hosts require review. | Follow developer guide when adding providers; monitor dropped-link rates; never wildcard shared hosting. |
| R9 | **Deployment drift / not yet redeployed** | Hardened code is committed locally/PR; live Vercel (`index-BNBdOnMG.js`) and Pages (old executable chunks) remain pre-fix until deployment; `gh-pages` branch still legacy. | Redeploy Vercel + Pages after merge; delete/update `gh-pages` branch; replay `LIVE_VALIDATION.md` probes post-deploy. |
| R10 | **Dependency / CI supply chain** | Lockfile integrity, `npm ci`, audit/OSV, SHA-pinned actions, checksum-verified gitleaks reduce but cannot eliminate npm/action/binary compromise; CI workflow not executed on GitHub in this offline engagement. | Enable Dependabot/Renovate, branch protection, required checks, npm provenance where possible; review action SHA updates deliberately. |
| R11 | **React 19 `javascript:` handling is runtime-specific** | Baseline React 19 rewrote `javascript:` hrefs to a `javascript:throw …` guard (click error, not payload execution); older React/other renderers would execute. Fixed app has explicit allowlist policy independent of React behavior. | Keep `sanitizeProviderUrl` at render + tests; avoid downgrading React without rerunning suite; CSP would also block inline script if `script-src` stays strict. |
| R12 | **No global DoS protection against very large legitimate responses / CDN cost** | Client caps response/query/snapshot sizes; API rate limits per instance; Vercel function `maxDuration` 10 s; however a determined attacker with many IPs can still incur platform bandwidth/cost (bounded by caching). | Platform WAF/edge limits, billing alerts; cache `s-maxage` already on validated responses. |

## Conclusion

All source-level findings are fixed with defense-in-depth, regression tests and
mutation proof; the hardened tree re-audits clean under Semgrep, gitleaks,
npm audit, OSV, the offline catalog verifier, the 117-test security suite and
the 3-pass attack harness. OneScreen is materially hardened, not "100%
penetration-proof"; residual risks above require operational decisions
(redeploy, edge rate limiting, Pages header strategy, upstream trust).
