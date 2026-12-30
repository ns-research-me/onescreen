# Failure-Mode Honesty Report

For each feature: the worst plausible failure, whether defenses fail safe, and
what remains. "Fail safe" means the user gets a visible error/empty/notice or a
safe fallback — never a silently wrong or unsafe answer.

| Feature | Worst plausible failure | Defenses | Fail-safe? | Residual |
|---|---|---|---|---|
| Search (live) | Upstream compromised/returns wrong title/offer; huge/slow response; fallback mislabels live trending | Normalization/caps, timeout, generic errors, per-surface source state, catalog notice, differential/state tests | **Yes** for safety/type/DoS/mislabel; **No** for upstream content truth | Silently wrong *upstream* availability is possible if JustWatch/upstream is compromised (R1) |
| Catalog fallback (Pages) | Stale or tampered snapshot shows wrong/old availability; corrupt gzip breaks search; missing rent/buy URLs | SHA-256 pin, schema, fail-closed error notice, atomic refresh, 12-country notice, staleness/differential docs | **Yes** (no partial/unverified data rendered; corrupt → error notice) | Stale data (R13) and catalog rent/buy home-page fallback; 12-country coverage |
| Watchlist | Poisoned/non-array storage crashes UI, prototype pollution, unbounded list | Typed sanitizers, caps, own-property lookup, storage health notice/reset, stateful fuzz | **Yes** | localStorage readable by same-origin scripts (R7); no cross-tab conflict resolution (last writer wins) |
| Pick for me | Repeats same title or picks empty; bias | No immediate repeat when >1, disabled when empty, unit test | **Yes** | `Math.random` is not cryptographic (not a security feature) |
| Country picker | Unsupported detected country (`CN`) or wrong country availability displayed as correct | TZ map validated against 139-country list; stored country validated; country-specific offers/caps; differential per-country; UI notice outside catalog countries | **Yes** for validation; **mostly** for correctness | Timezone/language detection is heuristic (ambiguous zones → LB or regional default); snapshot stale; live upstream truth (R1/R13) |
| Deep links | `javascript:`/`data:`/open redirect/phishing/poster beacon | HTTPS-only, pinned host allowlist, no creds/port, render-time re-sanitization, CSP, `noopener noreferrer nofollow`, `no-referrer`, React 19 guard | **Yes** against scheme/host bypass; allowed-host redirectors remain | Affiliate redirectors (R2); upstream can pick any allowlisted host |
| Trending wall | Live fails and catalog empty; wrong offers; stale; notice mislabeling | Live→catalog fallback, per-surface source/notice, caps, sanitization, state matrix tests | **Yes** | Same upstream/staleness risks |
| Filters ("Only my services" / service search) | Case/pattern mismatch or wrong filtering; huge filter | Service matching unit-tested; input clamped; filter pure | **Yes** | Provider-name pattern matching is heuristic by design |

## Top 5 residual risks ranked by consequence

1. **R1 — Silently wrong availability from trusting upstream JustWatch data.**
   A compromised/MITM'd or buggy upstream can return wrong offers with allowed
   hosts; types/schemes/caps pass. A user could be told "available on Netflix"
   when it is not. Mitigation: monitor data quality, differential/live probes,
   optional server-side allowlist/caching; accepted product trust.
2. **R2 — Allowed-host affiliate redirectors act as constrained open redirects.**
   A compromised upstream (or affiliate redirect abuse) can route users through
   `pxf.io`, `awin1.com`, etc. to another destination. Mitigation: exact-host
   allowlist, consider interstitial for redirector hosts.
3. **R13 — Snapshot staleness / 12-country catalog / rent-buy URL fallback.**
   On Pages, availability can be days old and rent/buy buttons go to the service
   home page rather than the exact title; for non-catalog countries everything
   shows as unavailable with a notice. Mitigation: periodic refresh + verify,
   notice, documented divergences; future schema for rent/buy URLs.
4. **R3 — Free-proxy cost/quota exhaustion beyond per-instance limits.**
   A distributed/rotating-IP or origin-less client can consume Vercel/JustWatch
   quota/cost; limiter is per instance. Mitigation: edge/WAF/KV limiter, billing
   alerts, runbook (b).
5. **R9/R4 — Live deployments still pre-hardening + GitHub Pages header limits.**
   Until redeployed, live Vercel/Pages keep the pre-fix CORS/headers/executable
   catalog; after redeploy, Pages still lacks HTTP framing/nosniff headers
   (meta CSP only). Mitigation: redeploy + `verify:deploy`; header-capable proxy
   for Pages if needed.

Silently wrong availability (R1/R13) intentionally outranks cosmetic/layout or
theoretical XSS risks: users act on "where to watch" answers.
