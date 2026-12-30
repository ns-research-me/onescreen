# Living Risk Register

Owner/review-date tracked in `security/risk-register.json`; surfaced every
quarter by `scripts/quarterly-dryrun.mjs` and the procedure in
`docs/GAME_DAY_CALENDAR.md`. Risks never expire silently: overdue review dates
create a forced decision item (mitigate / accept / renew).

| ID | Risk | Consequence rank | Status | Owner | Review date | Mitigation / reference |
|---|---|---:|---|---|---|---|
| R1 | Upstream JustWatch content trust | 1 | accepted | repo maintainer | 2027-03-31 | Strict type/scheme/host/cap policy; content truth not verifiable |
| R2 | Allowlisted affiliate redirectors (open redirect by allowed host) | 2 | accepted | repo maintainer | 2027-03-31 | Exact-host allowlist; future interstitial/tightening |
| R13 | Snapshot staleness / 12-country coverage / rent-buy URL fallback | 2 | accepted | repo maintainer | 2027-01-31 | UI notice, documented divergences, refresh + verify:catalog |
| R3 | Distributed free-proxy abuse / Vercel cost | 3 | accepted | operations | 2027-01-31 | Per-instance limiter + cache + CORS; WAF/edge/KV recommended |
| R4 | GitHub Pages header limitations | 4 | accepted | repo maintainer | 2027-03-31 | Meta CSP; header-capable proxy if needed |
| R9 | Live deployments still pre-hardening | 5 | **open** | deployer | 2027-01-15 | Apply patches, redeploy, `npm run verify:deploy` |
| R10 | Dependency/CI supply chain; workflow not yet run on GitHub | 6 | **open** | repo maintainer | 2027-01-31 | Lockfile/audit/OSV/SHA pins; enable Dependabot/branch protection |
| R7 | localStorage not confidential | 7 | accepted | frontend maintainer | 2027-03-31 | No secrets; full revalidation; health notice |
| R5 | CSP `style-src 'unsafe-inline'` | 8 | accepted | frontend maintainer | 2027-03-31 | Scripts strict 'self'; migrate inline colors |
| R14 | Wall-clock soak / browser E2E gap | 8 | **open** | QA | 2027-01-31 | Nightly accelerated soak; scheduled browser game day |
| R6 | Poster CDN sees client IP | 9 | accepted | privacy owner | 2027-03-31 | no-referrer, CSP pin; image proxy option |
| R8 | Allowlist maintenance / fail-closed new providers | 10 | accepted | repo maintainer | 2027-03-31 | Developer guide process |
| R11 | React-specific `javascript:` behavior | 11 | accepted | frontend maintainer | 2027-03-31 | Explicit URL policy + CSP independent of React |
| R12 | CDN/platform cost bounded by cache | 12 | accepted | operations | 2027-01-31 | Cache + WAF + billing alerts |
| R15 | Nightly auto-issue/corpus DB not wired | 13 | accepted | repo maintainer | 2027-01-31 | Artifact retention + runbook triage |

Top 5 by consequence: R1 (wrong/poisoned upstream availability), R2
(redirector abuse), R13 (stale/wrong availability or missing rent/buy links),
R3 (cost/DoS), R4 (Pages framing). Failure-mode analysis per feature is in
`docs/FAILURE_MODE_HONESTY.md`.
