# Deployment Verification (One-Command) — Current Status

## Tool

`npm run verify:deploy` → `scripts/verify-deploy.mjs` probes both live
deployments and writes `security/reports/deploy-verification.json`. It exits 0
only when all checks pass. It is safe to run after every deploy (no mutations,
no credentials).

Checks (27): Vercel root CSP/XFO/nosniff/Referrer-Policy/Permissions-Policy/
HSTS/meta CSP; API evil-origin 403 without ACAO; Pages-origin exact ACAO;
no wildcard; nosniff; Vary: Origin; unknown/duplicate/overlong/CRLF q → 400;
bad country → 400 without detail; Pages meta CSP, no Google Fonts,
`catalog/manifest.json` + `catalog.bin` 200 with SHA field, old
`catalog/part-0.js` + `catalog/manifest.js` 404; Pages header-limitation note.

## Live result on 2026-12-25 (before redeploy): 6/27 passed, 21 failed

Report: `security/reports/deploy-verification.json`.

| Area | Live observation | Expected after redeploy |
|---|---|---|
| Vercel root headers | No CSP/XFO/nosniff/Referrer/Permissions; no meta CSP in HTML | 7/7 pass from `vercel.json` + new HTML |
| Vercel API CORS | Evil origin 200 with `ACAO: *`; Pages origin gets `*` | Evil 403 no ACAO; Pages exact ACAO; no wildcard; Vary Origin; nosniff |
| Vercel API validation | Unknown param, duplicate q, 500-char q, CRLF q all 200 | All 400 |
| Vercel bad country | 400 without `detail` | pass (already) |
| Pages HTML | No meta CSP; Google Fonts present | Meta CSP present; fonts absent |
| Pages catalog | `manifest.json` / `catalog.bin` 404; `part-0.js` / `manifest.js` 200 executable | manifest/bin 200; old chunks 404 |
| Pages headers | Host cannot set XFO/CSP HTTP headers | Documented limitation (meta CSP only) |

The live sites still run pre-hardening builds; this is **not** a claim of a
verified fixed production deploy. **To graduate:** apply the patch series, merge,
redeploy Vercel and GitHub Pages, then run `npm run verify:deploy`; all 27 checks
(including documented Pages limitation note) must pass and `live-validation`
probes in `docs/LIVE_VALIDATION.md` replayed. Keep the report artifact with the
release. If any check fails, use runbook (d) in `docs/RUNBOOKS.md`.

## Custom-domain checklist (if a CNAME/custom domain is added)

- Prefer the platform-managed domain (Vercel) with automatic TLS/HSTS; add
  DNS records exactly as Vercel/GitHub Pages instruct; verify no dangling CNAME
  to an unclaimed host and enable "Enforce HTTPS" on Pages.
- Add the custom origin to `ALLOWED_ORIGINS` (exact `https://host`) and to
  `connect-src`/CSP if the Pages copy calls the Vercel API; update
  `scripts/verify-deploy.mjs` constants and `index.html`/`vercel.json` CSP.
- Re-run `npm run verify:deploy` and add the domain-specific HSTS/TLS checks
  (e.g., `curl -I https://domain`).
- GitHub Pages custom domain takeover surface: keep the repo's Pages settings
  controlled by maintainers, remove stale CNAMEs, and verify domain ownership.

## Why deployment wasn't performed here

The GitHub token available to this session is read-only (branch creation
returned 403) and no Vercel token/project credentials were provided. Local
`vite preview` does not apply `vercel.json` headers; the hardened handler was
verified locally against real JustWatch and config/headers are covered by tests
(see `docs/LIVE_VALIDATION.md`).
