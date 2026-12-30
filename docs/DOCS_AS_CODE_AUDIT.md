# Docs-as-Code Audit — Claims vs Behavior

| Claim / doc location | Checked behavior | Result |
|---|---|---|
| README clone URL (`Nibalslim/onescreen`) | Target repo is `ns-research-me/onescreen` | **Drift found (R2-DOC-01)** → corrected to `ns-research-me/onescreen.git` |
| README "live search uses `api/search.js`; no key/env needed" | Handler fixed JustWatch target, optional `ALLOWED_ORIGINS`/rate env only; no required env | Accurate; optional env documented in `SECURITY.md` |
| README "catalog fallback searches baked snapshot (`public/catalog/`)" | New data-only `catalog.bin` + `manifest.json`; refresh section updated | Accurate after doc update |
| README "GitHub Pages can't run server code; displays fallback note" | `activeSource === 'catalog'` notice + search failure fallback; R2-BUG-03/04 fixed notice mislabeling | Accurate after fix |
| README "Node 18+" | Vite 6 supports Node 18+; CI uses Node 22; tested Node 26 | Accurate (CI pins 22 for reproducibility) |
| README "No passwords; watching in provider app" | App never asks auth; links are HTTPS allowlisted; no credentials stored | Accurate |
| README "npm run test:security / security:attack" commands | Scripts exist and were executed | Accurate; expanded with audit/mutation/meta/soak/deploy commands |
| README live URLs | Reachable, but still pre-hardening builds | **Deployment drift** documented in README/SECURITY/LIVE_VALIDATION/DEPLOY_VERIFICATION (R9) |
| `SECURITY.md` 117-test suite count | Suite grew to 136 after Round 2–4 tests | **Minor count drift** → SECURITY.md updated to avoid a hard-coded count (current count in metrics); found during this audit |
| `SECURITY.md` residual list | Still accurate; register adds owners/review dates | Updated cross-reference to `RISK_REGISTER.md` |
| `api/search.js` header comment usage/response shape | Matches implemented routes/shape | Accurate |
| `docs/DEVELOPER_SECURITY_GUIDE.md` catalog format/commands | Matches `catalog.bin` + manifest + `verify:catalog`; expanded DoD/standing program | Accurate after additions |
| `docs/LIVE_VALIDATION.md` deployed build state | Re-probed 2026-12-25: Vercel/Pages still pre-fix (`ACAO:*`, no CSP, old catalog chunks) | Accurate; `verify:deploy` 6/27 records it |

Doc drift findings this round: clone URL (fixed), test-count drift in SECURITY.md
(fixed), missing operational docs/commands (added). No remaining claim conflicts
with observed behavior; live-deploy gap is an operational status, tracked as R9.
