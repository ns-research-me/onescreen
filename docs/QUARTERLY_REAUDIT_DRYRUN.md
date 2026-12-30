# Quarterly Re-Audit Dry Run (generated)

Generated: 2026-12-25T19:07:07.156Z by `node scripts/quarterly-dryrun.mjs`.

This dry run proves the standing quarterly procedure produces concrete work
from current artifacts and the living risk register without a new prompt.
It produced **6 actionable items**:

| Priority | Area | Work item | Owner |
|---|---|---|---|
| P0 | risk | Open risk R9: Live deployments still pre-hardening (Vercel + Pages) and gh-pages branch stale — decide/close or renew; owner deployer / repository maintainer; review 2027-01-15. | deployer / repository maintainer |
| P1 | risk | Open risk R10: Dependency / CI supply-chain compromise; workflow not yet run on GitHub — decide/close or renew; owner repository maintainer (ns-research-me); review 2027-01-31. | repository maintainer (ns-research-me) |
| P1 | risk | Open risk R14: Wall-clock 4h/8h/24h soak and real-browser/mobile/k6 E2E not executed in-session — decide/close or renew; owner QA / repository maintainer; review 2027-01-31. | QA / repository maintainer |
| P2 | attack-program | Payload family growth gap: 191/500 families (gap 309); add new families via weekly persona rotation. | security maintainer |
| P0 | deploy | Live deploy verification failing 21/27 checks — redeploy and re-run npm run verify:deploy. | deployer |
| P2 | calendar | Schedule next weekly persona rotation, monthly chaos game day and quarterly full re-audit per docs/GAME_DAY_CALENDAR.md; confirm register review dates. | repo maintainer |

Execution of these items is the next round/game days on the calendar; the
dry run itself only generates and stores the worklist.
