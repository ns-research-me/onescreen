#!/usr/bin/env node
// Handoff / local reproduction command: regenerates the local security
// evidence from a clean checkout after `npm ci`.
//   npm run audit            # local regime + attack report + short soak + metrics
//   npm run audit -- --live  # also probe live deployments (needs network)
// External scanners (Semgrep/gitleaks) are run by CI; this script auto-detects
// them on PATH and otherwise records a stated skip (never a silent skip).
import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const live = process.argv.includes('--live')
let failed = false

function run(label, args, { optional = false, timeout = 300_000 } = {}) {
  process.stdout.write(`[audit] ${label} ... `)
  const started = Date.now()
  const r = spawnSync(process.execPath, args, { cwd: ROOT, encoding: 'utf8', timeout })
  const ok = r.status === 0
  console.log(`${ok ? 'PASS' : 'FAIL'} (${((Date.now() - started) / 1000).toFixed(1)}s)`)
  if (!ok) {
    if (!optional) failed = true
    const tail = `${r.stdout ?? ''}${r.stderr ?? ''}`.split(/\r?\n/).filter(Boolean).slice(-12).join('\n')
    if (tail) console.log(tail)
  }
  return ok
}

run('regime (catalog verify, build, bundle budget, 136 security tests, attack passes)', ['scripts/audit-regime.mjs'])
run('3-pass attack harness report', ['node_modules/tsx/dist/cli.mjs', 'security/attack-harness.mts'])
run('grammar/schema fuzz (JustWatch response families)', ['node_modules/tsx/dist/cli.mjs', 'security/grammar-fuzz.mts'])
run('accelerated soak + proxy load simulation', ['node_modules/tsx/dist/cli.mjs', 'security/soak.mts', '--cycles', '4000', '--requests', '2000', '--concurrency', '50'])
run('mutation evidence exists (run `npm run mutation` to refresh; 95s)', ['-e', "const fs=require('fs');const p='security/reports/mutation-results.json';if(!fs.existsSync(p)){console.error('missing '+p);process.exit(1)};const j=JSON.parse(fs.readFileSync(p));if(j.overall.pct<95)process.exit(1);console.log('mutation score',j.overall.pct+'%')"])
run('meta-audit evidence exists (run `npm run meta-audit` to refresh; 90s)', ['-e', "const fs=require('fs');const p='security/reports/meta-audit-results.json';if(!fs.existsSync(p)){console.error('missing '+p);process.exit(1)};const j=JSON.parse(fs.readFileSync(p));if(j.overall.pct<90)process.exit(1);console.log('meta-audit caught',j.overall.pct+'%')"])
if (live) {
  run('live deployment verification', ['scripts/verify-deploy.mjs'], { optional: false })
} else {
  console.log('[audit] live deployment verification ... SKIPPED (no --live flag; run `npm run verify:deploy` separately)')
}
for (const [tool, args] of [['semgrep', ['--version']], ['gitleaks', ['version']]]) {
  const probe = spawnSync(tool, args, { encoding: 'utf8', shell: process.platform === 'win32' })
  if (probe.status === 0) {
    console.log(`[audit] external tool ${tool}: available (run via CI or npm scripts: semgrep/gitleaks configured in .github/workflows/security.yml)`)
  } else {
    console.log(`[audit] external tool ${tool}: SKIPPED (not on PATH in this environment; CI installs pinned ${tool})`)
  }
}
run('regenerate metrics artifact', ['scripts/metrics.mjs'])
if (!existsSync(join(ROOT, 'security/reports/attack-results.json'))) failed = true
console.log(failed ? '\n[audit] FAILED — see output above' : '\n[audit] all local audit evidence regenerated successfully')
if (failed) process.exitCode = 1
