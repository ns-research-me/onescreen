#!/usr/bin/env node
// One-command local regime used by developers, CI and the seeded-fault
// meta-audit: catalog verify -> typecheck/build -> bundle budget -> full
// security/attack suite. External-tool scans (Semgrep/gitleaks) are run by
// scripts/audit.mjs when available.
import { spawnSync } from 'node:child_process'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const steps = [
  ['verify catalog', ['scripts/verify-catalog.mjs']],
  ['typecheck (tsc -b)', ['node_modules/typescript/bin/tsc', '-b']],
  ['production build', ['node_modules/vite/bin/vite.js', 'build']],
  ['bundle budget', ['scripts/check-bundle-budget.mjs']],
  ['security suite + attack passes', ['node_modules/vitest/vitest.mjs', 'run', 'security/tests', '--reporter=dot']],
]

for (const [name, args] of steps) {
  process.stdout.write(`[audit-regime] ${name} ... `)
  const r = spawnSync(process.execPath, args, { cwd: ROOT, encoding: 'utf8', timeout: 240_000 })
  const ok = r.status === 0
  console.log(ok ? 'PASS' : `FAIL (exit ${r.status})`)
  if (!ok) {
    if (r.stdout) process.stdout.write(r.stdout.split(/\r?\n/).slice(-40).join('\n') + '\n')
    if (r.stderr) process.stdout.write(r.stderr.split(/\r?\n/).slice(-40).join('\n') + '\n')
    process.exit(1)
  }
}
console.log('[audit-regime] all local regime steps passed')
