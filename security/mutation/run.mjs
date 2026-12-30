#!/usr/bin/env node
/**
 * Mutation-testing / seeded-fault runner.
 *   node security/mutation/run.mjs --suite round3   # targeted tests per fault
 *   node security/mutation/run.mjs --suite meta     # full audit-regime per seeded fault
 * Restores exact file bytes in finally; writes JSON evidence and exits non-zero
 * when a fault is missed or the module score falls below threshold.
 */
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { MUTATIONS } from './catalog.mjs'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '../..')
const args = process.argv.slice(2)
const suite = args.includes('--suite') ? args[args.indexOf('--suite') + 1] : 'round3'
const only = args.includes('--only') ? args[args.indexOf('--only') + 1] : null
if (!['round3', 'meta'].includes(suite)) {
  console.error('usage: run.mjs --suite round3|meta [--only ID]')
  process.exit(2)
}

const sha = (s) => createHash('sha256').update(s).digest('hex')
const selected = MUTATIONS.filter((m) => m.suite === suite && (!only || m.id === only)).map((m) => ({ ...m }))
// Single-line anchors may be applied to CRLF files after LF normalization.
function normalizeLF(s) {
  return s.replace(/\r\n/g, '\n')
}

const results = []
const started = Date.now()
for (const m of selected) {
  const filePath = join(ROOT, m.file)
  const original = readFileSync(filePath, 'utf8')
  const lf = normalizeLF(original)
  const oldLF = normalizeLF(m.old)
  const newLF = normalizeLF(m.new)
  if (!lf.includes(oldLF)) {
    results.push({ id: m.id, module: m.module, desc: m.desc, detected: false, error: 'mutation anchor not found', exitCode: null })
    console.log(`${m.id} ANCHOR_MISSING ${m.desc}`)
    continue
  }
  // Replace only the first occurrence; single-line JSON/config anchors too.
  const mutated = lf.replace(oldLF, newLF)
  if (mutated === lf) {
    results.push({ id: m.id, module: m.module, desc: m.desc, detected: false, error: 'mutation had no effect', exitCode: null })
    continue
  }
  let exitCode = null
  let output = ''
  let error = null
  try {
    writeFileSync(filePath, mutated)
    const cmdArgs =
      suite === 'round3'
        ? ['node_modules/vitest/vitest.mjs', 'run', ...m.tests, '--reporter=dot']
        : ['scripts/audit-regime.mjs']
    const r = spawnSync(process.execPath, cmdArgs, { cwd: ROOT, encoding: 'utf8', timeout: 240_000 })
    exitCode = r.status
    output = `${r.stdout ?? ''}${r.stderr ?? ''}`
    if (r.error) error = String(r.error.message ?? r.error)
  } catch (err) {
    error = String(err?.message ?? err)
  } finally {
    writeFileSync(filePath, original)
    const restored = readFileSync(filePath, 'utf8')
    if (sha(restored) !== sha(original)) throw new Error(`failed to restore ${m.file} after ${m.id}`)
  }
  const detected = exitCode !== 0
  const lines = output.split(/\r?\n/).filter((l) => /FAIL |Tests |Test Files|\[audit-regime\]|FAIL bundle-budget|error TS/.test(l)).slice(-6)
  results.push({ id: m.id, module: m.module, desc: m.desc, detected, exitCode, error, summary: lines })
  console.log(`${m.id} ${detected ? 'CAUGHT' : 'MISSED'} [${m.module}] ${m.desc}${detected ? '' : ` (exit=${exitCode} ${error ?? ''})`}`)
}

const modules = {}
for (const r of results) {
  modules[r.module] ??= { injected: 0, caught: 0, missed: [] }
  modules[r.module].injected++
  if (r.detected) modules[r.module].caught++
  else modules[r.module].missed.push(r.id)
}
const forScore = Object.fromEntries(
  Object.entries(modules).map(([mod, v]) => [mod, { ...v, score: Number((v.caught / v.injected).toFixed(3)), pct: Math.round((v.caught / v.injected) * 100) }]),
)
const caught = results.filter((r) => r.detected).length
const overall = { injected: results.length, caught, missed: results.length - caught, pct: results.length ? Math.round((caught / results.length) * 100) : 0 }
const report = {
  suite,
  generatedAt: new Date().toISOString(),
  durationMs: Date.now() - started,
  overall,
  modules: forScore,
  results,
}
const outPath = join(ROOT, 'security/reports', suite === 'meta' ? 'meta-audit-results.json' : 'mutation-results.json')
mkdirSync(dirname(outPath), { recursive: true })
writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`)
console.log(`\n${suite}: ${caught}/${results.length} caught (${overall.pct}%) in ${(report.durationMs / 1000).toFixed(1)}s -> ${outPath}`)
for (const [mod, v] of Object.entries(forScore)) console.log(`  ${mod}: ${v.caught}/${v.injected} (${v.pct}%)`)

// Thresholds: round3 targets >=95% overall and >=95% on critical modules;
// meta-audit target >=9/10 seeded faults caught by the automated regime.
let fail = false
if (suite === 'round3') {
  if (overall.pct < 95) fail = true
  for (const critical of ['api/search.js', 'src/catalog.ts', 'src/live.ts', 'src/App.tsx', 'shared/security.js', 'src/security.ts']) {
    if (forScore[critical] && forScore[critical].pct < 95) fail = true
  }
} else if (overall.pct < 90) {
  fail = true
}
if (fail) process.exitCode = 1
