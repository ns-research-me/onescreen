#!/usr/bin/env node
// Bundle-size budget gate (also catches minify-off / accidental heavy imports
// in the meta-audit). Budgets are absolute bytes with headroom over the
// hardened baseline; keep them tight enough that bundle bloat fails CI.
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const DIST = join(ROOT, 'dist')
const BUDGETS = {
  jsRaw: 295_000,
  jsGzip: 92_000,
  cssRaw: 25_000,
  htmlRaw: 2_000,
  catalogGzip: 600_000,
}

function gzipSize(path) {
  return gzipSync(readFileSync(path), { level: 9 }).length
}

let ok = true
try {
  const assets = readdirSync(join(DIST, 'assets'))
  const js = assets.filter((f) => f.endsWith('.js'))
  const css = assets.filter((f) => f.endsWith('.css'))
  if (js.length === 0 || css.length === 0) throw new Error('dist/assets missing built JS/CSS')
  const jsRaw = js.reduce((n, f) => n + statSync(join(DIST, 'assets', f)).size, 0)
  const jsGzip = js.reduce((n, f) => n + gzipSize(join(DIST, 'assets', f)), 0)
  const cssRaw = css.reduce((n, f) => n + statSync(join(DIST, 'assets', f)).size, 0)
  const htmlRaw = statSync(join(DIST, 'index.html')).size
  const catalogGzip = statSync(join(DIST, 'catalog', 'catalog.bin')).size
  const measured = { jsRaw, jsGzip, cssRaw, htmlRaw, catalogGzip }
  for (const [key, value] of Object.entries(measured)) {
    const budget = BUDGETS[key]
    const pass = value <= budget
    if (!pass) ok = false
    console.log(`${pass ? 'OK ' : 'FAIL'} bundle-budget ${key}: ${value} / ${budget} bytes`)
  }
} catch (err) {
  ok = false
  console.error(`bundle budget check failed: ${err.message}`)
}
if (!ok) process.exitCode = 1
