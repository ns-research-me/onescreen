#!/usr/bin/env node
// One-command deploy verification for the two production URLs. Run after every
// deploy: node scripts/verify-deploy.mjs (exit 0 only when every check passes).
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const VERCEL = 'https://onescreen-inky.vercel.app'
const PAGES = 'https://ns-research-me.github.io/onescreen'
const checks = []
function check(name, passed, detail = '') {
  checks.push({ name, passed: Boolean(passed), detail: String(detail).slice(0, 300) })
  console.log(`${passed ? 'PASS' : 'FAIL'} ${name}${detail ? ` — ${detail}` : ''}`)
}
async function fetchSafe(url, options = {}) {
  try {
    return await fetch(url, { redirect: 'follow', signal: AbortSignal.timeout(20000), ...options })
  } catch (err) {
    return { error: String(err?.message ?? err), status: 0, headers: new Headers(), text: async () => '' }
  }
}
const h = (res, k) => (res.headers?.get?.(k) ?? '').toLowerCase()

try {
  // ---------- Vercel ----------
  const vRoot = await fetchSafe(`${VERCEL}/`)
  const vHtml = await vRoot.text()
  check('vercel.root.200', vRoot.status === 200, `status ${vRoot.status}`)
  const vCsp = h(vRoot, 'content-security-policy')
  check('vercel.root.csp', vCsp.includes("default-src 'self'") && vCsp.includes("frame-ancestors 'none'") && vCsp.includes("script-src 'self'") && !vCsp.includes('unsafe-eval'), vCsp)
  check('vercel.root.x-frame-options', h(vRoot, 'x-frame-options') === 'deny', h(vRoot, 'x-frame-options'))
  check('vercel.root.nosniff', h(vRoot, 'x-content-type-options') === 'nosniff', h(vRoot, 'x-content-type-options'))
  check('vercel.root.referrer-policy', h(vRoot, 'referrer-policy').length > 0, h(vRoot, 'referrer-policy'))
  check('vercel.root.permissions-policy', h(vRoot, 'permissions-policy').includes('camera=()'), h(vRoot, 'permissions-policy'))
  check('vercel.root.hsts', h(vRoot, 'strict-transport-security').includes('max-age='), h(vRoot, 'strict-transport-security'))
  check('vercel.root.meta-csp-present', /http-equiv="Content-Security-Policy"/.test(vHtml))

  const evil = await fetchSafe(`${VERCEL}/api/search?q=Interstellar&country=LB`, { headers: { Origin: 'https://evil.example' } })
  check('vercel.api.evil-origin-403', evil.status === 403 && !h(evil, 'access-control-allow-origin'), `status ${evil.status} acao=${h(evil, 'access-control-allow-origin')}`)
  const good = await fetchSafe(`${VERCEL}/api/search?q=Interstellar&country=LB`, { headers: { Origin: 'https://ns-research-me.github.io' } })
  check('vercel.api.pages-origin-exact', good.status === 200 && h(good, 'access-control-allow-origin') === 'https://ns-research-me.github.io', `status ${good.status} acao=${h(good, 'access-control-allow-origin')}`)
  check('vercel.api.no-wildcard', h(good, 'access-control-allow-origin') !== '*', h(good, 'access-control-allow-origin'))
  check('vercel.api.nosniff', h(good, 'x-content-type-options') === 'nosniff', h(good, 'x-content-type-options'))
  check('vercel.api.vary-origin', h(good, 'vary').includes('origin'), h(good, 'vary'))
  const unknown = await fetchSafe(`${VERCEL}/api/search?q=test&country=LB&cachebust=1`)
  check('vercel.api.unknown-param-400', unknown.status === 400, `status ${unknown.status}`)
  const dup = await fetchSafe(`${VERCEL}/api/search?q=a&q=b&country=LB`)
  check('vercel.api.duplicate-param-400', dup.status === 400, `status ${dup.status}`)
  const longQ = await fetchSafe(`${VERCEL}/api/search?q=${'a'.repeat(500)}&country=LB`)
  check('vercel.api.overlong-q-400', longQ.status === 400, `status ${longQ.status}`)
  const crlf = await fetchSafe(`${VERCEL}/api/search?q=a%0d%0ab&country=LB`)
  check('vercel.api.crlf-q-400', crlf.status === 400, `status ${crlf.status}`)
  const badCountry = await fetchSafe(`${VERCEL}/api/search?q=test&country=XX`)
  check('vercel.api.bad-country-400', badCountry.status === 400, `status ${badCountry.status}`)
  check('vercel.api.error-no-detail', badCountry.status === 400 && !/"detail"\s*:/.test(await badCountry.text()))

  // ---------- GitHub Pages ----------
  const pRoot = await fetchSafe(`${PAGES}/`)
  const pHtml = await pRoot.text()
  check('pages.root.200', pRoot.status === 200, `status ${pRoot.status}`)
  const metaCsp = pHtml.match(/http-equiv="Content-Security-Policy"\s+content="([^"]+)"/i)?.[1] ?? ''
  check('pages.root.meta-csp', metaCsp.includes("default-src 'self'") && metaCsp.includes("script-src 'self'") && !metaCsp.includes('unsafe-eval') && metaCsp.includes("object-src 'none'"), metaCsp)
  check('pages.root.no-google-fonts', !/fonts\.googleapis\.com|fonts\.gstatic\.com/.test(pHtml))
  const pManifest = await fetchSafe(`${PAGES}/catalog/manifest.json`)
  check('pages.catalog.manifest-json-200', pManifest.status === 200 && /"sha256"\s*:\s*"[0-9a-f]{64}"/.test(await pManifest.text()), `status ${pManifest.status}`)
  const pBin = await fetchSafe(`${PAGES}/catalog/catalog.bin`)
  const binLen = (await pBin.arrayBuffer()).byteLength
  check('pages.catalog.bin-200', pBin.status === 200 && binLen > 100000, `status ${pBin.status} bytes ${binLen}`)
  const pPart = await fetchSafe(`${PAGES}/catalog/part-0.js`)
  check('pages.catalog.old-part-0-404', pPart.status === 404, `status ${pPart.status}`)
  const pOldManifest = await fetchSafe(`${PAGES}/catalog/manifest.js`)
  check('pages.catalog.old-manifest-js-404', pOldManifest.status === 404, `status ${pOldManifest.status}`)
  // Informational: GitHub Pages cannot set custom HTTP headers (meta CSP only).
  check('pages.headers.limitation-documented', true, `x-frame-options=${h(pRoot, 'x-frame-options') || 'absent (host limitation)'} csp=${h(pRoot, 'content-security-policy') ? 'present' : 'absent (host limitation)'}`)
} catch (err) {
  check('verify-deploy.crash', false, String(err?.message ?? err))
}

const failed = checks.filter((c) => !c.passed)
const report = {
  generatedAt: new Date().toISOString(),
  vercel: VERCEL,
  pages: PAGES,
  summary: { total: checks.length, passed: checks.length - failed.length, failed: failed.length },
  checks,
  note: 'If failing against live, the deployment predates the hardening commit; redeploy Vercel + GitHub Pages and re-run.',
}
mkdirSync(join(ROOT, 'security/reports'), { recursive: true })
writeFileSync(join(ROOT, 'security/reports/deploy-verification.json'), `${JSON.stringify(report, null, 2)}\n`)
console.log(`\nDeploy verification: ${report.summary.passed}/${report.summary.total} passed, ${failed.length} failed -> security/reports/deploy-verification.json`)
if (failed.length) process.exitCode = 1
