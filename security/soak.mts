#!/usr/bin/env tsx
/**
 * Accelerated soak + load simulation.
 * Usage: tsx security/soak.mts [--cycles N] [--requests N] [--concurrency N]
 *
 * NOTE: This is an accelerated in-process soak (state/search/loader cycles +
 * proxy load simulation), not a wall-clock 4h/8h browser soak. Wall-clock
 * soak is scheduled in .github/workflows/nightly.yml; see docs/SOAK_AND_LOAD.md.
 */
import { writeFileSync, mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { performance } from 'node:perf_hooks'
import { readFileSync } from 'node:fs'
import handler, { __resetRateLimitForTests } from '../api/search.js'
import { decodeCatalogGzip, searchCatalog, availabilityFor } from '../src/catalog'
import { consumeStorageIssues, loadCountry, loadServices, loadWatchlist, sanitizeTitle } from '../src/security'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const args = process.argv.slice(2)
const argNum = (name: string, fallback: number) => {
  const i = args.indexOf(name)
  const v = i >= 0 ? Number(args[i + 1]) : NaN
  return Number.isFinite(v) && v > 0 ? Math.min(1_000_000, Math.floor(v)) : fallback
}
const cycles = argNum('--cycles', 4000)
const requests = argNum('--requests', 2000)
const concurrency = Math.max(1, Math.min(200, argNum('--concurrency', 50)))

const storage = new Map<string, string>()
const mockStorage = { getItem: (k: string) => storage.get(k) ?? null }
consumeStorageIssues()

const bin = readFileSync(join(ROOT, 'public/catalog/catalog.bin'))
const titles = await decodeCatalogGzip(bin)
const queries = ['the', 'interstellar', 'harry potter', 'matrix', 'zzzz', 'a b c', 'é中文😀', 'x'.repeat(100), '  spaced  ']

const heapStart = process.memoryUsage().heapUsed
let heapPeak = heapStart
let failures = 0
let maxStorageBytes = 0
const t0 = performance.now()
let watchlist = new Map<string, any>()
for (let i = 0; i < cycles; i++) {
  try {
    const res = searchCatalog(titles, queries[i % queries.length])
    if (res.length > 60) failures++
    const t = sanitizeTitle({
      id: `tm${i % 250}`,
      name: `Soak Title ${i % 31} <b>${i % 7}</b>`,
      mediaType: i % 2 ? 'tv' : 'movie',
      year: String(2000 + (i % 26)),
      overview: 'soak overview',
      posterUrl: `/poster/${1000 + (i % 50)}/{profile}/.{format}`,
      rating: (i % 100) / 10,
      offers: { LB: [{ providerName: 'Netflix', kind: 'stream', url: `https://www.netflix.com/title/${i}` }] },
    })
    if (!t) failures++
    else {
      watchlist.set(t.id, t)
      if (watchlist.size > 200) watchlist.delete(watchlist.keys().next().value as string)
      if (i % 5 === 0) watchlist.delete(`tm${(i + 125) % 250}`)
      if (i % 50 === 0) {
        storage.set('onescreen.watchlist.v2', JSON.stringify([...watchlist.values()]))
        const reloaded = loadWatchlist(mockStorage)
        if (reloaded.length !== watchlist.size) failures++
        if (reloaded.some((x) => JSON.stringify(x) !== JSON.stringify(watchlist.get(x.id)))) failures++
        const services = loadServices({ getItem: (k) => (k === 'onescreen.services' ? JSON.stringify(['netflix', 'bogus', 'netflix']) : null) })
        if (services.join(',') !== 'netflix') failures++
        const country = loadCountry({ getItem: (k) => (k === 'onescreen.country' ? JSON.stringify('__proto__') : null) }, 'US')
        if (country !== 'US') failures++
        const bytes = [...storage.values()].reduce((n, v) => n + v.length, 0)
        if (bytes > maxStorageBytes) maxStorageBytes = bytes
        if (bytes > 512_000) failures++
        if (({} as any).polluted !== undefined) failures++
      }
      if (i % 10 === 0) availabilityFor(t, 'LB')
    }
  } catch {
    failures++
  }
  if (i % 500 === 0) heapPeak = Math.max(heapPeak, process.memoryUsage().heapUsed)
}
const soakMs = performance.now() - t0
const heapEnd = process.memoryUsage().heapUsed
heapPeak = Math.max(heapPeak, heapEnd)

// ---- Proxy load simulation (mocked upstream, real handler/validation/rate-limit code) ----
function makeRes() {
  const r: any = { statusCode: 0, headers: {}, body: null }
  r.setHeader = (k: string, v: any) => { r.headers[k.toLowerCase()] = String(v) }
  r.status = (c: number) => { r.statusCode = c; return r }
  r.json = (b: any) => { r.body = b; return r }
  r.end = () => r
  return r
}
const gql = { data: { popularTitles: { edges: [{ node: { id: 'tm1', objectType: 'MOVIE', content: { title: 'Load Test', originalReleaseYear: 2020, shortDescription: 'd', posterUrl: '/poster/1/{profile}/.{format}', scoring: { imdbScore: 7.2 } }, offers: [{ monetizationType: 'FLATRATE', standardWebURL: 'https://www.netflix.com/title/1', package: { packageId: 1, clearName: 'Netflix', shortName: 'N' } }] } }] } } }
const originalFetch = globalThis.fetch
let upstreamCalls = 0
;(globalThis as any).fetch = async () => {
  upstreamCalls++
  return new Response(JSON.stringify(gql), { status: 200, headers: { 'content-type': 'application/json' } })
}
const originalError = console.error
console.error = () => {}
__resetRateLimitForTests()
const loadStarted = performance.now()
const statuses: Record<number, number> = {}
let issued = 0
let ipSeed = 0
async function worker() {
  for (;;) {
    const i = issued++
    if (i >= requests) return
    const res = makeRes()
    const ip = `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`
    await handler({ method: 'GET', url: `/api/search?q=load${i % 97}&country=LB`, headers: { 'x-real-ip': ip } } as any, res as any)
    statuses[res.statusCode] = (statuses[res.statusCode] ?? 0) + 1
  }
}
try {
  await Promise.all(Array.from({ length: concurrency }, () => worker()))
  // Same-IP burst check
  __resetRateLimitForTests()
  const burst: Record<number, number> = {}
  for (let i = 0; i < 100; i++) {
    const res = makeRes()
    await handler({ method: 'GET', url: '/api/search?q=burst&country=LB', headers: { 'x-real-ip': '203.0.113.9' } } as any, res as any)
    burst[res.statusCode] = (burst[res.statusCode] ?? 0) + 1
  }
  const loadMs = performance.now() - loadStarted
  const report = {
    generatedAt: new Date().toISOString(),
    mode: 'accelerated-in-process-soak-and-load-simulation',
    wallClockLimitation: 'Not a 4h/8h/24h wall-clock browser soak; nightly workflow schedules longer runs. See docs/SOAK_AND_LOAD.md.',
    soak: {
      cycles, durationMs: Math.round(soakMs), cyclesPerSecond: Math.round(cycles / (soakMs / 1000)),
      invariantsFailed: failures, catalogTitles: titles.length,
      watchlistMax: 200, maxStorageBytes,
      heapStartMB: +(heapStart / 1048576).toFixed(2), heapEndMB: +(heapEnd / 1048576).toFixed(2), heapPeakMB: +(heapPeak / 1048576).toFixed(2),
    },
    load: {
      requests, concurrency, durationMs: Math.round(loadMs), requestsPerSecond: Math.round(requests / (loadMs / 1000)),
      statuses, upstreamCalls,
      sameIpBurst100: burst,
    },
  }
  mkdirSync(join(ROOT, 'security/reports'), { recursive: true })
  writeFileSync(join(ROOT, 'security/reports/soak-summary.json'), `${JSON.stringify(report, null, 2)}\n`)
  console.log(JSON.stringify(report, null, 2))
  if (failures > 0 || statuses[200] !== requests || burst[200] !== 60 || burst[429] !== 40) process.exitCode = 1
} finally {
  globalThis.fetch = originalFetch
  console.error = originalError
}
