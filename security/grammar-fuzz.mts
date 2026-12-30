#!/usr/bin/env tsx
// Grammar/schema fuzzer for the untrusted JustWatch response shape and
// semantic content (RTL/bidi, emoji, extremes, type swaps, missing fields,
// deep nesting). Writes security/reports/grammar-fuzz-results.json.
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import handler, { __resetRateLimitForTests } from '../api/search.js'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')

function baseNode(): any {
  return {
    id: 'tm1',
    objectType: 'MOVIE',
    content: {
      title: 'Base Title',
      originalReleaseYear: 2020,
      shortDescription: 'Base description',
      posterUrl: '/poster/123/{profile}/.{format}',
      scoring: { imdbScore: 7.5 },
    },
    offers: [
      {
        monetizationType: 'FLATRATE',
        standardWebURL: 'https://www.netflix.com/title/1',
        package: { packageId: 1, clearName: 'Netflix', shortName: 'NFLX' },
      },
    ],
  }
}

type Mutator = (node: any) => void
const cases: [string, Mutator][] = []
const contentCase = (name: string, fn: (c: any) => void) => cases.push([`content-${name}`, (n) => fn(n.content)])
const nodeCase = (name: string, fn: (n: any) => void) => cases.push([`node-${name}`, fn])

// title semantics and types
contentCase('title-null', (c) => (c.title = null))
contentCase('title-number', (c) => (c.title = 123))
contentCase('title-array', (c) => (c.title = ['A', 'B']))
contentCase('title-object', (c) => (c.title = { text: 'A' }))
contentCase('title-empty', (c) => (c.title = ''))
contentCase('title-whitespace', (c) => (c.title = '   \t\n  '))
contentCase('title-emoji', (c) => (c.title = '😀🎬 OneScreen'))
contentCase('title-rtl-bidi', (c) => (c.title = '\u202eRTL\u202c Title \u2066isolate\u2069'))
contentCase('title-zero-width', (c) => (c.title = 'Zero\u200bWidth\u200dJoin'))
contentCase('title-5000-chars', (c) => (c.title = 'T'.repeat(5000)))
contentCase('title-controls', (c) => (c.title = 'A\u0000B\u001bC\tD\nE'))
contentCase('title-html', (c) => (c.title = '<script>alert(1)</script><img src=x onerror=alert(1)>'))
// content object shapes
nodeCase('content-null', (n) => (n.content = null))
nodeCase('content-string', (n) => (n.content = 'not-an-object'))
nodeCase('content-array', (n) => (n.content = []))
nodeCase('content-empty-object', (n) => (n.content = {}))
nodeCase('content-missing', (n) => delete n.content)
// id shapes
nodeCase('id-null', (n) => (n.id = null))
nodeCase('id-number', (n) => (n.id = 123))
nodeCase('id-prototype', (n) => (n.id = '__proto__'))
nodeCase('id-spaces', (n) => (n.id = 'tm 1'))
nodeCase('id-65-chars', (n) => (n.id = 'a'.repeat(65)))
nodeCase('id-empty', (n) => (n.id = ''))
// objectType
nodeCase('type-show', (n) => (n.objectType = 'SHOW'))
nodeCase('type-movie', (n) => (n.objectType = 'MOVIE'))
nodeCase('type-number', (n) => (n.objectType = 7))
nodeCase('type-array', (n) => (n.objectType = ['SHOW']))
nodeCase('type-null', (n) => (n.objectType = null))
nodeCase('type-missing', (n) => delete n.objectType)
// posters
contentCase('poster-null', (c) => (c.posterUrl = null))
contentCase('poster-number', (c) => (c.posterUrl = 42))
contentCase('poster-evil', (c) => (c.posterUrl = 'https://evil.example/track.png'))
contentCase('poster-template', (c) => (c.posterUrl = '/poster/123456/{profile}/.{format}'))
contentCase('poster-intranet', (c) => (c.posterUrl = 'https://intranet.justwatch.com/poster/1/x.png'))
contentCase('poster-data-uri', (c) => (c.posterUrl = 'data:image/svg+xml,<svg onload=alert(1)>'))
contentCase('poster-5000-chars', (c) => (c.posterUrl = `/poster/1/${'x'.repeat(5000)}`))
// scoring / rating
contentCase('scoring-null', (c) => (c.scoring = null))
contentCase('scoring-string', (c) => (c.scoring = 'imdb'))
contentCase('scoring-array', (c) => (c.scoring = [7.5]))
contentCase('rating-string-NaN', (c) => (c.scoring = { imdbScore: 'NaN' }))
contentCase('rating-negative', (c) => (c.scoring = { imdbScore: -3 }))
contentCase('rating-99', (c) => (c.scoring = { imdbScore: 99 }))
contentCase('rating-rounding', (c) => (c.scoring = { imdbScore: 7.55 }))
contentCase('rating-tmdb-fallback', (c) => (c.scoring = { imdbScore: null, tmdbScore: 6.6 }))
// year
contentCase('year-string-2014', (c) => (c.originalReleaseYear = '2014'))
contentCase('year-number-2014', (c) => (c.originalReleaseYear = 2014))
contentCase('year-float', (c) => (c.originalReleaseYear = 2014.5))
contentCase('year-negative', (c) => (c.originalReleaseYear = -5))
contentCase('year-9999', (c) => (c.originalReleaseYear = 9999))
contentCase('year-null', (c) => (c.originalReleaseYear = null))
contentCase('year-array', (c) => (c.originalReleaseYear = [2014]))
// offers shapes
nodeCase('offers-missing', (n) => delete n.offers)
nodeCase('offers-null', (n) => (n.offers = null))
nodeCase('offers-string', (n) => (n.offers = 'nope'))
nodeCase('offers-object', (n) => (n.offers = { FLATRATE: 1 }))
nodeCase('offers-array-null', (n) => (n.offers = [null, undefined, 'x', 5]))
nodeCase('offers-100-entries', (n) => (n.offers = Array.from({ length: 100 }, (_, i) => ({ monetizationType: 'FLATRATE', standardWebURL: `https://www.netflix.com/title/${i}`, package: { packageId: i, clearName: 'Netflix', shortName: 'N' } }))))
nodeCase('offers-duplicate-packages', (n) => (n.offers = Array.from({ length: 10 }, () => ({ monetizationType: 'FLATRATE', standardWebURL: 'https://www.netflix.com/title/1', package: { packageId: 1, clearName: 'Netflix', shortName: 'N' } }))))
nodeCase('offers-package-null', (n) => (n.offers[0].package = null))
nodeCase('offers-package-string', (n) => (n.offers[0].package = 'Netflix'))
nodeCase('offers-monetization-unknown', (n) => (n.offers[0].monetizationType = 'CRYPTO'))
nodeCase('offers-monetization-object', (n) => (n.offers[0].monetizationType = { x: 1 }))
nodeCase('offers-url-number', (n) => (n.offers[0].standardWebURL = 123))
nodeCase('offers-url-javascript', (n) => (n.offers[0].standardWebURL = 'javascript:alert(1)'))
nodeCase('offers-url-file', (n) => (n.offers[0].standardWebURL = 'file:///etc/passwd'))
nodeCase('offers-url-http', (n) => (n.offers[0].standardWebURL = 'http://www.netflix.com/title/1'))
nodeCase('offers-url-evil', (n) => (n.offers[0].standardWebURL = 'https://evil.example/track'))
nodeCase('offers-url-intranet', (n) => (n.offers[0].standardWebURL = 'https://intranet.justwatch.com/x'))
nodeCase('offers-url-credentials', (n) => (n.offers[0].standardWebURL = 'https://user:pass@www.netflix.com/x'))
nodeCase('offers-url-port', (n) => (n.offers[0].standardWebURL = 'https://www.netflix.com:8443/x'))
nodeCase('offers-url-5000-chars', (n) => (n.offers[0].standardWebURL = `https://www.netflix.com/${'a'.repeat(5000)}`))
nodeCase('offers-packageid-missing', (n) => delete n.offers[0].package.packageId)
nodeCase('offers-packageid-object', (n) => (n.offers[0].package.packageId = { x: 1 }))
nodeCase('offers-cleanname-number', (n) => (n.offers[0].package.clearName = 99))
nodeCase('offers-cleanname-dvd', (n) => (n.offers[0].package.clearName = 'Netflix DVD'))
nodeCase('offers-cleanname-5000-chars', (n) => (n.offers[0].package.clearName = 'P'.repeat(5000)))
nodeCase('deep-nesting', (n) => {
  let o: any = {}
  const root = o
  for (let i = 0; i < 200; i++) { o.next = {}; o = o.next }
  n.content.extra = root
})
nodeCase('node-null', () => {})
cases.push(['node-entry-null', () => {}])

function makeRes() {
  const r: any = { statusCode: 0, headers: {}, body: null }
  r.setHeader = (k: string, v: any) => { r.headers[k.toLowerCase()] = String(v) }
  r.status = (c: number) => { r.statusCode = c; return r }
  r.json = (b: any) => { r.body = b; return r }
  r.end = () => r
  return r
}

const originalFetch = globalThis.fetch
const originalError = console.error
console.error = () => {}
let executed = 0
const failures: string[] = []
try {
  for (const [name, mutate] of cases) {
    executed++
    const node = baseNode()
    if (name === 'node-null') mutate(null)
    else if (name === 'node-entry-null') mutate(node)
    else mutate(node)
    const edges = name === 'node-null' ? [{ node: null }] : name === 'node-entry-null' ? [null] : [{ node }]
    ;(globalThis as any).fetch = async () =>
      new Response(JSON.stringify({ data: { popularTitles: { edges } } }), { status: 200, headers: { 'content-type': 'application/json' } })
    __resetRateLimitForTests()
    try {
      const res = makeRes()
      await handler({ method: 'GET', url: '/api/search?q=fuzz&country=LB', headers: { 'x-real-ip': '192.0.2.200' } } as any, res as any)
      if (res.statusCode !== 200) throw new Error(`status ${res.statusCode}`)
      if (res.body?.source !== 'justwatch-live' || !Array.isArray(res.body.results)) throw new Error('bad envelope')
      for (const r of res.body.results) {
        if (typeof r.name !== 'string' || r.name.length > 300) throw new Error('bad name')
        if (r.rating !== null && !(typeof r.rating === 'number' && r.rating >= 0 && r.rating <= 10)) throw new Error('bad rating')
        if (r.posterUrl !== null && !/^https:\/\/images\.justwatch\.com\/poster\/\d{1,15}\/s592\/poster\.jpg$/.test(r.posterUrl)) throw new Error('bad poster')
        for (const o of r.offers) {
          if (o.url !== null && !(o.url.startsWith('https://') && !o.url.includes('evil.example') && !o.url.includes('intranet'))) throw new Error(`bad offer ${o.url}`)
        }
      }
    } catch (err) {
      failures.push(`${name}: ${err instanceof Error ? err.message : String(err)}`)
    }
  }
} finally {
  globalThis.fetch = originalFetch
  console.error = originalError
}
// Semantic assertion for selected normalization expectations:
const report = {
  generatedAt: new Date().toISOString(),
  families: cases.length,
  executed,
  survivors: failures.length,
  failures,
  note: 'JustWatch response schema/semantic grammar cases executed against api/search.js; all must return a valid envelope with normalized fields and zero crashes/leaks.',
}
mkdirSync(join(ROOT, 'security/reports'), { recursive: true })
writeFileSync(join(ROOT, 'security/reports/grammar-fuzz-results.json'), `${JSON.stringify(report, null, 2)}\n`)
console.log(JSON.stringify({ families: report.families, executed: report.executed, survivors: report.survivors, failures: report.failures.slice(0, 5) }, null, 2))
if (failures.length) process.exitCode = 1
