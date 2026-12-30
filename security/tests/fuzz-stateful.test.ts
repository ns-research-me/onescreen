// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import * as fc from 'fast-check'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import handler, { __resetRateLimitForTests } from '../../api/search.js'
import { createRateLimiter } from '../../api/_rate-limit.js'
import {
  MAX_QUERY_LENGTH,
  clampQueryInput,
  isAllowedProviderHost,
  sanitizeCountryCode,
  sanitizeId,
  sanitizePosterUrl,
  sanitizeProviderUrl,
  sanitizeQuery,
  sanitizeRating,
  sanitizeText,
  sanitizeYear,
} from '../../shared/security.js'
import { validateCatalogRaw, titlesFromCatalog } from '../../shared/catalog-schema.js'
import { SERVICES } from '../../src/services'
import { COUNTRIES, isSupportedCountry } from '../../src/countries'
import {
  DEFAULT_SERVICES,
  MAX_WATCHLIST_ITEMS,
  loadCountry,
  loadServices,
  loadWatchlist,
  sanitizeTitle,
} from '../../src/security'
import { loadCatalog } from '../../src/catalog'
import { makeReq, makeRes, okGraphQL, upstreamEdge } from './helpers'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..')

function mulberry32(seed: number) {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

const ALPHABET =
  'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789<>"\'`&;/\\:.-_=?#%(){}[] ' +
  '\u0000\u0007\u000a\u000d\u001b\u007f\u0085\u2028\u2029\u0301é中😀\u200b'
const URL_PREFIXES = [
  '',
  'javascript:',
  'JaVaScRiPt:',
  'data:text/html,',
  'vbscript:',
  'http://',
  'https://',
  'HTTPS://',
  '//',
  'https:\\\\',
  'http:',
  'blob:',
  'file:///',
  'https://www.netflix.com',
  'https://www.netflix.com@evil.example/',
  'https://evil.example/',
  'https://intranet.justwatch.com/',
  'https://user:pass@www.netflix.com/',
  ' https://www.disneyplus.com/x ',
  'java\tscript:alert(1)',
  'java\nscript:alert(1)',
  '\u0000javascript:alert(1)',
  'https://www.netflix.com.evil.example/',
  'https://www.netflix.com%2eevil.example/',
  'https://evil.netflix.com./',
  'https://www.netflix.com:8443/x',
  'https://www.netflix.com/title/1?utm_source=x&ref=y&keep=1',
  'https://evil.example/poster/999/x',
]

const ALPHABET_CHARS = [...ALPHABET]

function randomString(rng: () => number, maxLen = 30): string {
  const len = Math.floor(rng() * (maxLen + 1))
  let out = ''
  for (let i = 0; i < len; i++) out += ALPHABET_CHARS[Math.floor(rng() * ALPHABET_CHARS.length)]
  return out
}

function randomPick<T>(rng: () => number, list: readonly T[]): T {
  return list[Math.floor(rng() * list.length)]
}

function assertSafeTitle(t: ReturnType<typeof sanitizeTitle>) {
  if (!t) return
  expect(sanitizeId(t.id)).toBe(t.id)
  expect(t.name.length).toBeLessThanOrEqual(300)
  expect(['movie', 'tv']).toContain(t.mediaType)
  expect(t.rating === null || (typeof t.rating === 'number' && Number.isFinite(t.rating) && t.rating >= 0 && t.rating <= 10)).toBe(true)
  expect(t.posterUrl === null || sanitizePosterUrl(t.posterUrl) === t.posterUrl).toBe(true)
  expect(t.posterUrl === null || t.posterUrl.startsWith('https://images.justwatch.com/poster/')).toBe(true)
  expect(Object.getPrototypeOf(t.offers)).toBe(Object.prototype)
  const keys = Object.keys(t.offers)
  expect(keys.length).toBeLessThanOrEqual(200)
  for (const key of keys) {
    expect(isSupportedCountry(key)).toBe(true)
    expect(['__proto__', 'constructor', 'prototype']).not.toContain(key)
    expect(t.offers[key].length).toBeLessThanOrEqual(12)
    for (const o of t.offers[key]) {
      expect(['stream', 'rent', 'buy']).toContain(o.kind)
      expect(typeof o.providerName).toBe('string')
      expect(o.providerName.length).toBeGreaterThan(0)
      expect(o.providerName.length).toBeLessThanOrEqual(120)
      expect(o.url === null || sanitizeProviderUrl(o.url) === o.url).toBe(true)
      expect(o.url === null || o.url.startsWith('https://')).toBe(true)
    }
  }
  expect(JSON.parse(JSON.stringify(t))).toEqual(t)
}

describe('seeded fuzz corpus — Wave 3 properties', () => {
  it('1200 seeded URL payloads never escape the https provider policy', () => {
    const rng = mulberry32(0x5eed0001)
    let tested = 0
    for (let i = 0; i < 1200; i++) {
      const raw = (rng() < 0.75 ? randomPick(rng, URL_PREFIXES) : '') + randomString(rng, 60)
      const out = sanitizeProviderUrl(raw)
      tested++
      if (out !== null) {
        const url = new URL(out)
        expect(url.protocol).toBe('https:')
        expect(url.username).toBe('')
        expect(url.password).toBe('')
        expect(url.port === '' || url.port === '443').toBe(true)
        expect(isAllowedProviderHost(url.hostname)).toBe(true)
        expect(out.length).toBeLessThanOrEqual(2048)
        expect(sanitizeProviderUrl(out)).toBe(out)
      }
      const poster = sanitizePosterUrl(raw)
      if (poster !== null) {
        expect(poster).toMatch(/^https:\/\/images\.justwatch\.com\/poster\/\d{1,15}\/s592\/poster\.jpg$/)
        expect(sanitizePosterUrl(poster)).toBe(poster)
      }
    }
    expect(tested).toBe(1200)
  })

  it('800 seeded text/query/country payloads stay bounded and valid', () => {
    const rng = mulberry32(0x5eed0002)
    const countries = new Set(COUNTRIES.map((c) => c.code))
    for (let i = 0; i < 800; i++) {
      const raw = randomString(rng, 220)
      const text = sanitizeText(raw, 50)
      expect(text.length).toBeLessThanOrEqual(50)
      expect(text).not.toMatch(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/)
      const clamped = clampQueryInput(raw)
      expect(clamped.length).toBeLessThanOrEqual(MAX_QUERY_LENGTH)
      const q = sanitizeQuery(raw)
      if (q !== null) {
        expect(q.length).toBeLessThanOrEqual(MAX_QUERY_LENGTH)
        expect(q).toBe(q.trim())
        expect(sanitizeQuery(q)).toBe(q)
      }
      const cc = sanitizeCountryCode(raw, countries)
      if (cc !== null) expect(countries.has(cc)).toBe(true)
      const rating = sanitizeRating(raw)
      expect(rating === null || (rating >= 0 && rating <= 10)).toBe(true)
      const year = sanitizeYear(raw)
      expect(year === '' || /^(?:18|19|20|21)\d{2}$/.test(year)).toBe(true)
    }
  })

  it('800 seeded structured titles are sanitized into safe, idempotent shapes', () => {
    const rng = mulberry32(0x5eed0003)
    const keys = ['id', 'name', 'mediaType', 'year', 'overview', 'posterUrl', 'rating', 'offers', 'extra', '__proto__', 'constructor']
    const offerKeys = ['providerName', 'kind', 'url', '__proto__', 'constructor']
    const kinds = ['stream', 'rent', 'buy', 'other', '', '__proto__']
    let accepted = 0
    for (let i = 0; i < 800; i++) {
      const raw: any = {}
      for (let k = 0; k < 6; k++) raw[randomPick(rng, keys)] = rng() < 0.5 ? randomString(rng, 80) : Math.floor(rng() * 1000)
      if (rng() < 0.7) raw.id = `tm${i}`
      if (rng() < 0.7) raw.name = randomString(rng, 40) || 'X'
      if (rng() < 0.7) {
        raw.offers = {}
        const countryKeys = ['LB', 'US', 'GB', '__proto__', 'XX', 'constructor', randomString(rng, 4)]
        for (const c of countryKeys) {
          if (rng() < 0.6) {
            raw.offers[c] = Array.from({ length: Math.floor(rng() * 15) }, () => {
              const o: any = {}
              for (const ok of offerKeys) if (rng() < 0.6) o[ok] = ok === 'url' ? randomPick(rng, URL_PREFIXES) + randomString(rng, 30) : ok === 'kind' ? randomPick(rng, kinds) : randomString(rng, 60)
              return rng() < 0.1 ? null : o
            })
          }
        }
      }
      const clean = sanitizeTitle(JSON.parse(JSON.stringify(raw)))
      if (clean) accepted++
      assertSafeTitle(clean)
      const twice = clean ? sanitizeTitle(JSON.parse(JSON.stringify(clean))) : null
      expect(twice).toEqual(clean)
    }
    expect(accepted).toBeGreaterThan(100)
    expect(({} as any).polluted).toBeUndefined()
  })

  it('fast-check: sanitizeTitle never throws on arbitrary JSON and preserves invariants', () => {
    fc.assert(
      fc.property(fc.jsonValue(), (value) => {
        const clean = sanitizeTitle(value)
        assertSafeTitle(clean)
        if (clean) expect(sanitizeTitle(JSON.parse(JSON.stringify(clean)))).toEqual(clean)
        return true
      }),
      { numRuns: 250, seed: 20261225 },
    )
  })

  it('250 seeded API handler fuzz queries are validated, never throw, and never interpolate q', async () => {
    __resetRateLimitForTests()
    vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const rng = mulberry32(0x5eed0004)
      const countries = COUNTRIES.map((c) => c.code)
      const fetchMock = vi.fn(async (_url: string, init: any) => {
        const body = JSON.parse(String(init.body))
        expect(body.query).not.toContain('__FUZZ__')
        return okGraphQL([upstreamEdge(contentOfFuzz(body.variables?.q))])
      })
      vi.stubGlobal('fetch', fetchMock)
      const statuses: Record<number, number> = {}
      for (let i = 0; i < 250; i++) {
        const long = rng() < 0.15
        const q = long ? randomString(rng, 150) + 'x'.repeat(30) : randomString(rng, 40)
        const country = rng() < 0.85 ? randomPick(rng, countries) : randomString(rng, 6)
        const res = makeRes()
        const dev = makeRes()
        const url = `/api/search?q=${encodeURIComponent(q)}&country=${encodeURIComponent(country)}`
        // Send every case as an encoded URL; duplicates/encoded params only.
        await handler(makeReq(url, { headers: { 'x-real-ip': `198.51.100.${i % 250}` } }) as any, res as any)
        statuses[res.statusCode] = (statuses[res.statusCode] ?? 0) + 1
        expect([200, 400]).toContain(res.statusCode)
        expect(dev).toBeDefined()
        if (res.statusCode === 200) {
          expect(res.body.source).toBe('justwatch-live')
          expect(Array.isArray(res.body.results)).toBe(true)
          for (const r of res.body.results) {
            expect(typeof r.name).toBe('string')
            for (const o of r.offers) expect(o.url === null || o.url.startsWith('https://')).toBe(true)
          }
        }
        // Handler must not allow unknown parameter injection from q text.
        const rawUrl = `/api/search?q=${encodeURIComponent('__FUZZ__' + q)}&country=${encodeURIComponent(country)}`
        const res2 = makeRes()
        await handler(makeReq(rawUrl, { headers: { 'x-real-ip': `203.0.113.${i % 250}` } }) as any, res2 as any)
        statuses[res2.statusCode] = (statuses[res2.statusCode] ?? 0) + 1
        expect([200, 400]).toContain(res2.statusCode)
      }
      expect(statuses[400] ?? 0).toBeGreaterThan(20)
      expect(statuses[200] ?? 0).toBeGreaterThan(50)
      expect(fetchMock).toHaveBeenCalled()
    } finally {
      vi.unstubAllGlobals()
      vi.restoreAllMocks()
    }
  })
})

function contentOfFuzz(q?: string) {
  const title = typeof q === 'string' && q ? q.slice(0, 120) : 'Popular'
  return { title }
}

describe('stateful multi-step fuzzing — localStorage lifecycle', () => {
  it('400 sequences × 20 steps preserve state invariants across reloads and poisoning writes', () => {
    const rng = mulberry32(0x5eed0005)
    const knownServiceIds = SERVICES.map((s) => s.id)
    const knownCountries = COUNTRIES.map((c) => c.code)
    const poisonedRaw = [
      '{bad json',
      'null',
      '{"a":1}',
      '"netflix"',
      '[]',
      '{"__proto__":{"polluted":true}}',
      '"__proto__"',
      'x'.repeat(600_000),
      '[{"id":"tm1","name":"X","offers":{"__proto__":[{"providerName":"E","kind":"stream","url":"javascript:alert(1)"}]},"__proto__":{"polluted":true}}]',
    ]
    let steps = 0
    let reloads = 0
    for (let s = 0; s < 400; s++) {
      const storage = new Map<string, string>()
      let watchlist: any[] = []
      let services: string[] = [...DEFAULT_SERVICES]
      let country = 'LB'
      const persist = () => {
        storage.set('onescreen.watchlist.v2', JSON.stringify(watchlist))
        storage.set('onescreen.services', JSON.stringify(services))
        storage.set('onescreen.country', JSON.stringify(country))
      }
      const reload = () => {
        const mock = { getItem: (k: string) => (storage.has(k) ? storage.get(k)! : null) }
        watchlist = loadWatchlist(mock)
        services = loadServices(mock)
        country = loadCountry(mock, 'LB')
        reloads++
        expect(watchlist.length).toBeLessThanOrEqual(MAX_WATCHLIST_ITEMS)
        expect(new Set(watchlist.map((t) => t.id)).size).toBe(watchlist.length)
        for (const t of watchlist) assertSafeTitle(t)
        expect(services.every((id) => knownServiceIds.includes(id))).toBe(true)
        expect(new Set(services).size).toBe(services.length)
        expect(isSupportedCountry(country)).toBe(true)
        expect(({} as any).polluted).toBeUndefined()
      }
      for (let step = 0; step < 20; step++) {
        steps++
        const action = Math.floor(rng() * 7)
        if (action === 0 || action === 1) {
          const title = {
            id: action === 0 ? `tm${Math.floor(rng() * 30)}` : ` ${randomString(rng, 12)}`,
            name: rng() < 0.2 ? '' : randomString(rng, 40) || 'T',
            mediaType: rng() < 0.5 ? 'tv' : 'movie',
            year: randomString(rng, 5),
            overview: randomString(rng, 100),
            posterUrl: rng() < 0.5 ? randomPick(rng, URL_PREFIXES) + randomString(rng, 30) : null,
            rating: rng() < 0.2 ? 99 : rng() * 10,
            offers: {
              LB: [
                { providerName: 'Netflix', kind: 'stream', url: randomPick(rng, URL_PREFIXES) + randomString(rng, 20) },
                { providerName: 'EvilStream', kind: 'rent', url: 'javascript:alert(1)' },
              ],
            },
          }
          const clean = sanitizeTitle(title)
          if (clean && !watchlist.some((w) => w.id === clean.id) && watchlist.length < MAX_WATCHLIST_ITEMS) watchlist.push(clean)
        } else if (action === 2) {
          if (watchlist.length) watchlist.splice(Math.floor(rng() * watchlist.length), 1)
        } else if (action === 3) {
          const id = rng() < 0.25 ? '__proto__' : randomPick(rng, knownServiceIds)
          if (!services.includes(id) && knownServiceIds.includes(id)) services.push(id)
          else services = services.filter((x) => x !== id)
        } else if (action === 4) {
          country = rng() < 0.2 ? randomPick(rng, ['__proto__', 'XX', 'constructor', '']) : randomPick(rng, knownCountries)
          // UI only selects supported countries.
          if (!isSupportedCountry(country)) country = 'LB'
        } else if (action === 5) {
          persist()
          const key = randomPick(rng, ['onescreen.watchlist.v2', 'onescreen.services', 'onescreen.country'])
          storage.set(key, randomPick(rng, poisonedRaw))
        } else {
          persist()
          reload()
        }
      }
      persist()
      reload()
    }
    expect(steps).toBe(400 * 20)
    expect(reloads).toBeGreaterThan(400)
  })
})

describe('concurrency fuzzing — parallel proxy calls, single-flight catalog, races', () => {
  beforeEach(() => {
    __resetRateLimitForTests()
    vi.spyOn(console, 'error').mockImplementation(() => {})
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it('65 simultaneous calls from one IP yield exactly 60 successes and 5 rate-limit rejections', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        await new Promise((r) => setTimeout(r, 2))
        return okGraphQL([upstreamEdge()])
      }),
    )
    const results = await Promise.all(
      Array.from({ length: 65 }, async () => {
        const res = makeRes()
        await handler(makeReq('/api/search?q=race&country=LB', { headers: { 'x-real-ip': '192.0.2.77' } }) as any, res as any)
        return res
      }),
    )
    const counts = results.reduce<Record<number, number>>((acc, r) => ((acc[r.statusCode] = (acc[r.statusCode] ?? 0) + 1), acc), {})
    expect(counts).toEqual({ 200: 60, 429: 5 })
    for (const r of results) {
      if (r.statusCode === 429) expect(Number(r.headers['retry-after'])).toBeGreaterThanOrEqual(1)
      if (r.statusCode === 200) expect(r.body.source).toBe('justwatch-live')
    }
  })

  it('100 concurrent calls across distinct IPs all succeed independently, including mixed upstream errors', async () => {
    let n = 0
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        const id = n++
        await new Promise((r) => setTimeout(r, id % 5))
        if (id % 10 === 0) return new Response('SECRET', { status: 500 })
        return okGraphQL([upstreamEdge({ id: `tm${id}` }, { title: `T${id}` })])
      }),
    )
    const results = await Promise.all(
      Array.from({ length: 100 }, async (_, i) => {
        const res = makeRes()
        await handler(makeReq('/api/search?q=parallel&country=LB', { headers: { 'x-real-ip': `198.18.0.${i + 1}` } }) as any, res as any)
        return res
      }),
    )
    const ok = results.filter((r) => r.statusCode === 200)
    const bad = results.filter((r) => r.statusCode === 502)
    expect(ok.length + bad.length).toBe(100)
    expect(bad.length).toBeGreaterThan(0)
    for (const r of bad) {
      expect(r.body.error).toBe('Live search upstream failed')
      expect(r.bodyText).not.toContain('SECRET')
    }
  })

  it('concurrent loadCatalog calls share one in-flight fetch pair; failure allows retry', async () => {
    const manifestText = readFileSync(join(ROOT, 'public/catalog/manifest.json'), 'utf8')
    const bin = readFileSync(join(ROOT, 'public/catalog/catalog.bin'))
    let failFirst = true
    const fetchMock = vi.fn(async (input: any) => {
      const u = String(input)
      if (failFirst) {
        failFirst = false
        return new Response('down', { status: 503 })
      }
      if (u.endsWith('/catalog/manifest.json')) return new Response(manifestText, { status: 200 })
      if (u.endsWith('/catalog/catalog.bin')) return new Response(bin, { status: 200 })
      return new Response('missing', { status: 404 })
    })
    vi.stubGlobal('fetch', fetchMock)
    await expect(loadCatalog()).rejects.toThrow('Catalog manifest unavailable')
    fetchMock.mockClear()
    const loads = await Promise.all(Array.from({ length: 12 }, () => loadCatalog()))
    for (const titles of loads) expect(titles).toHaveLength(1651)
    expect(loads.every((t) => t === loads[0])).toBe(true)
    expect(fetchMock).toHaveBeenCalledTimes(2)
    const again = await loadCatalog()
    expect(again).toBe(loads[0])
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('rate limiter handles clock jumps and window boundaries without corruption', () => {
    let now = 10_000
    const rl = createRateLimiter({ limit: 2, windowMs: 1000, now: () => now })
    expect(rl.check('x').allowed).toBe(true)
    expect(rl.check('x').allowed).toBe(true)
    now = 500 // backward clock jump: bucket still active, no crash
    expect(rl.check('x').allowed).toBe(false)
    now = 11_000
    expect(rl.check('x').allowed).toBe(true)
    expect(rl.check('x').allowed).toBe(true)
    expect(rl.check('x').allowed).toBe(false)
  })
})
