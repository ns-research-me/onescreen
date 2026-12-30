// Seeded fuzzing pass shared by the attack harness. Pure Node: no DOM, no
// external services. `callApi` is injected by the harness so this file does
// not own global fetch lifecycle.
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
import { isSupportedCountry } from '../../src/countries'
import { sanitizeTitle } from '../../src/security'

export type CallApi = (url: string, options?: { method?: string; headers?: Record<string, string>; fetchImpl?: any }) => Promise<any>

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message)
}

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

const ALPHABET = [
  ...'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789<>"\'`&;/\\:.-_=?#%(){}[] ',
  '\u0000', '\u0007', '\u000a', '\u000d', '\u001b', '\u007f', '\u0085', '\u2028', '\u2029', '\u0301', 'é', '中', '😀', '\u200b',
]
const URL_PREFIXES = [
  '', 'javascript:', 'JaVaScRiPt:', 'data:text/html,', 'vbscript:', 'http://', 'https://', 'HTTPS://', '//', 'https:\\\\',
  'http:', 'blob:', 'file:///', 'https://www.netflix.com', 'https://www.netflix.com@evil.example/',
  'https://evil.example/', 'https://intranet.justwatch.com/', 'https://user:pass@www.netflix.com/',
  ' https://www.disneyplus.com/x ', 'java\tscript:alert(1)', 'java\nscript:alert(1)', '\u0000javascript:alert(1)',
  'https://www.netflix.com.evil.example/', 'https://www.netflix.com%2eevil.example/', 'https://evil.netflix.com./',
  'https://www.netflix.com:8443/x', 'https://www.netflix.com/title/1?utm_source=x&ref=y&keep=1',
]

function randomString(rng: () => number, maxLen = 30): string {
  const len = Math.floor(rng() * (maxLen + 1))
  let out = ''
  for (let i = 0; i < len; i++) out += ALPHABET[Math.floor(rng() * ALPHABET.length)]
  return out
}

function pick<T>(rng: () => number, list: readonly T[]): T {
  return list[Math.floor(rng() * list.length)]
}

function safeTitleInvariants(t: ReturnType<typeof sanitizeTitle>) {
  if (!t) return
  assert(sanitizeId(t.id) === t.id, 'unsafe title id')
  assert(t.name.length <= 300, 'title too long')
  assert(['movie', 'tv'].includes(t.mediaType), 'bad media type')
  assert(t.rating === null || (typeof t.rating === 'number' && Number.isFinite(t.rating) && t.rating >= 0 && t.rating <= 10), 'bad rating')
  assert(t.posterUrl === null || sanitizePosterUrl(t.posterUrl) === t.posterUrl, 'unsafe poster')
  assert(Object.getPrototypeOf(t.offers) === Object.prototype, 'offers prototype changed')
  const keys = Object.keys(t.offers)
  assert(keys.length <= 200, 'too many offer countries')
  for (const key of keys) {
    assert(isSupportedCountry(key), 'bad offer country')
    assert(!['__proto__', 'constructor', 'prototype'].includes(key), 'reserved offer key')
    assert(t.offers[key].length <= 12, 'too many offers')
    for (const o of t.offers[key]) {
      assert(['stream', 'rent', 'buy'].includes(o.kind), 'bad offer kind')
      assert(typeof o.providerName === 'string' && o.providerName.length > 0 && o.providerName.length <= 120, 'bad provider')
      assert(o.url === null || (sanitizeProviderUrl(o.url) === o.url && o.url.startsWith('https://')), 'unsafe offer url')
    }
  }
  assert(JSON.stringify(JSON.parse(JSON.stringify(t))) === JSON.stringify(t), 'not JSON round-trippable')
}

export interface FuzzPassResult {
  seed: number
  executed: number
  survivors: number
  byClass: Record<string, number>
  failures: { class: string; index: number; error: string }[]
}

export async function runFuzzPass(seed: number, callApi: CallApi): Promise<FuzzPassResult> {
  const failures: { class: string; index: number; error: string }[] = []
  const byClass: Record<string, number> = { redirect: 0, injection: 0, ssrf: 0, integrity: 0 }
  let executed = 0

  const test = (cls: string, index: number, fn: () => void) => {
    executed++
    byClass[cls]++
    try {
      fn()
    } catch (err) {
      failures.push({ class: cls, index, error: err instanceof Error ? err.message : String(err) })
    }
  }

  // 1200 seeded URL payloads.
  const urlRng = mulberry32(seed ^ 0x1001)
  for (let i = 0; i < 1200; i++) {
    const raw = (urlRng() < 0.75 ? pick(urlRng, URL_PREFIXES) : '') + randomString(urlRng, 60)
    test('redirect', i, () => {
      const out = sanitizeProviderUrl(raw)
      if (out !== null) {
        const url = new URL(out)
        assert(url.protocol === 'https:', 'not https')
        assert(!url.username && !url.password, 'credentials survived')
        assert(url.port === '' || url.port === '443', 'non-default port')
        assert(isAllowedProviderHost(url.hostname), 'host not allowed')
        assert(out.length <= 2048, 'too long')
        assert(sanitizeProviderUrl(out) === out, 'not idempotent')
      }
      const poster = sanitizePosterUrl(raw)
      if (poster !== null) {
        assert(/^https:\/\/images\.justwatch\.com\/poster\/\d{1,15}\/s592\/poster\.jpg$/.test(poster), 'bad poster')
        assert(sanitizePosterUrl(poster) === poster, 'poster not idempotent')
      }
    })
  }

  // 800 seeded text / query / rating / year payloads.
  const textRng = mulberry32(seed ^ 0x1002)
  const countries = new Set(['LB', 'US', 'GB', 'IN', 'JP'])
  for (let i = 0; i < 800; i++) {
    const raw = randomString(textRng, 220)
    test('injection', i, () => {
      const text = sanitizeText(raw, 50)
      assert(text.length <= 50, 'text too long')
      assert(!/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/.test(text), 'control survived')
      assert(clampQueryInput(raw).length <= MAX_QUERY_LENGTH, 'clamped query too long')
      const q = sanitizeQuery(raw)
      if (q !== null) {
        assert(q.length <= MAX_QUERY_LENGTH && q === q.trim(), 'bad query')
        assert(sanitizeQuery(q) === q, 'query not idempotent')
      }
      const cc = sanitizeCountryCode(raw, countries)
      assert(cc === null || countries.has(cc), 'bad country')
      const r = sanitizeRating(raw)
      assert(r === null || (r >= 0 && r <= 10), 'bad rating')
      const y = sanitizeYear(raw)
      assert(y === '' || /^(?:18|19|20|21)\d{2}$/.test(y), 'bad year')
    })
  }

  // 800 seeded structured titles.
  const titleRng = mulberry32(seed ^ 0x1003)
  const keys = ['id', 'name', 'mediaType', 'year', 'overview', 'posterUrl', 'rating', 'offers', 'extra', '__proto__', 'constructor']
  const offerKeys = ['providerName', 'kind', 'url', '__proto__', 'constructor']
  const kinds = ['stream', 'rent', 'buy', 'other', '', '__proto__']
  for (let i = 0; i < 800; i++) {
    test('integrity', i, () => {
      const raw: any = {}
      for (let k = 0; k < 6; k++) raw[pick(titleRng, keys)] = titleRng() < 0.5 ? randomString(titleRng, 80) : Math.floor(titleRng() * 1000)
      if (titleRng() < 0.7) raw.id = `tm${i}`
      if (titleRng() < 0.7) raw.name = randomString(titleRng, 40) || 'X'
      if (titleRng() < 0.7) {
        raw.offers = {}
        const countryKeys = ['LB', 'US', 'GB', '__proto__', 'XX', 'constructor', randomString(titleRng, 4)]
        for (const c of countryKeys) {
          if (titleRng() < 0.6) {
            raw.offers[c] = Array.from({ length: Math.floor(titleRng() * 15) }, () => {
              const o: any = {}
              for (const ok of offerKeys) {
                if (titleRng() < 0.6) {
                  o[ok] = ok === 'url' ? pick(titleRng, URL_PREFIXES) + randomString(titleRng, 30) : ok === 'kind' ? pick(titleRng, kinds) : randomString(titleRng, 60)
                }
              }
              return titleRng() < 0.1 ? null : o
            })
          }
        }
      }
      const clean = sanitizeTitle(JSON.parse(JSON.stringify(raw)))
      safeTitleInvariants(clean)
      if (clean) assert(JSON.stringify(sanitizeTitle(JSON.parse(JSON.stringify(clean)))) === JSON.stringify(clean), 'sanitizeTitle not idempotent')
      assert(({} as any).polluted === undefined, 'prototype polluted')
    })
  }

  // 500 seeded API requests (two per iteration: random q and 2-char+ random q).
  const apiRng = mulberry32(seed ^ 0x1004)
  const apiCountries = ['LB', 'US', 'GB', 'IN', 'JP', 'XX', '__proto__', 'constructor', '']
  for (let i = 0; i < 250; i++) {
    const q = apiRng() < 0.15 ? randomString(apiRng, 150) + 'x'.repeat(30) : randomString(apiRng, 40)
    const country = apiRng() < 0.85 ? pick(apiRng, apiCountries.slice(0, 5)) : pick(apiRng, apiCountries)
    const bodyRecord: { value?: any } = {}
    const fetchImpl = async (_url: string, init: any) => {
      bodyRecord.value = JSON.parse(String(init.body))
      return new Response(JSON.stringify({ data: { popularTitles: { edges: [{ node: { id: 'tm1', objectType: 'MOVIE', content: { title: 'Fuzz', originalReleaseYear: 2020, shortDescription: 'd', posterUrl: '/poster/1/{profile}/.{format}', scoring: { imdbScore: 7 } }, offers: [{ monetizationType: 'FLATRATE', standardWebURL: 'https://www.netflix.com/1', package: { packageId: 1, clearName: 'Netflix', shortName: 'N' } }] } }] } } }), { status: 200, headers: { 'content-type': 'application/json' } })
    }
    for (let half = 0; half < 2; half++) {
      const marker = (half === 0 ? '' : '__FUZZ__') + q + (half === 0 ? '' : String(i))
      const res = await callApi(`/api/search?q=${encodeURIComponent(marker)}&country=${encodeURIComponent(country)}`, {
        headers: { 'x-real-ip': `198.51.100.${(i + half * 125) % 250}` },
        fetchImpl,
      }).catch((err: any) => ({ threw: err }))
      executed++
      byClass.ssrf++
      try {
        assert(!(res as any).threw, `handler threw: ${(res as any).threw?.message}`)
        assert([200, 400].includes(res.statusCode), `unexpected status ${res.statusCode}`)
        if (res.statusCode === 200) {
          assert(bodyRecord.value && typeof bodyRecord.value.query === 'string', 'no upstream body')
          assert(!bodyRecord.value.query.includes('__FUZZ__'), 'q interpolated into GraphQL query')
          assert(bodyRecord.value.query.includes('searchQuery: $q'), 'expected variable query')
          assert(bodyRecord.value.variables.q === bodyRecord.value.variables.q.trim(), 'q not normalized')
          for (const r of res.body.results) {
            assert(Array.isArray(r.offers), 'offers not array')
            for (const o of r.offers) assert(o.url === null || (o.url.startsWith('https://') && sanitizeProviderUrl(o.url) === o.url), 'bad offer url')
          }
          assert(res.headers['access-control-allow-origin'] === undefined, 'unexpected ACAO on origin-less request')
        }
      } catch (err) {
        failures.push({ class: 'ssrf', index: i * 2 + half, error: err instanceof Error ? err.message : String(err) })
      }
    }
  }

  return { seed, executed, survivors: failures.length, byClass, failures: failures.slice(0, 20) }
}
