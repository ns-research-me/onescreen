// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import handler, { __resetRateLimitForTests, searchTitles } from '../../api/search.js'
import { createRateLimiter } from '../../api/_rate-limit.js'
import { makeReq, makeRes, okGraphQL, upstreamEdge } from './helpers'

function defaultFetch() {
  return vi.fn(async (_url: string, init?: any) => {
    const body = JSON.parse(String(init?.body ?? '{}'))
    const q = body?.variables?.q
    const edge = upstreamEdge(contentOf(q))
    return okGraphQL([edge])
  })
}

function contentOf(q?: string) {
  return q ? { title: `Result ${q}` } : {}
}

async function call(url: string, options: { method?: string; headers?: Record<string, string> } = {}) {
  const res = makeRes()
  await handler(makeReq(url, options) as any, res as any)
  return res
}

describe('api/search.js — F-04 CORS / origin policy', () => {
  beforeEach(() => {
    __resetRateLimitForTests()
    delete process.env.ALLOWED_ORIGINS
    delete process.env.JUSTWATCH_TIMEOUT_MS
    vi.stubGlobal('fetch', defaultFetch())
    vi.spyOn(console, 'error').mockImplementation(() => {})
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it('never emits a wildcard ACAO, even without an Origin header', async () => {
    const res = await call('/api/search?q=test&country=LB')
    expect(res.statusCode).toBe(200)
    expect(res.headers['access-control-allow-origin']).toBeUndefined()
    expect(res.headers['vary']).toContain('Origin')
  })

  it('rejects disallowed origins with 403 and no CORS approval', async () => {
    const res = await call('/api/search?q=test&country=LB', { headers: { origin: 'https://evil.example' } })
    expect(res.statusCode).toBe(403)
    expect(res.body.error).toBe('Origin not allowed')
    expect(res.headers['access-control-allow-origin']).toBeUndefined()
    expect(res.headers['cache-control']).toBe('no-store')
    expect(res.headers['vary']).toContain('Origin')
    expect(fetch).not.toHaveBeenCalled()
  })

  it('allows same-origin requests and echoes the exact Origin', async () => {
    const res = await call('/api/search?q=test&country=LB', {
      headers: { origin: 'https://onescreen-inky.vercel.app', host: 'onescreen-inky.vercel.app' },
    })
    expect(res.statusCode).toBe(200)
    expect(res.headers['access-control-allow-origin']).toBe('https://onescreen-inky.vercel.app')
    expect(res.headers['vary']).toContain('Origin')
  })

  it('allows the GitHub Pages origin by default', async () => {
    const res = await call('/api/search?q=test&country=LB', {
      headers: { origin: 'https://ns-research-me.github.io', host: 'onescreen-inky.vercel.app' },
    })
    expect(res.statusCode).toBe(200)
    expect(res.headers['access-control-allow-origin']).toBe('https://ns-research-me.github.io')
  })

  it('honours ALLOWED_ORIGINS only for exact HTTPS origins', async () => {
    process.env.ALLOWED_ORIGINS = 'https://preview.example.com, http://insecure.example.com, https://ok.example.com/path, garbage'
    const good = await call('/api/search?q=test&country=LB', { headers: { origin: 'https://preview.example.com' } })
    expect(good.statusCode).toBe(200)
    expect(good.headers['access-control-allow-origin']).toBe('https://preview.example.com')
    for (const origin of ['http://insecure.example.com', 'https://ok.example.com', 'https://ok.example.com/path', 'garbage']) {
      const bad = await call('/api/search?q=test&country=LB', { headers: { origin } })
      expect(bad.statusCode).toBe(403)
    }
  })

  it('rejects null, malformed and non-HTTPS origins', async () => {
    for (const origin of ['null', 'not a url', 'http://onescreen-inky.vercel.app', 'https://evil.example/path', 'https://onescreen-inky.vercel.app/']) {
      const res = await call('/api/search?q=test&country=LB', {
        headers: { origin, host: 'onescreen-inky.vercel.app' },
      })
      expect(res.statusCode).toBe(403)
      expect(res.headers['access-control-allow-origin']).toBeUndefined()
    }
  })

  it('does not approve disallowed preflight requests', async () => {
    const res = await call('/api/search?q=test', {
      method: 'OPTIONS',
      headers: { origin: 'https://evil.example', 'access-control-request-method': 'GET' },
    })
    expect(res.statusCode).toBe(403)
    expect(res.headers['access-control-allow-origin']).toBeUndefined()
  })

  it('answers allowed preflight with scoped CORS headers', async () => {
    const res = await call('/api/search?q=test', {
      method: 'OPTIONS',
      headers: { origin: 'https://ns-research-me.github.io' },
    })
    expect(res.statusCode).toBe(204)
    expect(res.headers['access-control-allow-origin']).toBe('https://ns-research-me.github.io')
    expect(res.headers['access-control-allow-methods']).toBe('GET, OPTIONS')
    expect(res.headers['access-control-allow-headers']).toBe('Content-Type')
    expect(res.headers['access-control-max-age']).toBe('600')
    expect(res.headers['cache-control']).toBe('no-store')
  })

  it('answers origin-less preflight without CORS headers', async () => {
    const res = await call('/api/search?q=test', { method: 'OPTIONS' })
    expect(res.statusCode).toBe(204)
    expect(res.headers['access-control-allow-origin']).toBeUndefined()
  })
})

describe('api/search.js — methods, parameters and headers', () => {
  beforeEach(() => {
    __resetRateLimitForTests()
    delete process.env.ALLOWED_ORIGINS
    delete process.env.JUSTWATCH_TIMEOUT_MS
    vi.stubGlobal('fetch', defaultFetch())
    vi.spyOn(console, 'error').mockImplementation(() => {})
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it('rejects non-GET methods with 405 + Allow', async () => {
    for (const method of ['POST', 'PUT', 'DELETE', 'PATCH', 'HEAD']) {
      const res = await call('/api/search?q=test', { method })
      expect(res.statusCode).toBe(405)
      expect(res.headers.allow).toBe('GET, OPTIONS')
      expect(res.body.error).toBe('Method not allowed')
      expect(res.headers['cache-control']).toBe('no-store')
    }
  })

  it('sets defensive headers and cache policy on success', async () => {
    const res = await call('/api/search?q=test&country=LB')
    expect(res.statusCode).toBe(200)
    expect(res.headers['x-content-type-options']).toBe('nosniff')
    expect(res.headers['referrer-policy']).toBe('no-referrer')
    expect(res.headers['x-frame-options']).toBe('DENY')
    expect(res.headers['content-security-policy']).toContain("default-src 'none'")
    expect(res.headers['content-security-policy']).toContain("frame-ancestors 'none'")
    expect(res.headers['cache-control']).toBe('public, s-maxage=3600, stale-while-revalidate=86400')
    expect(res.body.source).toBe('justwatch-live')
  })

  it('strictly validates query parameters', async () => {
    const cases: [string, number][] = [
      ['/api/search?q=test&country=LB&foo=bar', 400],
      ['/api/search?q=a&q=b&country=LB', 400],
      ['/api/search?popular=1&country=LB&country=US', 400],
      ['/api/search?popular=yes&country=LB', 400],
      ['/api/search?suggest=2&q=a&country=LB', 400],
      ['/api/search?popular=1&suggest=1&country=LB', 400],
      ['/api/search?popular=1&q=x&country=LB', 400],
      ['/api/search?country=LB', 400],
      ['/api/search?q=%20%20%20&country=LB', 400],
      ['/api/search?q=test&country=XX', 400],
      ['/api/search?q=test&country=__proto__', 400],
      ['/api/search?q=test&country=LB%0d%0aX-Injected:%20yes', 400],
      ['/api/search?suggest=1&country=LB', 400],
      [`/api/search?q=${'a'.repeat(101)}&country=LB`, 400],
      ['/api/search?q=a%00b&country=LB', 400],
      ['/api/search?q=a%0Ab&country=LB', 400],
      [`/api/search?q=test&${Array.from({ length: 17 }, (_, i) => `x${i}=1`).join('&')}`, 400],
    ]
    for (const [url, status] of cases) {
      const res = await call(url)
      expect(res.statusCode, url).toBe(status)
      expect(res.headers['cache-control']).toBe('no-store')
    }
    const ok = await call(`/api/search?q=${'a'.repeat(100)}&country=lb`)
    expect(ok.statusCode).toBe(200)
    expect(ok.body.country).toBe('LB')
    expect(ok.body.query).toBe('a'.repeat(100))
  })

  it('supports popular and suggest modes with distinct shapes', async () => {
    const popular = await call('/api/search?popular=1&country=LB')
    expect(popular.statusCode).toBe(200)
    expect(popular.body.popular).toBe(true)
    expect(popular.body.query).toBeNull()
    const suggest = await call('/api/search?suggest=1&q=inter&country=LB')
    expect(suggest.statusCode).toBe(200)
    expect(suggest.body.suggest).toBe(true)
    expect(suggest.body.query).toBe('inter')
    const flags0 = await call('/api/search?q=test&popular=0&suggest=0&country=LB')
    expect(flags0.statusCode).toBe(200)
    expect(flags0.body.popular).toBe(false)
    expect(flags0.body.suggest).toBe(false)
  })

  it('caps upstream edges at the mode limit and ignores malformed items', async () => {
    for (const limit of [30, 48, 8]) {
      const many = Array.from({ length: 150 }, (_, i) =>
        upstreamEdge({ id: `tm${i}` }, { title: `Title ${i}` }),
      )
      many.push({ node: null } as any)
      vi.stubGlobal('fetch', vi.fn(async () => okGraphQL(many)))
      const mode = limit === 30 ? 'search' : limit === 48 ? 'popular' : 'suggest'
      const url =
        mode === 'search'
          ? '/api/search?q=test&country=LB'
          : mode === 'popular'
            ? '/api/search?popular=1&country=LB'
            : '/api/search?suggest=1&q=test&country=LB'
      const res = await call(url)
      expect(res.statusCode, mode).toBe(200)
      expect(res.body.results.length).toBe(limit)
    }
  })
})

describe('api/search.js — F-01/F-05 upstream normalization and fail-closed errors', () => {
  beforeEach(() => {
    __resetRateLimitForTests()
    delete process.env.ALLOWED_ORIGINS
    delete process.env.JUSTWATCH_TIMEOUT_MS
    vi.stubGlobal('fetch', defaultFetch())
    vi.spyOn(console, 'error').mockImplementation(() => {})
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
    delete process.env.JUSTWATCH_TIMEOUT_MS
  })

  it('sanitizes every offer URL (javascript/data/host/credentials/port/http/tracking)', async () => {
    const urls: [string, string, string | null][] = [
      ['JS', 'javascript:alert(1)', null],
      ['Data', 'data:text/html,<script>alert(1)</script>', null],
      ['Evil', 'https://evil.example/track', null],
      ['Intranet', 'https://intranet.justwatch.com/dashboards/x', null],
      ['Creds', 'https://user:pass@www.netflix.com/title/1', null],
      ['Port', 'https://www.netflix.com:8443/title/1', null],
      ['Legacy', 'http://www.netflix.com/title/2?utm_source=x&ref=y&keep=1', 'https://www.netflix.com/title/2?keep=1'],
      ['Good', 'https://www.disneyplus.com/movies/x', 'https://www.disneyplus.com/movies/x'],
    ]
    const offers = urls.map(([name, url], i) => ({
      monetizationType: 'FLATRATE',
      standardWebURL: url,
      package: { packageId: 100 + i, clearName: name, shortName: name },
    }))
    vi.stubGlobal('fetch', vi.fn(async () => okGraphQL([upstreamEdge({}, {}, offers)])))
    const res = await call('/api/search?q=test&country=LB')
    expect(res.statusCode).toBe(200)
    const got = res.body.results[0].offers
    expect(got).toHaveLength(urls.length)
    for (let i = 0; i < urls.length; i++) {
      expect(got[i].provider).toBe(urls[i][0])
      expect(got[i].url, urls[i][0]).toBe(urls[i][2])
    }
  })

  it('pins posters to images.justwatch.com and drops hostile poster URLs', async () => {
    const cases: [string, string | null][] = [
      ['/poster/123/{profile}/.{format}', 'https://images.justwatch.com/poster/123/s592/poster.jpg'],
      ['https://images.justwatch.com/poster/456/s592/poster.jpg', 'https://images.justwatch.com/poster/456/s592/poster.jpg'],
      ['https://evil.example/poster/999/track.png', 'https://images.justwatch.com/poster/999/s592/poster.jpg'],
      ['https://evil.example/track.png', null],
      ['javascript:alert(1)//poster/1/', 'https://images.justwatch.com/poster/1/s592/poster.jpg'],
      ['data:image/svg+xml,<svg onload=alert(1)>', null],
      ['', null],
    ]
    for (const [posterUrl, expected] of cases) {
      vi.stubGlobal('fetch', vi.fn(async () => okGraphQL([upstreamEdge({}, { posterUrl })])))
      const res = await call('/api/search?q=test&country=LB')
      expect(res.statusCode, posterUrl).toBe(200)
      expect(res.body.results[0].posterUrl, posterUrl).toBe(expected)
    }
  })

  it('normalizes hostile/malformed fields into bounded strings and numbers', async () => {
    const edges = [
      upstreamEdge(
        {},
        {
          title: '<img src=x onerror=alert(1)>\u0000\n\tTitle',
          shortDescription: 'x'.repeat(5000),
          originalReleaseYear: 9999,
          posterUrl: 'nope',
          scoring: { imdbScore: 99 },
        },
        [
          { monetizationType: 'FLATRATE', standardWebURL: 'https://www.netflix.com/1', package: { packageId: 1, clearName: '<b>Provider</b>\u0007', shortName: 'x' } },
          { monetizationType: 'FLATRATE', standardWebURL: 'https://www.netflix.com/2', package: { packageId: 2, clearName: 12345, shortName: 'x' } },
        ],
      ),
      upstreamEdge({ id: 'bad id with spaces' }, { title: 'Dropped' }),
      upstreamEdge({ id: 'tm200', objectType: 'SHOW' }, { title: 'Show', originalReleaseYear: '2014', scoring: { tmdbScore: '9.5' } }),
    ]
    vi.stubGlobal('fetch', vi.fn(async () => okGraphQL(edges)))
    const res = await call('/api/search?q=test&country=LB')
    expect(res.statusCode).toBe(200)
    expect(res.body.results).toHaveLength(2)
    const first = res.body.results[0]
    expect(first.name).toBe('<img src=x onerror=alert(1)> Title')
    expect(first.overview.length).toBeLessThanOrEqual(2000)
    expect(first.year).toBe('')
    expect(first.rating).toBeNull()
    expect(first.posterUrl).toBeNull()
    expect(first.offers).toHaveLength(1)
    expect(first.offers[0].provider).toBe('<b>Provider</b>')
    const second = res.body.results[1]
    expect(second).toMatchObject({ id: 'tm200', type: 'tv', year: '2014', rating: null, name: 'Show' })
  })

  it('returns generic 502 for upstream failures without leaking details', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new Error('SECRET_UPSTREAM_MESSAGE sk-live-12345')
      }),
    )
    const res = await call('/api/search?q=test&country=LB')
    expect(res.statusCode).toBe(502)
    expect(res.body).toEqual({ error: 'Live search upstream failed', requestId: expect.any(String) })
    expect(res.bodyText).not.toContain('SECRET')
    expect(res.bodyText).not.toContain('sk-live')
    expect(res.body).not.toHaveProperty('detail')
    expect(res.headers['cache-control']).toBe('no-store')
    const logged = (console.error as any).mock.calls.flat().join(' ')
    expect(logged).not.toContain('SECRET')
  })

  it('returns generic 502 for non-OK upstream status, GraphQL errors, bad JSON and bad shape', async () => {
    const responses = [
      new Response('SECRET_BODY', { status: 500 }),
      new Response(JSON.stringify({ errors: [{ message: 'SECRET_GRAPHQL' }] }), { status: 200 }),
      new Response('{not json SECRET', { status: 200 }),
      new Response(JSON.stringify({ data: { popularTitles: { edges: 'nope' } } }), { status: 200 }),
      new Response(JSON.stringify({ data: null }), { status: 200 }),
      new Response(JSON.stringify([1, 2, 3]), { status: 200 }),
    ]
    for (const response of responses) {
      vi.stubGlobal('fetch', vi.fn(async () => response.clone()))
      const res = await call('/api/search?q=test&country=LB')
      expect(res.statusCode).toBe(502)
      expect(res.body.error).toBe('Live search upstream failed')
      expect(res.bodyText).not.toContain('SECRET')
      expect(res.bodyText).not.toContain('Unexpected')
      expect(res.bodyText).not.toContain('Unexpected token')
    }
  })

  it('rejects oversized upstream bodies without buffering past the cap', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('x'.repeat(2_100_000), { status: 200 })))
    const res = await call('/api/search?q=test&country=LB')
    expect(res.statusCode).toBe(502)
    expect(res.body.error).toBe('Live search upstream failed')
    expect(res.bodyText).not.toContain('too_large')
  })

  it('times out hung upstream requests with 504 and a generic body', async () => {
    process.env.JUSTWATCH_TIMEOUT_MS = '25'
    vi.stubGlobal(
      'fetch',
      vi.fn((_url: string, init: any) => {
        return new Promise((_resolve, reject) => {
          init.signal.addEventListener('abort', () => reject(init.signal.reason ?? new Error('aborted')))
        })
      }),
    )
    const started = Date.now()
    const res = await call('/api/search?q=test&country=LB')
    expect(Date.now() - started).toBeLessThan(2000)
    expect(res.statusCode).toBe(504)
    expect(res.body).toEqual({ error: 'Live search upstream timed out', requestId: expect.any(String) })
    expect(res.headers['cache-control']).toBe('no-store')
  })

  it('re-validates country/query in exported helpers (defense in depth)', async () => {
    await expect(searchTitles('test', 'LB; DROP')).rejects.toThrow('Unsupported country')
    await expect(searchTitles('', 'LB')).rejects.toThrow('Invalid query')
    await expect(searchTitles('a'.repeat(101), 'LB')).rejects.toThrow('Invalid query')
  })
})

describe('api/search.js — rate limiter', () => {
  beforeEach(() => {
    __resetRateLimitForTests()
    delete process.env.ALLOWED_ORIGINS
    vi.stubGlobal('fetch', defaultFetch())
    vi.spyOn(console, 'error').mockImplementation(() => {})
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it('limits each client ip and isolates other clients', async () => {
    const headers = { 'x-real-ip': '203.0.113.10' }
    for (let i = 0; i < 60; i++) {
      const res = await call('/api/search?q=test&country=LB', { headers })
      expect(res.statusCode).toBe(200)
    }
    const blocked = await call('/api/search?q=test&country=LB', { headers })
    expect(blocked.statusCode).toBe(429)
    expect(Number(blocked.headers['retry-after'])).toBeGreaterThanOrEqual(1)
    expect(blocked.headers['x-ratelimit-remaining']).toBe('0')
    expect(blocked.headers['cache-control']).toBe('no-store')
    const other = await call('/api/search?q=test&country=LB', { headers: { 'x-real-ip': '203.0.113.11' } })
    expect(other.statusCode).toBe(200)
  })

  it('createRateLimiter is a bounded fixed-window limiter', () => {
    let now = 1000
    const rl = createRateLimiter({ limit: 2, windowMs: 1000, maxKeys: 3, now: () => now })
    expect(rl.check('a').allowed).toBe(true)
    expect(rl.check('a').allowed).toBe(true)
    expect(rl.check('a').allowed).toBe(false)
    expect(rl.check('a').retryAfterSec).toBe(1)
    expect(rl.check('b').allowed).toBe(true)
    expect(rl.check('c').allowed).toBe(true)
    expect(rl.check('d').allowed).toBe(true)
    expect(rl.size()).toBeLessThanOrEqual(3)
    now = 2001
    expect(rl.check('a').allowed).toBe(true)
    rl.reset()
    expect(rl.size()).toBe(0)
  })
})
