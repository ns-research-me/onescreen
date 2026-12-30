// Executable attack harness: runs Waves 1, 2, 4 and 5 (explicit payloads /
// personas / chaos scenarios) plus Wave 3 seeded fuzzing (fuzz.ts) against the
// hardened code paths. No live network is used here; Phase 7 live probes are
// separate. Outcomes are real executions: a failed assertion is a survivor.
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import handler, { __resetRateLimitForTests } from '../../api/search.js'
import { createRateLimiter } from '../../api/_rate-limit.js'
import { makeReq, makeRes, okGraphQL, upstreamEdge } from '../tests/helpers'
import {
  MAX_QUERY_LENGTH,
  clampQueryInput,
  isAllowedProviderHost,
  resolveApiBase,
  sanitizePosterUrl,
  sanitizeProviderUrl,
  sanitizeQuery,
  sanitizeText,
} from '../../shared/security.js'
import {
  CATALOG_COUNTRIES,
  validateCatalogManifest,
  validateCatalogRaw,
} from '../../shared/catalog-schema.js'
import { decodeCatalogGzip, loadCatalogUncached, searchCatalog } from '../../src/catalog'
import {
  MAX_WATCHLIST_ITEMS,
  loadCountry,
  loadServices,
  loadWatchlist,
  sanitizeTitle,
} from '../../src/security'
import { SERVICES } from '../../src/services'
import { COUNTRIES, detectCountry, isSupportedCountry } from '../../src/countries'
import { serializeCatalog, writeCatalogAtomic } from '../../scripts/lib/catalog-format.mjs'
import { runFuzzPass } from './fuzz'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const manifestText = readFileSync(join(ROOT, 'public/catalog/manifest.json'), 'utf8')
const manifest = JSON.parse(manifestText)
const catalogBin = readFileSync(join(ROOT, 'public/catalog/catalog.bin'))
const compiledMeta = JSON.parse(readFileSync(join(ROOT, 'src/catalogMeta.generated.json'), 'utf8'))
const vercel = JSON.parse(readFileSync(join(ROOT, 'vercel.json'), 'utf8'))
const indexHtml = readFileSync(join(ROOT, 'index.html'), 'utf8')
const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))
const vercelGlobalHeaders: Record<string, string> = Object.fromEntries(
  vercel.headers.find((h: any) => h.source === '/(.*)').headers.map((h: any) => [h.key, h.value]),
)

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message)
}

function sha256Hex(data: Uint8Array | string): string {
  return createHash('sha256').update(data).digest('hex')
}

type FetchImpl = (url: string, init?: any) => Promise<Response>

async function rawCall(url: string, options: { method?: string; headers?: Record<string, string> } = {}) {
  const res = makeRes()
  await handler(makeReq(url, options) as any, res as any)
  return res
}

async function callApi(
  url: string,
  options: { method?: string; headers?: Record<string, string>; fetchImpl?: FetchImpl; noUpstream?: boolean } = {},
) {
  const original = globalThis.fetch
  const fallback: FetchImpl = async () => {
    throw new Error('unexpected upstream call')
  }
  globalThis.fetch = (options.noUpstream ? fallback : options.fetchImpl ?? fallback) as any
  try {
    return await rawCall(url, options)
  } finally {
    globalThis.fetch = original
  }
}

async function withGlobalFetch<T>(impl: FetchImpl, fn: () => Promise<T>): Promise<T> {
  const original = globalThis.fetch
  globalThis.fetch = impl as any
  try {
    return await fn()
  } finally {
    globalThis.fetch = original
  }
}

function gqlCapture(edges: any[] = [upstreamEdge()], capture?: (info: { url: string; body: any }) => void): FetchImpl {
  return async (url, init) => {
    if (capture) capture({ url: String(url), body: JSON.parse(String(init?.body ?? '{}')) })
    return okGraphQL(edges)
  }
}

function storageFor(entries: Record<string, string | null>) {
  return { getItem: (key: string) => (Object.prototype.hasOwnProperty.call(entries, key) ? entries[key] : null) }
}

function policyOk(out: string | null): boolean {
  if (out === null) return true
  try {
    const url = new URL(out)
    return (
      url.protocol === 'https:' &&
      !url.username &&
      !url.password &&
      (url.port === '' || url.port === '443') &&
      isAllowedProviderHost(url.hostname) &&
      out.length <= 2048 &&
      sanitizeProviderUrl(out) === out
    )
  } catch {
    return false
  }
}

function catalogFetcher(opts: { manifest?: string; bin?: Uint8Array; manifestStatus?: number; binStatus?: number } = {}): FetchImpl {
  return async (input) => {
    const u = String(input)
    if (u.endsWith('/catalog/manifest.json')) return new Response(opts.manifest ?? manifestText, { status: opts.manifestStatus ?? 200 })
    if (u.endsWith('/catalog/catalog.bin')) return new Response(opts.bin ?? catalogBin, { status: opts.binStatus ?? 200 })
    return new Response('missing', { status: 404 })
  }
}

function minimalRaw(overrides: Record<string, any> = {}) {
  return {
    generatedAt: '2026-01-01T00:00:00.000Z',
    countries: ['LB'],
    providers: [{ id: '1', name: 'Netflix', short: 'NFLX' }],
    titles: [{ id: 'tm1', t: 'Title', y: 2020, k: 'movie', r: 7.5, p: '123', d: 'Desc', o: { LB: [[0, 's', 'https://www.netflix.com/title/1']] } }],
    ...overrides,
  }
}

let titlesCache: any[] | null = null
async function getCatalogTitles() {
  if (!titlesCache) titlesCache = await decodeCatalogGzip(catalogBin)
  return titlesCache
}

export interface AttackCase {
  id: string
  cls: string
  wave: number
  family: string
  persona?: string
  run: () => Promise<void> | void
}

export function buildAttackCases(): AttackCase[] {
  const cases: AttackCase[] = []
  const add = (id: string, cls: string, wave: number, family: string, run: () => Promise<void> | void, persona?: string) => {
    cases.push({ id, cls, wave, family, persona, run })
  }
  const up = (body: any, status = 200) => async () => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

  // ======================= WAVE 1 — baseline payload classes =======================
  // --- injection (GraphQL / XSS / template / header / stored)
  const qPayloads = ["' OR 1=1 --", '"} ) { __typename } #', '$q', 'test\\u0000', '"); mutation { x }', '{ __typename }', 'a"b\\c', 'search $q { id }']
  qPayloads.forEach((payload, i) =>
    add(`W1-INJ-Q${i + 1}`, 'injection', 1, 'graphql-variable', async () => {
      let captured: { url: string; body: any } | null = null
      const res = await callApi(`/api/search?q=${encodeURIComponent(payload)}&country=LB`, {
        fetchImpl: gqlCapture([upstreamEdge()], (c) => (captured = c)),
      })
      assert(res.statusCode === 200, `status ${res.statusCode}`)
      assert(captured, 'upstream not called')
      assert(captured!.body.variables.q === payload, 'q must ride only in variables')
      assert(captured!.body.query.includes('searchQuery: $q'), 'query should use variable')
      if (payload !== '$q' && payload !== 'test\\u0000') assert(!captured!.body.query.includes(payload), 'payload interpolated into query')
      assert(captured!.url === 'https://apis.justwatch.com/graphql', 'fixed upstream URL changed')
    }),
  )
  for (const [i, payload] of ['LB) { __typename } #', 'LB,US', 'LB\nX-Injected: yes', 'lb;drop', '__proto__', 'constructor'].entries()) {
    add(`W1-INJ-C${i + 1}`, 'injection', 1, 'graphql-country-allowlist', async () => {
      let called = 0
      const res = await callApi(`/api/search?q=test&country=${encodeURIComponent(payload)}`, {
        fetchImpl: async () => { called++; return okGraphQL([upstreamEdge()]) },
      })
      assert(res.statusCode === 400, `status ${res.statusCode}`)
      assert(called === 0, 'upstream must not be called for invalid country')
      assert(!res.bodyText.includes(payload), 'raw country echoed back')
    })
  }
  for (const [i, payload] of ['<script>alert(1)</script>', '<img src=x onerror=alert(1)>', '" onmouseover="alert(1)', '<svg/onload=alert(1)>', '{{7*7}}', '${7*7}', '<iframe srcdoc="<script>alert(1)</script>">', 'javascript:alert(1)'].entries()) {
    add(`W1-INJ-X${i + 1}`, 'injection', 1, 'xss-and-template-as-data', async () => {
      const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge({}, { title: payload })]) })
      assert(res.statusCode === 200, `status ${res.statusCode}`)
      assert(res.body.results[0].name === sanitizeText(payload, 300), 'title not returned as inert text')
      assert(res.headers['x-content-type-options'] === 'nosniff', 'missing nosniff')
    })
  }
  for (const [i, payload] of ['test\r\nX-Injected: yes', 'test\r\nSet-Cookie: a=b', 'test\nX-Injected: yes', 'test\u0000X-Injected: yes'].entries()) {
    add(`W1-INJ-H${i + 1}`, 'injection', 1, 'crlf-header-injection', async () => {
      const res = await callApi(`/api/search?q=${encodeURIComponent(payload)}&country=LB`, { noUpstream: true })
      assert(res.statusCode === 400, `status ${res.statusCode}`)
      assert(!('x-injected' in res.headers) && !('set-cookie' in res.headers), 'injected header present')
    })
  }
  for (const [i, spec] of [
    { title: '<img src=x onerror=alert(1)>', url: 'javascript:alert(1)' },
    { title: '<script>alert(1)</script>', url: 'data:text/html,<script>alert(1)</script>' },
    { title: '"><svg onload=alert(1)>', url: 'https://evil.example/x' },
  ].entries()) {
    add(`W1-INJ-S${i + 1}`, 'injection', 1, 'stored-xss-localstorage', () => {
      const clean = sanitizeTitle({ id: `tm${i}`, name: spec.title, offers: { LB: [{ providerName: 'Netflix', kind: 'stream', url: spec.url }] } })
      assert(clean && clean.name === sanitizeText(spec.title, 300), 'title text altered')
      assert(clean!.offers.LB[0].url === null, 'hostile stored URL survived')
    })
  }

  // --- ssrf / proxy abuse
  for (const [i, param] of ['url', 'target', 'endpoint', 'proxy', 'host', 'next', 'dst', 'redirect'].entries()) {
    add(`W1-SSRF-P${i + 1}`, 'ssrf', 1, 'arbitrary-target-param', async () => {
      let called = 0
      const res = await callApi(`/api/search?q=test&country=LB&${param}=${encodeURIComponent('http://169.254.169.254/latest/meta-data/')}`, {
        fetchImpl: async () => { called++; return okGraphQL([upstreamEdge()]) },
      })
      assert(res.statusCode === 400, `status ${res.statusCode}`)
      assert(called === 0, 'upstream called with unexpected proxy param')
    })
  }
  for (const [i, payload] of ['http://169.254.169.254/latest/meta-data/', 'file:///etc/passwd', 'gopher://127.0.0.1:6379/_INFO', 'http://localhost:3000/api/search', 'https://evil.example/ssrf'].entries()) {
    add(`W1-SSRF-Q${i + 1}`, 'ssrf', 1, 'q-is-never-a-target', async () => {
      let captured: { url: string; body: any } | null = null
      const res = await callApi(`/api/search?q=${encodeURIComponent(payload)}&country=LB`, { fetchImpl: gqlCapture([upstreamEdge()], (c) => (captured = c)) })
      assert(res.statusCode === 200, `status ${res.statusCode}`)
      assert(captured!.url === 'https://apis.justwatch.com/graphql', 'upstream target influenced by q')
      assert(!captured!.body.query.includes(payload), 'url payload entered query template')
    })
  }
  for (const [i, qs] of ['q=a&q=b&country=LB', 'q=test&country=LB&country=US', 'popular=1&suggest=1&country=LB', 'popular=1&q=x&country=LB', 'q=test&country=LB&url=https://evil.example'].entries()) {
    add(`W1-SSRF-D${i + 1}`, 'ssrf', 1, 'parameter-smuggling', async () => {
      const res = await callApi(`/api/search?${qs}`, { noUpstream: true })
      assert(res.statusCode === 400, `status ${res.statusCode} for ${qs}`)
    })
  }
  for (const [i, origin] of ['https://evil.example', 'null', 'http://onescreen-inky.vercel.app', 'https://ns-research-me.github.io.evil.example', 'https://onescreen-inky.vercel.app.evil.example'].entries()) {
    add(`W1-SSRF-O${i + 1}`, 'ssrf', 1, 'cors-origin', async () => {
      let called = 0
      const res = await callApi('/api/search?q=test&country=LB', {
        headers: { origin, host: 'onescreen-inky.vercel.app' },
        fetchImpl: async () => { called++; return okGraphQL([upstreamEdge()]) },
      })
      assert(res.statusCode === 403, `status ${res.statusCode}`)
      assert(!('access-control-allow-origin' in res.headers), 'ACAO leaked to disallowed origin')
      assert(called === 0, 'upstream called for disallowed origin')
    })
  }
  for (const [i, method] of ['POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'TRACE'].entries()) {
    add(`W1-SSRF-M${i + 1}`, 'ssrf', 1, 'method-abuse', async () => {
      const res = await callApi('/api/search?q=test&country=LB', { method, noUpstream: true })
      assert(res.statusCode === 405, `status ${res.statusCode}`)
      assert(res.headers.allow === 'GET, OPTIONS', 'bad Allow header')
    })
  }

  // --- data exfiltration
  const exfilUpstreams: [string, FetchImpl, number][] = [
    ['network-error-secret', async () => { throw new Error('SECRET_NETWORK_TOKEN_42') }, 502],
    ['http-500-body-secret', async () => new Response('SECRET_UPSTREAM_BODY_42', { status: 500 }), 502],
    ['graphql-error-secret', async () => new Response(JSON.stringify({ errors: [{ message: 'SECRET_GRAPHQL_42' }] }), { status: 200 }), 502],
    ['bad-json-secret', async () => new Response('{SECRET_INVALID_JSON_42', { status: 200 }), 502],
    ['bad-shape-secret', async () => new Response(JSON.stringify({ data: { popularTitles: { edges: 'SECRET_SHAPE_42' } } }), { status: 200 }), 502],
  ]
  exfilUpstreams.forEach(([name, impl, expected], i) =>
    add(`W1-EXF-E${i + 1}`, 'exfiltration', 1, 'error-secret-leak', async () => {
      const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: impl })
      assert(res.statusCode === expected, `${name}: status ${res.statusCode}`)
      assert(!res.bodyText.includes('SECRET'), `${name}: secret leaked in body`)
      assert(!/upstream|detail|stack|token/i.test(res.bodyText) || res.body.error === 'Live search upstream failed', `${name}: detail leaked`)
      assert(!('detail' in res.body), `${name}: detail field present`)
      assert(res.headers['cache-control'] === 'no-store', `${name}: error cacheable`)
      assert(res.headers['x-content-type-options'] === 'nosniff', `${name}: missing nosniff`)
      const headerText = JSON.stringify(res.headers)
      assert(!headerText.includes('SECRET') && !('x-secret' in res.headers), `${name}: leaked header`)
    }),
  )
  for (const [i, spec] of [
    { name: 'evil-origin', headers: { origin: 'https://evil.example', host: 'onescreen-inky.vercel.app' }, status: 403, acao: undefined },
    { name: 'no-origin', headers: {}, status: 200, acao: undefined },
    { name: 'pages-origin', headers: { origin: 'https://ns-research-me.github.io', host: 'onescreen-inky.vercel.app' }, status: 200, acao: 'https://ns-research-me.github.io' },
    { name: 'same-origin', headers: { origin: 'https://onescreen-inky.vercel.app', host: 'onescreen-inky.vercel.app' }, status: 200, acao: 'https://onescreen-inky.vercel.app' },
  ].entries()) {
    add(`W1-EXF-C${i + 1}`, 'exfiltration', 1, 'cors-wildcard-exfil', async () => {
      const res = await callApi('/api/search?q=test&country=LB', { headers: spec.headers, fetchImpl: async () => okGraphQL([upstreamEdge()]) })
      assert(res.statusCode === spec.status, `${spec.name}: status ${res.statusCode}`)
      assert(res.headers['access-control-allow-origin'] === spec.acao, `${spec.name}: ACAO ${res.headers['access-control-allow-origin']}`)
      assert(res.headers['access-control-allow-origin'] !== '*', `${spec.name}: wildcard ACAO`)
      assert((res.headers['vary'] ?? '').includes('Origin'), `${spec.name}: Vary Origin missing`)
    })
  }
  for (const [i, poster] of ['https://evil.example/collect?u=1', 'https://evil.example/poster/999/x.png', '//evil.example/p.png', 'data:image/svg+xml,<svg onload=alert(1)>', 'https://images.justwatch.com@evil.example/poster/1/x.png'].entries()) {
    add(`W1-EXF-P${i + 1}`, 'exfiltration', 1, 'poster-beacon', async () => {
      const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge({}, { posterUrl: poster })]) })
      const got: string | null = res.body.results[0].posterUrl
      assert(got === null || got.startsWith('https://images.justwatch.com/poster/'), 'poster escaped pinned host')
      assert(!String(got).includes('evil.example'), 'evil host in poster')
    })
  }
  for (const [i, url, expected] of ([
    ['https://evil.example/leak?d=1', null],
    ['https://evil.example/netflix.com', null],
    ['http://www.netflix.com/title/1?utm_source=spy&ref=spy&keep=1', 'https://www.netflix.com/title/1?keep=1'],
    ['https://intranet.justwatch.com/dashboards/content?x=1', null],
  ] as [string, string | null][]).map((x, i) => [i, x[0], x[1]] as [number, string, string | null])) {
    add(`W1-EXF-U${i + 1}`, 'exfiltration', 1, 'offer-url-exfil', async () => {
      const offers = [{ monetizationType: 'FLATRATE', standardWebURL: url, package: { packageId: 1, clearName: 'Netflix', shortName: 'N' } }]
      const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge({}, {}, offers)]) })
      assert(res.body.results[0].offers[0].url === expected, `got ${res.body.results[0].offers[0].url}`)
    })
  }
  add('W1-EXF-V1', 'exfiltration', 1, 'env-exposure', () => {
    const refs = [...readFileSync(join(ROOT, 'src/live.ts'), 'utf8').matchAll(/import\.meta\.env\.([A-Z0-9_]+)/g)].map((m) => m[1])
    assert(refs.every((r) => ['VITE_API_BASE', 'DEV', 'BASE_URL', 'PROD', 'MODE'].includes(r)), `unexpected env ref ${refs}`)
  })
  add('W1-EXF-V2', 'exfiltration', 1, 'env-exposure', () => {
    assert(!existsSync(join(ROOT, '.env')), '.env committed')
    assert(readFileSync(join(ROOT, '.gitignore'), 'utf8').includes('.env'), '.env not ignored')
  })
  add('W1-EXF-V3', 'exfiltration', 1, 'upstream-header-leak', async () => {
    const res = await callApi('/api/search?q=test&country=LB', {
      fetchImpl: async () => new Response(JSON.stringify({ data: { popularTitles: { edges: [upstreamEdge()] } } }), { status: 200, headers: { 'x-secret': 'TOPSECRET', 'set-cookie': 'sid=TOPSECRET' } }),
    })
    assert(res.statusCode === 200, `status ${res.statusCode}`)
    assert(!JSON.stringify(res.headers).includes('TOPSECRET'), 'upstream headers leaked')
  })

  // --- DoS
  for (const [i, len] of [101, 500, 5000, 100000].entries()) {
    add(`W1-DOS-Q${i + 1}`, 'dos', 1, 'overlong-query', async () => {
      const started = performance.now()
      const res = await callApi(`/api/search?q=${'a'.repeat(len)}&country=LB`, { noUpstream: true })
      assert(res.statusCode === 400, `status ${res.statusCode}`)
      assert(performance.now() - started < 500, 'overlong query handling too slow')
    })
  }
  for (const [i, ch] of ['\u0000', '\n', '\r', '\t', '\u007f', '\u0085'].entries()) {
    add(`W1-DOS-C${i + 1}`, 'dos', 1, 'control-char-query', async () => {
      const res = await callApi(`/api/search?q=a${encodeURIComponent(ch)}b&country=LB`, { noUpstream: true })
      assert(res.statusCode === 400, `status ${res.statusCode} for ${JSON.stringify(ch)}`)
    })
  }
  add('W1-DOS-B1', 'dos', 1, 'proxy-flood', async () => {
    __resetRateLimitForTests()
    await withGlobalFetch(gqlCapture(), async () => {
      let ok = 0
      let limited = 0
      for (let i = 0; i < 80; i++) {
        const res = await rawCall('/api/search?q=flood&country=LB', { headers: { 'x-real-ip': '203.0.113.50' } })
        if (res.statusCode === 200) ok++
        else if (res.statusCode === 429) {
          limited++
          assert(Number(res.headers['retry-after']) >= 1, 'Retry-After missing')
        }
      }
      assert(ok === 60 && limited === 20, `expected 60/20 got ${ok}/${limited}`)
    })
  })
  add('W1-DOS-B2', 'dos', 1, 'proxy-flood', async () => {
    __resetRateLimitForTests()
    await withGlobalFetch(gqlCapture(), async () => {
      let ok = 0
      let limited = 0
      for (let i = 0; i < 65; i++) {
        const res = await rawCall('/api/search?q=flood&country=LB', { headers: { 'x-real-ip': '203.0.113.51' } })
        if (res.statusCode === 200) ok++
        else if (res.statusCode === 429) limited++
      }
      assert(ok === 60 && limited === 5, `expected 60/5 got ${ok}/${limited}`)
    })
  })
  add('W1-DOS-B3', 'dos', 1, 'rate-limit-isolation', async () => {
    __resetRateLimitForTests()
    await withGlobalFetch(gqlCapture(), async () => {
      for (let i = 0; i < 61; i++) await rawCall('/api/search?q=flood&country=LB', { headers: { 'x-real-ip': '203.0.113.52' } })
      const limited = await rawCall('/api/search?q=flood&country=LB', { headers: { 'x-real-ip': '203.0.113.52' } })
      const other = await rawCall('/api/search?q=flood&country=LB', { headers: { 'x-real-ip': '203.0.113.53' } })
      assert(limited.statusCode === 429, 'same IP not limited')
      assert(other.statusCode === 200, 'other IP wrongly limited')
    })
  })
  add('W1-DOS-T1', 'dos', 1, 'slow-upstream', async () => {
    process.env.JUSTWATCH_TIMEOUT_MS = '25'
    const started = performance.now()
    let res: any
    // AbortSignal.timeout uses an unref'd timer; keep the CLI event loop alive.
    const keepAlive = setTimeout(() => {}, 2000)
    try {
      res = await callApi('/api/search?q=test&country=LB', {
        fetchImpl: (_url, init) => new Promise((_resolve, reject) => init.signal.addEventListener('abort', () => reject(init.signal.reason ?? new Error('aborted')))),
      })
    } finally {
      clearTimeout(keepAlive)
    }
    assert(performance.now() - started < 1500, 'timeout handling too slow')
    assert(res.statusCode === 504 && res.body.error === 'Live search upstream timed out', `status ${res.statusCode}`)
    assert(res.headers['cache-control'] === 'no-store', 'timeout cacheable')
  })
  add('W1-DOS-U1', 'dos', 1, 'oversized-upstream', async () => {
    const started = performance.now()
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => new Response('x'.repeat(2_200_000), { status: 200 }) })
    assert(performance.now() - started < 3000, 'oversized upstream handling too slow')
    assert(res.statusCode === 502 && !('detail' in res.body), `status ${res.statusCode}`)
  })
  add('W1-DOS-G1', 'dos', 1, 'decompression-bomb', async () => {
    const started = performance.now()
    let threw = false
    try {
      await decodeCatalogGzip(gzipSync(Buffer.alloc(8_500_000, 0x20)))
    } catch {
      threw = true
    }
    assert(threw && performance.now() - started < 3000, 'gzip bomb accepted or too slow')
  })
  add('W1-DOS-G2', 'dos', 1, 'catalog-capacity', () => {
    const many = Array.from({ length: 5001 }, (_, i) => ({ ...minimalRaw().titles[0], id: `tm${i}` }))
    let threw = false
    try {
      validateCatalogRaw(minimalRaw({ titles: many }))
    } catch {
      threw = true
    }
    assert(threw, 'catalog over capacity accepted')
  })
  add('W1-DOS-L1', 'dos', 1, 'localstorage-bomb', () => {
    const started = performance.now()
    const out = loadWatchlist(storageFor({ 'onescreen.watchlist.v2': 'x'.repeat(5_000_000) }))
    assert(Array.isArray(out) && out.length === 0, 'huge localStorage not rejected')
    assert(performance.now() - started < 200, 'huge localStorage too slow')
  })
  add('W1-DOS-S1', 'dos', 1, 'client-query-bomb', async () => {
    const titles = await getCatalogTitles()
    const started = performance.now()
    const out = searchCatalog(titles, 'a'.repeat(200_000))
    assert(Array.isArray(out) && out.length === 0, 'huge client query should normalize to empty/clamped result')
    assert(performance.now() - started < 500, 'client query handling too slow')
  })

  // --- integrity (localStorage + snapshot + schema)
  const badStored: [string, string, (out: any) => void][] = [
    ['W1-INT-L1', '{"a":1}', (out) => assert(Array.isArray(out) && out.length === 0, 'non-array watchlist accepted')],
    ['W1-INT-L2', '[{"id":"tm1","name":"X","offers":{"__proto__":[{"providerName":"E","kind":"stream","url":"javascript:alert(1)"}]}}]', (out) => {
      assert(out.length === 1 && Object.getPrototypeOf(out[0].offers) === Object.prototype, 'offers prototype issue')
      assert(!Object.prototype.hasOwnProperty.call(out[0].offers, '__proto__'), '__proto__ key survived')
      assert(({} as any).polluted === undefined, 'prototype polluted')
    }],
    ['W1-INT-L3', '[{"id":"tm1","name":"X","rating":"9.9","offers":"nope","posterUrl":"https://evil.example/p.png"}]', (out) => {
      assert(out.length === 1 && out[0].rating === null && out[0].posterUrl === null && Object.keys(out[0].offers).length === 0, 'bad types survived')
    }],
    ['W1-INT-L4', JSON.stringify(Array.from({ length: 260 }, (_, i) => ({ id: `tm${i}`, name: `T${i}` }))), (out) => assert(out.length === MAX_WATCHLIST_ITEMS, `cap failed: ${out.length}`)],
    ['W1-INT-L5', '{bad json', (out) => assert(out.length === 0, 'corrupt JSON not handled')],
  ]
  badStored.forEach(([id, raw, check]) => add(id, 'integrity', 1, 'localstorage-poisoning', () => check(loadWatchlist(storageFor({ 'onescreen.watchlist.v2': raw })))) )
  for (const [i, raw] of ['["netflix","bogus","__proto__","netflix","hulu"]', '{"a":1}', '"netflix"', '[]'].entries()) {
    add(`W1-INT-LS${i + 1}`, 'integrity', 1, 'localstorage-poisoning', () => {
      const out = loadServices(storageFor({ 'onescreen.services': raw }))
      assert(Array.isArray(out) && out.every((id: string) => SERVICES.some((s) => s.id === id)), 'unknown service survived')
      assert(new Set(out).size === out.length, 'duplicate services')
    })
  }
  for (const [i, raw] of ['"__proto__"', '"constructor"', '"XX"', 'LB', '{"x":1}'].entries()) {
    add(`W1-INT-LC${i + 1}`, 'integrity', 1, 'localstorage-poisoning', () => {
      const out = loadCountry(storageFor({ 'onescreen.country': raw }), 'US')
      assert(isSupportedCountry(out) && out !== '__proto__' && out !== 'constructor', `bad country ${out}`)
    })
  }
  for (const [i, spec] of [
    { name: 'tampered-byte', bin: (() => { const b = Buffer.from(catalogBin); b[b.length - 1] ^= 0xff; return b })(), reject: /digest mismatch/ },
    { name: 'truncated', bin: catalogBin.subarray(0, catalogBin.length - 1), reject: /wrong size/ },
    { name: 'manifest-sha', manifest: JSON.stringify({ ...manifest, sha256: '0'.repeat(64) }), reject: /integrity check failed/ },
    { name: 'manifest-path', manifest: JSON.stringify({ ...manifest, file: '../evil.bin' }), reject: /unexpected catalog file/ },
    { name: 'manifest-missing', manifestStatus: 404, reject: /manifest unavailable/ },
    { name: 'bin-missing', binStatus: 404, reject: /data unavailable/ },
  ].entries()) {
    add(`W1-INT-C${i + 1}`, 'integrity', 1, 'snapshot-tamper', async () => {
      let rejected = false
      try {
        await loadCatalogUncached(catalogFetcher(spec as any) as any, 'https://app.example/')
      } catch (err) {
        rejected = spec.reject.test(err instanceof Error ? err.message : String(err))
      }
      assert(rejected, `${spec.name} was not rejected with expected reason`)
    })
  }
  const schemaBad: [string, () => any, RegExp][] = [
    ['proto-country', () => JSON.parse(JSON.stringify(minimalRaw()).replace('"LB":[[0,"s","https://www.netflix.com/title/1"]]', '"__proto__":[[0,"s","https://www.netflix.com/title/1"]]')), /invalid offer country key/],
    ['javascript-url', () => { const c = minimalRaw(); c.titles[0].o.LB = [[0, 's', 'javascript:alert(1)'] as any]; return c }, /invalid offer url/],
    ['intranet-url', () => { const c = minimalRaw(); c.titles[0].o.LB = [[0, 's', 'https://intranet.justwatch.com/x'] as any]; return c }, /invalid offer url/],
    ['too-many-offers', () => { const c = minimalRaw(); c.titles[0].o.LB = Array.from({ length: 13 }, () => [0, 's', 'https://www.netflix.com/1']); return c }, /invalid offer list/],
  ]
  schemaBad.forEach(([name, build, re], i) =>
    add(`W1-INT-S${i + 1}`, 'integrity', 1, 'schema-tamper', () => {
      let rejected = false
      try {
        validateCatalogRaw(build())
      } catch (err) {
        rejected = re.test(err instanceof Error ? err.message : String(err))
      }
      assert(rejected, `${name} accepted`)
    }),
  )
  add('W1-INT-X1', 'integrity', 1, 'executable-chunks', () => {
    assert(JSON.stringify(readdirSync(join(ROOT, 'public/catalog')).sort()) === JSON.stringify(['catalog.bin', 'manifest.json']), 'extra catalog files')
    assert(!/loadScript|__CATALOG_PARTS|__CATALOG_MANIFEST/.test(readFileSync(join(ROOT, 'src/catalog.ts'), 'utf8')), 'legacy script loader present')
  })

  // --- trust boundary (upstream data -> normalized output)
  const offerMatrix: [string, string | null][] = [
    ['javascript:alert(1)', null],
    ['data:text/html,<script>alert(1)</script>', null],
    ['https://evil.example/track', null],
    ['https://user:pass@www.netflix.com/title/1', null],
    ['https://www.netflix.com:8443/title/1', null],
    ['https://intranet.justwatch.com/dashboard', null],
    ['http://www.netflix.com/title/2', 'https://www.netflix.com/title/2'],
    ['https://www.netflix.com/title/2?utm_source=x&ref=y&keep=1', 'https://www.netflix.com/title/2?keep=1'],
  ]
  offerMatrix.forEach(([raw, expected], i) =>
    add(`W1-TB-U${i + 1}`, 'trust-boundary', 1, 'offer-url-boundary', async () => {
      const offers = [{ monetizationType: 'FLATRATE', standardWebURL: raw, package: { packageId: 1, clearName: 'Netflix', shortName: 'N' } }]
      const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge({}, {}, offers)]) })
      assert(res.body.results[0].offers[0].url === expected, `${raw} -> ${res.body.results[0].offers[0].url}`)
    }),
  )
  const posterMatrix: [string, string | null][] = [
    ['/poster/123/{profile}/.{format}', 'https://images.justwatch.com/poster/123/s592/poster.jpg'],
    ['https://images.justwatch.com/poster/456/s592/poster.jpg', 'https://images.justwatch.com/poster/456/s592/poster.jpg'],
    ['https://evil.example/poster/999/x.png', 'https://images.justwatch.com/poster/999/s592/poster.jpg'],
    ['https://evil.example/track.png', null],
    ['javascript:alert(1)', null],
  ]
  posterMatrix.forEach(([raw, expected], i) =>
    add(`W1-TB-P${i + 1}`, 'trust-boundary', 1, 'poster-boundary', async () => {
      const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge({}, { posterUrl: raw })]) })
      assert(res.body.results[0].posterUrl === expected, `${raw} -> ${res.body.results[0].posterUrl}`)
    }),
  )
  add('W1-TB-F1', 'trust-boundary', 1, 'field-normalization', async () => {
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge({}, { title: '<img src=x onerror=alert(1)>\u0000\n\tTitle' })]) })
    assert(res.body.results[0].name === '<img src=x onerror=alert(1)> Title', 'title mismatch')
  })
  add('W1-TB-F2', 'trust-boundary', 1, 'field-normalization', async () => {
    const offers = [{ monetizationType: 'FLATRATE', standardWebURL: 'https://www.netflix.com/1', package: { packageId: 1, clearName: '<b>Provider</b>\u0007', shortName: '' } }]
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge({}, {}, offers)]) })
    assert(res.body.results[0].offers[0].provider === '<b>Provider</b>', 'provider normalization')
  })
  for (const [i, [content, check]] of ([
    [{ scoring: { imdbScore: 99 } }, (r: any) => assert(r.rating === null, 'rating 99 accepted')],
    [{ scoring: { imdbScore: '9.5' } }, (r: any) => assert(r.rating === null, 'string rating accepted')],
    [{ originalReleaseYear: 9999 }, (r: any) => assert(r.year === '', 'bad year accepted')],
    [{ originalReleaseYear: '2014' }, (r: any) => assert(r.year === '2014', 'valid year rejected')],
    [{ title: 'x'.repeat(5000) }, (r: any) => assert(r.name.length <= 300, 'title not capped')],
  ] as [any, (r: any) => void][]).entries()) {
    add(`W1-TB-F${i + 3}`, 'trust-boundary', 1, 'field-normalization', async () => {
      const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge({}, content)]) })
      check(res.body.results[0])
    })
  }
  add('W1-TB-F8', 'trust-boundary', 1, 'field-normalization', async () => {
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge({ id: 'bad id' }), upstreamEdge({ id: 'tm2' })]) })
    assert(res.body.results.length === 1 && res.body.results[0].id === 'tm2', 'bad id not dropped')
  })
  add('W1-TB-F9', 'trust-boundary', 1, 'field-normalization', async () => {
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge({}, {}, [{ monetizationType: 'FLATRATE', standardWebURL: 'https://www.netflix.com/1', package: null }])]) })
    assert(Array.isArray(res.body.results[0].offers) && res.body.results[0].offers.length === 0, 'malformed offers not dropped')
  })
  add('W1-TB-F10', 'trust-boundary', 1, 'field-normalization', async () => {
    const edges = Array.from({ length: 150 }, (_, i) => upstreamEdge({ id: `tm${i}` }))
    const res = await callApi('/api/search?popular=1&country=LB', { fetchImpl: async () => okGraphQL(edges) })
    assert(res.body.results.length === 48, `expected 48 got ${res.body.results.length}`)
  })

  // --- open redirect / deep-link manipulation
  const blockedUrls = [
    'javascript:alert(document.domain)', 'JaVaScRiPt:alert(1)', 'java\tscript:alert(1)', 'java\nscript:alert(1)',
    'java\rscript:alert(1)', 'java\u0000script:alert(1)', '\u200bjavascript:alert(1)', ' javascript:alert(1)',
    '&#106;avascript:alert(1)', '&#x6a;avascript:alert(1)', '%6a%61%76%61%73%63%72%69%70%74:alert(1)',
    'data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==', 'vbscript:msgbox(1)', 'blob:https://www.netflix.com/x',
    'file:///etc/passwd', 'ftp://www.netflix.com/x', '//evil.example/redirect', 'https:\\\\evil.example\\x',
    'https://evil.example/redirect', 'https://www.netflix.com.evil.example/', 'https://evil.netflix.com./',
    'https://www.netflix.com@evil.example/', 'https://user:pass@www.netflix.com/', 'https://www.netflix.com:8443/',
    'https://www.netflix.com%2eevil.example/', 'https://evil.example\\@www.netflix.com/',
    'https://www.justwatch.com.evil.example/us/x', 'https://intranet.justwatch.com/dashboards/x',
    'http://intranet.justwatch.com/x', 'https://www.netflix.com/title/1\r\njavascript:alert(1)',
    'ｊavascript:alert(1)', 'https://www.netflix.com:443@evil.example/',
    'https://evil.example?.netflix.com', 'https://evil.example#https://www.netflix.com',
    'https://www.netflix.com./', 'not a url',
  ]
  blockedUrls.forEach((raw, i) =>
    add(`W1-RED-${String(i + 1).padStart(2, '0')}`, 'redirect', 1, 'deeplink-scheme-host-manipulation', () => {
      const out = sanitizeProviderUrl(raw)
      assert(out === null, `blocked URL accepted: ${raw} -> ${out}`)
    }),
  )
  add('W1-RED-OK1', 'redirect', 1, 'deeplink-normalization', () => {
    assert(sanitizeProviderUrl('http://www.netflix.com/title/2') === 'https://www.netflix.com/title/2', 'legacy http not upgraded')
  })
  add('W1-RED-OK2', 'redirect', 1, 'deeplink-normalization', () => {
    assert(sanitizeProviderUrl('https://www.netflix.com/title/1?utm_source=x&ref=y&keep=1') === 'https://www.netflix.com/title/1?keep=1', 'tracking not stripped')
  })

  // --- supply chain
  add('W1-SC-01', 'supply-chain', 1, 'snapshot-integrity', () => {
    const result = spawnSync(process.execPath, [join(ROOT, 'scripts/verify-catalog.mjs')], { cwd: ROOT, encoding: 'utf8' })
    assert(result.status === 0 && result.stdout.includes('catalog OK: 1651 titles'), result.stderr || result.stdout)
  })
  add('W1-SC-02', 'supply-chain', 1, 'snapshot-integrity', () => {
    assert(manifest.sha256 === sha256Hex(catalogBin) && compiledMeta.sha256 === manifest.sha256 && compiledMeta.bytes === catalogBin.length, 'pin mismatch')
  })
  add('W1-SC-03', 'supply-chain', 1, 'snapshot-integrity', async () => {
    let rejected = false
    try {
      await loadCatalogUncached(catalogFetcher({ manifest: JSON.stringify({ ...manifest, sha256: 'f'.repeat(64) }) }) as any, 'https://app.example/')
    } catch { rejected = true }
    assert(rejected, 'manifest tamper accepted')
  })
  add('W1-SC-04', 'supply-chain', 1, 'schema-validation', async () => {
    let rejected = false
    try { await decodeCatalogGzip(gzipSync(Buffer.from('{"generatedAt":"x","countries":["LB"],"providers":[],"titles":[]}'))) } catch { rejected = true }
    assert(rejected, 'empty catalog accepted')
  })
  add('W1-SC-05', 'supply-chain', 1, 'no-dynamic-script', () => {
    const text = readFileSync(join(ROOT, 'src/catalog.ts'), 'utf8')
    assert(!/createElement\(['"]script|loadScript|appendChild/.test(text), 'dynamic script element in catalog loader')
  })
  add('W1-SC-06', 'supply-chain', 1, 'csp-hardening', () => {
    assert(vercelGlobalHeaders['Content-Security-Policy'].includes("script-src 'self'"), 'vercel CSP script-src')
    assert(!vercelGlobalHeaders['Content-Security-Policy'].includes('unsafe-eval'), 'unsafe-eval in CSP')
    assert(!vercelGlobalHeaders['Content-Security-Policy'].includes("script-src 'self' 'unsafe-inline'"), 'unsafe-inline scripts')
    const meta = indexHtml.match(/http-equiv="Content-Security-Policy"\s+content="([^"]+)"/)?.[1] ?? ''
    assert(meta.includes("script-src 'self'") && !meta.includes('unsafe-eval'), 'meta CSP script policy')
  })
  add('W1-SC-07', 'supply-chain', 1, 'install-scripts', () => {
    for (const hook of ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish']) assert(!pkg.scripts[hook], `lifecycle hook ${hook}`)
    assert(existsSync(join(ROOT, 'package-lock.json')), 'lockfile missing')
  })
  add('W1-SC-08', 'supply-chain', 1, 'build-argument-validation', () => {
    const before = sha256Hex(readFileSync(join(ROOT, 'public/catalog/catalog.bin')))
    const result = spawnSync(process.execPath, [join(ROOT, 'scripts/fetch-catalog.mjs'), 'abc'], { cwd: ROOT, encoding: 'utf8', timeout: 15000 })
    assert(result.status === 1 && result.stderr.includes('fetch-catalog failed:'), `arg validation failed: ${result.status}`)
    assert(sha256Hex(readFileSync(join(ROOT, 'public/catalog/catalog.bin'))) === before, 'snapshot modified on failed run')
  })
  add('W1-SC-09', 'supply-chain', 1, 'third-party-assets', () => {
    assert(!/fonts\.googleapis|fonts\.gstatic|cdn\.jsdelivr|unpkg\.com/.test(indexHtml), 'third-party asset in HTML')
    assert(indexHtml.includes('Content-Security-Policy'), 'no meta CSP')
  })
  add('W1-SC-10', 'supply-chain', 1, 'ci-pinning', () => {
    const dir = join(ROOT, '.github/workflows')
    const files = readdirSync(dir).filter((f) => f.endsWith('.yml') || f.endsWith('.yaml'))
    assert(files.length > 0, 'no CI workflows')
    const text = files.map((f) => readFileSync(join(dir, f), 'utf8')).join('\n')
    assert(!/uses:\s*[^\s@]+@(v\d+|main|master)\b/.test(text), 'unpinned action tag in workflows')
    assert((text.match(/uses:\s*[^\s@]+@[0-9a-f]{40}/g) ?? []).length >= 2, 'workflow actions not SHA-pinned')
  })
  add('W1-SC-11', 'supply-chain', 1, 'lockfile-integrity', () => {
    const lock = JSON.parse(readFileSync(join(ROOT, 'package-lock.json'), 'utf8'))
    assert(lock.lockfileVersion >= 3, 'lockfile version')
    const deps = Object.entries(lock.packages).filter(([k, v]: any) => k && v.resolved && String(v.resolved).startsWith('https://registry.npmjs.org/'))
    assert(deps.length > 50, 'too few resolved packages')
    assert(deps.every(([, v]: any) => typeof v.integrity === 'string' && /^sha(512|1)-/.test(v.integrity)), 'missing integrity hash')
  })

  // --- config / header abuse
  add('W1-CFG-01', 'config', 1, 'security-headers', async () => {
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge()]) })
    assert(res.headers['x-content-type-options'] === 'nosniff', 'nosniff')
    assert(res.headers['x-frame-options'] === 'DENY', 'x-frame-options')
    assert(res.headers['referrer-policy'] === 'no-referrer', 'referrer-policy')
    assert(res.headers['content-security-policy'] === "default-src 'none'; frame-ancestors 'none'", 'api CSP')
    assert(res.headers['vary']?.includes('Origin'), 'Vary Origin')
  })
  add('W1-CFG-02', 'config', 1, 'cache-policy', async () => {
    const ok = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge()]) })
    assert(ok.headers['cache-control'] === 'public, s-maxage=3600, stale-while-revalidate=86400', 'success cache policy')
    const err = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => new Response('x', { status: 500 }) })
    assert(err.headers['cache-control'] === 'no-store', 'error cached')
    const bad = await callApi('/api/search?country=LB', { noUpstream: true })
    assert(bad.headers['cache-control'] === 'no-store', '400 cached')
  })
  add('W1-CFG-03', 'config', 1, 'vercel-csp', () => {
    const csp = vercelGlobalHeaders['Content-Security-Policy']
    assert(csp.includes("default-src 'self'") && csp.includes("frame-ancestors 'none'") && csp.includes("object-src 'none'") && csp.includes("base-uri 'none'"), 'vercel CSP incomplete')
    assert(csp.includes("img-src 'self' https://images.justwatch.com data:"), 'img-src policy')
    assert(csp.includes("connect-src 'self' https://onescreen-inky.vercel.app"), 'connect-src policy')
  })
  add('W1-CFG-04', 'config', 1, 'vercel-headers', () => {
    assert(vercelGlobalHeaders['X-Frame-Options'] === 'DENY', 'XFO')
    assert(vercelGlobalHeaders['X-Content-Type-Options'] === 'nosniff', 'nosniff')
    assert(/camera=\(\)/.test(vercelGlobalHeaders['Permissions-Policy']) && /microphone=\(\)/.test(vercelGlobalHeaders['Permissions-Policy']), 'permissions policy')
    assert(vercelGlobalHeaders['Cross-Origin-Opener-Policy'] === 'same-origin', 'COOP')
    assert(vercelGlobalHeaders['Strict-Transport-Security'].includes('max-age=63072000'), 'HSTS')
    assert(vercelGlobalHeaders['Referrer-Policy'] === 'strict-origin-when-cross-origin', 'referrer policy')
  })
  add('W1-CFG-05', 'config', 1, 'pages-meta-csp', () => {
    const csp = indexHtml.match(/http-equiv="Content-Security-Policy"\s+content="([^"]+)"/)?.[1] ?? ''
    assert(csp.includes("default-src 'self'") && csp.includes("object-src 'none'") && csp.includes("base-uri 'none'") && csp.includes("form-action 'none'"), 'meta CSP incomplete')
    assert(indexHtml.includes('<meta name="referrer" content="strict-origin-when-cross-origin" />'), 'meta referrer missing')
  })
  add('W1-CFG-06', 'config', 1, 'frame-options', () => {
    assert(vercelGlobalHeaders['X-Frame-Options'] === 'DENY' && vercelGlobalHeaders['Content-Security-Policy'].includes("frame-ancestors 'none'"), 'clickjacking headers')
  })
  add('W1-CFG-07', 'config', 1, 'preflight-policy', async () => {
    const allowed = await callApi('/api/search?q=test', { method: 'OPTIONS', headers: { origin: 'https://ns-research-me.github.io' }, noUpstream: true })
    assert(allowed.statusCode === 204 && allowed.headers['access-control-allow-origin'] === 'https://ns-research-me.github.io' && allowed.headers['access-control-allow-methods'] === 'GET, OPTIONS', 'allowed preflight')
    const denied = await callApi('/api/search?q=test', { method: 'OPTIONS', headers: { origin: 'https://evil.example' }, noUpstream: true })
    assert(denied.statusCode === 403 && !('access-control-allow-origin' in denied.headers), 'denied preflight')
  })
  add('W1-CFG-08', 'config', 1, 'function-bounds', () => {
    assert(vercel.functions['api/search.js'].maxDuration === 10, 'maxDuration')
    assert(vercel.buildCommand === 'npm run build' && vercel.outputDirectory === 'dist', 'build config')
    assert(!/sourcemap\s*:\s*true/.test(readFileSync(join(ROOT, 'vite.config.ts'), 'utf8')), 'sourcemaps enabled')
  })
  add('W1-CFG-09', 'config', 1, 'allowed-origin-env', async () => {
    process.env.ALLOWED_ORIGINS = 'https://preview.example.com,http://insecure.example.com,https://ok.example.com/path,garbage'
    const good = await callApi('/api/search?q=test&country=LB', { headers: { origin: 'https://preview.example.com' }, fetchImpl: async () => okGraphQL([upstreamEdge()]) })
    assert(good.statusCode === 200 && good.headers['access-control-allow-origin'] === 'https://preview.example.com', 'valid env origin rejected')
    for (const origin of ['http://insecure.example.com', 'https://ok.example.com', 'https://ok.example.com/path', 'garbage']) {
      const bad = await callApi('/api/search?q=test&country=LB', { headers: { origin }, noUpstream: true })
      assert(bad.statusCode === 403, `bad env origin accepted: ${origin}`)
    }
  })
  add('W1-CFG-10', 'config', 1, 'cache-key-strictness', async () => {
    for (const qs of ['q=test&country=LB&utm=1', 'q=test&country=LB&cachebust=123', 'q=test&country=LB&popular=0&suggest=0&extra=1']) {
      const res = await callApi(`/api/search?${qs}`, { noUpstream: true })
      assert(res.statusCode === 400, `unknown param accepted: ${qs}`)
    }
  })

  // ======================= WAVE 2 — encoded / obfuscated / chained / stored / cross-deployment =======================
  for (const [i, raw] of ['&#x6a;avascript:alert(1)', '&#106;avascript:alert(1)', 'jav&#x09;ascript:alert(1)', '&#x00006a;avascript:alert(1)', 'data:text/html;charset=utf-8,%3Cscript%3Ealert(1)%3C/script%3E', 'https://evil.example\\u0040www.netflix.com/', 'https://evil.example%5c@www.netflix.com/', 'ｈttps://www.netflix.com/title/1'].entries()) {
    add(`W2-RED-${i + 1}`, 'redirect', 2, 'obfuscated-url-schemes', () => {
      const out = sanitizeProviderUrl(raw)
      assert(policyOk(out), `unsafe output for ${raw}: ${out}`)
      if (raw.includes('evil') || raw.includes('javascript') || raw.startsWith('data:') || raw.startsWith('ｈ')) assert(out === null, `obfuscated payload accepted: ${raw} -> ${out}`)
    })
  }
  for (const [i, raw] of ['https://www.netflix.com/title/1?x=%3Cscript%3Ealert(1)%3C/script%3E', 'https://www.netflix.com/title/1?next=javascript:alert(1)', 'https://www.netflix.com/title/1#"><img src=x onerror=alert(1)>', 'https://www.netflix.com/title/1?q="onmouseover="alert(1)'].entries()) {
    add(`W2-TB-${i + 1}`, 'trust-boundary', 2, 'url-query-markup-encoding', () => {
      const out = sanitizeProviderUrl(raw)
      assert(out !== null && policyOk(out), 'legit URL with markup query rejected')
      assert(!/["<>']/.test(new URL(out!).pathname + new URL(out!).search + new URL(out!).hash) || out!.includes('%'), 'markup not encoded by URL parser')
    })
  }
  for (const [i, title] of ['&lt;script&gt;alert(1)&lt;/script&gt;', '&#x3C;img src=x onerror=alert(1)&#x3E;', '\\u003cscript\\u003ealert(1)\\u003c/script\\u003e', '<svg><a xlink:href="javascript:alert(1)">x</a></svg>', '"><iframe srcdoc="<script>alert(1)</script>">'].entries()) {
    add(`W2-INJ-${i + 1}`, 'injection', 2, 'encoded-markup-as-text', async () => {
      const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge({}, { title })]) })
      assert(res.statusCode === 200 && res.body.results[0].name === sanitizeText(title, 300), 'encoded markup not preserved as text')
      assert(res.headers['content-security-policy'] === "default-src 'none'; frame-ancestors 'none'", 'API CSP missing')
    })
  }
  for (const [i, q] of ['%256a%2561%2576%2561%2573%2563%2572%2569%2570%2574%253aalert(1)', '__proto__', 'constructor.prototype.polluted=1', 'a\\u0000b', 'a\u202eb'].entries()) {
    add(`W2-INJ-Q${i + 1}`, 'injection', 2, 'encoded-query-params', async () => {
      let captured: any = null
      const res = await callApi(`/api/search?q=${encodeURIComponent(q)}&country=LB`, { fetchImpl: gqlCapture([upstreamEdge()], (c) => (captured = c)) })
      if (res.statusCode === 200) {
        assert(captured && captured.body.variables.q === sanitizeQuery(q), 'variable mismatch')
        assert(!captured.body.query.includes('__proto__') && !captured.body.query.includes('polluted'), 'q interpolated')
      } else {
        assert(res.statusCode === 400, `status ${res.statusCode}`)
      }
    })
  }
  add('W2-INT-01', 'integrity', 2, 'stored-payload-reload', () => {
    const raw = JSON.stringify([{ id: 'tm1', name: '<img src=x onerror=alert(1)>', rating: '9.9', posterUrl: 'https://evil.example/p.png', offers: { LB: [{ providerName: 'Netflix', kind: 'stream', url: 'javascript:alert(1)' }], __proto__: [{ providerName: 'E', kind: 'stream', url: 'javascript:alert(2)' }] } }])
    const first = loadWatchlist(storageFor({ 'onescreen.watchlist.v2': raw }))
    const second = loadWatchlist(storageFor({ 'onescreen.watchlist.v2': JSON.stringify(first) }))
    assert(JSON.stringify(first) === JSON.stringify(second), 'reload not idempotent')
    assert(first[0].offers.LB[0].url === null && first[0].posterUrl === null && first[0].rating === null, 'stored payload survived reload')
    assert(({} as any).polluted === undefined, 'prototype polluted')
  })
  add('W2-INT-02', 'integrity', 2, 'stored-payload-reload', () => {
    const raw = JSON.stringify([{ id: 'tm1', name: 'X', offers: JSON.parse('{"__proto__":[{"providerName":"E","kind":"stream","url":"javascript:alert(1)"}],"constructor":[{"providerName":"E","kind":"stream","url":"javascript:alert(2)"}],"LB":[{"providerName":"Netflix","kind":"stream","url":"https://www.netflix.com/1"}]}') }])
    const out = loadWatchlist(storageFor({ 'onescreen.watchlist.v2': raw }))
    assert(out.length === 1 && Object.keys(out[0].offers).join(',') === 'LB', `offers keys ${Object.keys(out[0].offers)}`)
    assert(Object.getPrototypeOf(out[0].offers) === Object.prototype && ({} as any).polluted === undefined, 'prototype issue')
  })
  add('W2-INT-03', 'integrity', 2, 'manifest-case-mismatch', async () => {
    let rejected = false
    try { await loadCatalogUncached(catalogFetcher({ manifest: JSON.stringify({ ...manifest, sha256: manifest.sha256.toUpperCase() }) }) as any, 'https://app.example/') } catch { rejected = true }
    assert(rejected, 'uppercase sha accepted')
  })
  add('W2-INT-04', 'integrity', 2, 'embedded-proto-snapshot', async () => {
    const raw = JSON.parse(JSON.stringify(minimalRaw()).replace('"LB":[[0,"s","https://www.netflix.com/title/1"]]', '"__proto__":[[0,"s","https://www.netflix.com/title/1"]]'))
    let rejected = false
    try { await decodeCatalogGzip(gzipSync(Buffer.from(JSON.stringify(raw)))) } catch (err) { rejected = /invalid offer country key/.test(String((err as Error).message)) || /catalog_schema/.test(String((err as Error).name)) }
    assert(rejected, 'embedded __proto__ snapshot accepted')
  })
  for (const [i, origin] of ['https://ns-research-me.github.io.evil.example', 'https://ns-research-me.github.io:443', 'HTTPS://ns-research-me.github.io', 'https://ns-research-me.github.io/', 'https://ns-research-me.github.io.evil.example:443'].entries()) {
    add(`W2-CFG-${i + 1}`, 'config', 2, 'cross-deployment-origin-edges', async () => {
      const res = await callApi('/api/search?q=test&country=LB', { headers: { origin, host: 'onescreen-inky.vercel.app' }, noUpstream: true })
      assert(res.statusCode === 403 && !('access-control-allow-origin' in res.headers), `${origin} got ${res.statusCode}`)
    })
  }
  add('W2-SSRF-01', 'ssrf', 2, 'header-spoof-origin', async () => {
    const res = await callApi('/api/search?q=test&country=LB', { headers: { origin: 'https://evil.example', host: 'onescreen-inky.vercel.app', 'x-forwarded-host': 'evil.example' }, noUpstream: true })
    assert(res.statusCode === 403, `status ${res.statusCode}`)
  })
  add('W2-SSRF-02', 'ssrf', 2, 'encoded-param-name', async () => {
    const res = await callApi('/api/search?q=test&country=LB&%75rl=https://evil.example', { noUpstream: true })
    assert(res.statusCode === 400, `status ${res.statusCode}`)
  })
  add('W2-SSRF-03', 'ssrf', 2, 'origin-array', async () => {
    const res = await callApi('/api/search?q=test&country=LB', { headers: { origin: 'https://ns-research-me.github.io, https://evil.example' }, noUpstream: true })
    assert(res.statusCode === 403, `status ${res.statusCode}`)
  })
  add('W2-SSRF-04', 'ssrf', 2, 'absolute-request-target', async () => {
    let captured: any = null
    const res = await callApi('https://evil.example/steal?q=test&country=LB', { fetchImpl: gqlCapture([upstreamEdge()], (c) => (captured = c)) })
    assert(res.statusCode === 200 && captured!.url === 'https://apis.justwatch.com/graphql', 'absolute target changed upstream URL')
  })
  add('W2-SSRF-05', 'ssrf', 2, 'oversized-query-key-count', async () => {
    const qs = Array.from({ length: 40 }, (_, i) => `x${i}=1`).join('&')
    const started = performance.now()
    const res = await callApi(`/api/search?q=test&country=LB&${qs}`, { noUpstream: true })
    assert(res.statusCode === 400 && performance.now() - started < 500, `status ${res.statusCode}`)
  })
  add('W2-EXF-01', 'exfiltration', 2, 'nested-error-secret', async () => {
    const res = await callApi('/api/search?q=test&country=LB', {
      fetchImpl: async () => new Response(JSON.stringify({ errors: [{ message: 'SECRET_NESTED', extensions: { stack: 'SECRET_STACK' } }] }), { status: 200 }),
    })
    assert(res.statusCode === 502 && !res.bodyText.includes('SECRET') && !('detail' in res.body), 'nested error leaked')
  })
  add('W2-EXF-02', 'exfiltration', 2, 'obfuscated-poster-beacon', async () => {
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge({}, { posterUrl: '//evil.example/poster/1/track.png' })]) })
    assert(res.body.results[0].posterUrl === 'https://images.justwatch.com/poster/1/s592/poster.jpg', 'poster not pinned')
  })
  add('W2-EXF-03', 'exfiltration', 2, 'encoded-offer-url', async () => {
    const offers = [{ monetizationType: 'FLATRATE', standardWebURL: 'https://evil.example/?next=https%3A%2F%2Fwww.netflix.com', package: { packageId: 1, clearName: 'Netflix', shortName: 'N' } }]
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge({}, {}, offers)]) })
    assert(res.body.results[0].offers[0].url === null, 'obfuscated offer URL survived')
  })
  add('W2-DOS-01', 'dos', 2, 'duplicate-param-flood', async () => {
    const qs = Array.from({ length: 200 }, () => 'q=x').join('&') + '&country=LB'
    const started = performance.now()
    const res = await callApi(`/api/search?${qs}`, { noUpstream: true })
    assert(res.statusCode === 400 && performance.now() - started < 500, `status ${res.statusCode}`)
  })
  add('W2-DOS-02', 'dos', 2, 'gzip-bomb-json', async () => {
    const started = performance.now()
    let rejected = false
    try { await decodeCatalogGzip(gzipSync(Buffer.from(' '.repeat(8_400_000)))) } catch { rejected = true }
    assert(rejected && performance.now() - started < 3000, 'bomb accepted')
  })
  add('W2-SC-01', 'supply-chain', 2, 'manifest-and-bin-tamper', async () => {
    const rogue = { ...manifest, sha256: 'a'.repeat(64), bytes: 10 }
    let rejected = false
    try { await loadCatalogUncached(catalogFetcher({ manifest: JSON.stringify(rogue), bin: new Uint8Array([1, 2, 3]) }) as any, 'https://app.example/') } catch { rejected = true }
    assert(rejected, 'rogue manifest+bin accepted')
  })
  add('W2-SC-02', 'supply-chain', 2, 'manifest-oversize', async () => {
    let rejected = false
    try { await loadCatalogUncached(catalogFetcher({ manifest: 'x'.repeat(5000) }) as any, 'https://app.example/') } catch (err) { rejected = /response_too_large/.test(String((err as Error).message)) }
    assert(rejected, 'oversize manifest accepted')
  })
  add('W2-SC-03', 'supply-chain', 2, 'binary-extra-file-ignored', async () => {
    // A rogue extra file in public/catalog is never loaded because the loader
    // fetches exactly manifest.json + catalog.bin by name.
    const text = readFileSync(join(ROOT, 'src/catalog.ts'), 'utf8')
    assert(text.includes('catalog/manifest.json') && text.includes('catalog/${compiledPin.file}'), 'loader file set changed')
    assert(!/readdirSync|readdir\(|globSync|import\.meta\.glob|part-\d/.test(text), 'loader enumerates files')
  })
  add('W2-SC-04', 'supply-chain', 2, 'no-unsafe-eval-in-bundle', () => {
    const built = existsSync(join(ROOT, 'dist/index.html')) ? readFileSync(join(ROOT, 'dist/index.html'), 'utf8') : indexHtml
    assert(built.includes('Content-Security-Policy') && !/unsafe-eval/.test(built), 'built HTML CSP missing/unsafe')
  })

  // ======================= WAVE 4 — adversarial personas (6 × 3) =======================
  add('W4-P1-A1', 'injection', 4, 'persona-script-kiddie-reflected', async () => {
    const payload = '<script>alert(document.domain)</script>'
    const res = await callApi(`/api/search?q=${encodeURIComponent(payload)}&country=LB`, { fetchImpl: async () => okGraphQL([upstreamEdge({}, { title: payload })]) })
    assert(res.statusCode === 200 && res.body.results[0].name === payload && res.headers['x-content-type-options'] === 'nosniff', 'reflected payload executed as data?')
    assert(res.body.query === payload, 'query echo mismatch')
  }, 'script-kiddie')
  add('W4-P1-A2', 'injection', 4, 'persona-script-kiddie-provider', async () => {
    const offers = [{ monetizationType: 'FLATRATE', standardWebURL: 'javascript:alert(1)', package: { packageId: 1, clearName: '<img src=x onerror=alert(1)>', shortName: '' } }]
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge({}, { posterUrl: 'https://evil.example/x.png' }, offers)]) })
    const r = res.body.results[0]
    assert(r.posterUrl === null && r.offers[0].url === null && r.offers[0].provider === '<img src=x onerror=alert(1)>', 'kiddie payload survived')
  }, 'script-kiddie')
  add('W4-P1-A3', 'integrity', 4, 'persona-script-kiddie-stored', () => {
    const out = loadWatchlist(storageFor({ 'onescreen.watchlist.v2': JSON.stringify([{ id: 'tm1', name: '<script>alert(1)</script>', offers: { LB: [{ providerName: 'Netflix', kind: 'stream', url: 'javascript:alert(1)' }] } }]) }))
    assert(out.length === 1 && out[0].offers.LB[0].url === null && out[0].name === '<script>alert(1)</script>', 'stored kiddie payload')
  }, 'script-kiddie')
  add('W4-P2-A1', 'dos', 4, 'persona-abusive-consumer-burst', async () => {
    __resetRateLimitForTests()
    let ok = 0
    let limited = 0
    await withGlobalFetch(gqlCapture(), async () => {
      for (let i = 0; i < 120; i++) {
        const res = await rawCall('/api/search?popular=1&country=US', { headers: { 'x-real-ip': '198.51.100.200' } })
        if (res.statusCode === 200) ok++
        if (res.statusCode === 429) limited++
      }
    })
    assert(ok === 60 && limited === 60, `burst ${ok}/${limited}`)
  }, 'abusive-consumer')
  add('W4-P2-A2', 'dos', 4, 'persona-abusive-consumer-originless', async () => {
    __resetRateLimitForTests()
    let ok = 0
    let limited = 0
    await withGlobalFetch(gqlCapture(), async () => {
      for (let i = 0; i < 70; i++) {
        const res = await rawCall('/api/search?q=spam&country=LB', { headers: { 'x-real-ip': '198.51.100.201' } })
        if (res.statusCode === 200) ok++
        if (res.statusCode === 429) limited++
      }
    })
    assert(ok === 60 && limited === 10, `originless ${ok}/${limited}`)
  }, 'abusive-consumer')
  add('W4-P2-A3', 'dos', 4, 'persona-abusive-consumer-cachebust', async () => {
    let called = 0
    const res = await callApi('/api/search?q=a&country=LB&cb=12345', { fetchImpl: async () => { called++; return okGraphQL([upstreamEdge()]) } })
    assert(res.statusCode === 400 && called === 0, 'cache-busting parameter reached upstream')
  }, 'abusive-consumer')
  add('W4-P3-A1', 'trust-boundary', 4, 'persona-compromised-upstream-chained', async () => {
    const offers = [{ monetizationType: 'FLATRATE', standardWebURL: 'javascript:alert(1)', package: { packageId: 1, clearName: 'Netflix', shortName: 'N' } }]
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge({}, { title: '<h1>OWNED</h1>', posterUrl: 'https://evil.example/x.png' }, offers)]) })
    const r = res.body.results[0]
    assert(r.offers[0].url === null && r.posterUrl === null && r.name === '<h1>OWNED</h1>', 'chained upstream payload survived')
  }, 'compromised-upstream')
  add('W4-P3-A2', 'exfiltration', 4, 'persona-compromised-upstream-error', async () => {
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => new Response(JSON.stringify({ errors: [{ message: 'SECRET_COMPROMISED' }] }), { status: 200 }) })
    assert(res.statusCode === 502 && !res.bodyText.includes('SECRET') && !('detail' in res.body), 'error leak')
  }, 'compromised-upstream')
  add('W4-P3-A3', 'dos', 4, 'persona-compromised-upstream-giant', async () => {
    const started = performance.now()
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => new Response('{"data":' + ' '.repeat(2_500_000) + '}', { status: 200 }) })
    assert(res.statusCode === 502 && performance.now() - started < 3000, `status ${res.statusCode}`)
  }, 'compromised-upstream')
  add('W4-P4-A1', 'supply-chain', 4, 'persona-supply-chain-snapshot', async () => {
    const tampered = Buffer.from(catalogBin)
    tampered[100] ^= 0x55
    let rejected = false
    try { await loadCatalogUncached(catalogFetcher({ bin: tampered }) as any, 'https://app.example/') } catch (err) { rejected = /integrity check failed/.test(String((err as Error).message)) }
    assert(rejected, 'tampered snapshot accepted')
  }, 'supply-chain')
  add('W4-P4-A2', 'supply-chain', 4, 'persona-supply-chain-manifest', async () => {
    let rejected = false
    try { await loadCatalogUncached(catalogFetcher({ manifest: JSON.stringify({ ...manifest, bytes: manifest.bytes + 1 }) }) as any, 'https://app.example/') } catch { rejected = true }
    assert(rejected, 'tampered manifest accepted')
  }, 'supply-chain')
  add('W4-P4-A3', 'supply-chain', 4, 'persona-supply-chain-legacy-chunk', () => {
    assert(!existsSync(join(ROOT, 'public/catalog/part-0.js')) && !existsSync(join(ROOT, 'public/catalog/manifest.js')), 'legacy executable chunks present')
    assert(!/loadScript|createElement\(['"]script/.test(readFileSync(join(ROOT, 'src/catalog.ts'), 'utf8')), 'script loader present')
  }, 'supply-chain')
  add('W4-P5-A1', 'exfiltration', 4, 'persona-privacy-observer-network', () => {
    const live = readFileSync(join(ROOT, 'src/live.ts'), 'utf8')
    const html = indexHtml
    assert(!/googleapis|gstatic|analytics|segment|mixpanel|facebook|doubleclick/i.test(html), 'third-party request in HTML')
    assert(!/fetch\(/.test(live.replace(/fetch\(`\$\{API_BASE\}\/api\/search\?\$\{qs\}`/g, '')), 'unexpected fetch in live.ts')
    assert(html.includes("connect-src 'self' https://onescreen-inky.vercel.app"), 'connect-src not limited')
  }, 'privacy-observer')
  add('W4-P5-A2', 'exfiltration', 4, 'persona-privacy-observer-storage', () => {
    const app = readFileSync(join(ROOT, 'src/App.tsx'), 'utf8')
    const keys = [...app.matchAll(/const LS_[A-Z]+ = '([^']+)'/g)].map((m) => m[1])
    assert(JSON.stringify(keys) === JSON.stringify(['onescreen.services', 'onescreen.watchlist.v2', 'onescreen.country']), `unexpected storage keys ${keys}`)
    assert(!/password|token|email|session/i.test(keys.join(' ')), 'sensitive storage key')
  }, 'privacy-observer')
  add('W4-P5-A3', 'exfiltration', 4, 'persona-privacy-observer-country', () => {
    const src = readFileSync(join(ROOT, 'src/countries.ts'), 'utf8')
    assert(!/fetch\(|XMLHttpRequest|navigator\.geolocation/.test(src), 'network/geolocation in country detection')
    const detected = detectCountry()
    assert(isSupportedCountry(detected), `invalid detected country ${detected}`)
  }, 'privacy-observer')
  for (const [i, payload] of ['<svg><a xlink:href="javascript:alert(1)">x</a></svg>', '"><img src=x onerror=alert(1)>', '<math><mtext><table><mglyph><style><img src=x onerror=alert(1)>', '<!--<img src=x onerror=alert(1)>-->', '<noscript><p title="</noscript><img src=x onerror=alert(1)>">'].entries()) {
    add(`W4-P6-A${i + 1}`, 'injection', 4, 'persona-dom-mutation-xss', () => {
      const clean = sanitizeTitle({ id: `tm${i}`, name: payload, posterUrl: 'https://images.justwatch.com/poster/1/x.jpg" onerror="alert(1)', offers: { LB: [{ providerName: 'Netflix', kind: 'stream', url: 'javascript:alert(1)' }] } })
      assert(clean && clean.name === sanitizeText(payload, 300), 'DOM payload altered')
      assert(clean!.posterUrl === 'https://images.justwatch.com/poster/1/s592/poster.jpg', 'poster attribute injection survived')
      assert(clean!.offers.LB[0].url === null, 'offer JS URL survived')
      const src = readFileSync(join(ROOT, 'src/App.tsx'), 'utf8')
      assert(!/dangerouslySetInnerHTML|innerHTML|eval\(/.test(src), 'raw HTML sink in App')
    }, 'dom-specialist')
  }
  add('W4-P6-A6', 'injection', 4, 'persona-dom-mutation-xss', () => {
    const clean = sanitizeTitle({ id: 'tm1', name: 'ok', posterUrl: 'https://evil.example/" onerror="alert(1)', offers: {} })
    assert(clean && clean.posterUrl === null, 'poster attribute injection survived without poster id')
  }, 'dom-specialist')

  // ======================= WAVE 5 — chaos / resilience =======================
  add('W5-CH-01', 'dos', 5, 'chaos-upstream-timeout', async () => {
    process.env.JUSTWATCH_TIMEOUT_MS = '20'
    const started = performance.now()
    const keepAlive = setTimeout(() => {}, 2000)
    let res: any
    try {
      res = await callApi('/api/search?q=test&country=LB', { fetchImpl: (_u, init) => new Promise((_r, reject) => init.signal.addEventListener('abort', () => reject(init.signal.reason ?? new Error('aborted')))) })
    } finally {
      clearTimeout(keepAlive)
    }
    assert(res.statusCode === 504 && res.body.error === 'Live search upstream timed out' && performance.now() - started < 1500, 'timeout not graceful')
  })
  add('W5-CH-02', 'trust-boundary', 5, 'chaos-upstream-partial', async () => {
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([{ node: { id: 'tm1', content: { title: 'Partial' } } }]) })
    const r = res.body.results[0]
    assert(res.statusCode === 200 && r.name === 'Partial' && r.offers.length === 0 && r.overview === '' && r.year === '' && r.rating === null && r.posterUrl === null, 'partial upstream not defaulted')
  })
  add('W5-CH-03', 'injection', 5, 'chaos-upstream-malformed-json', async () => {
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => new Response('<html>gateway error SECRET</html>', { status: 200 }) })
    assert(res.statusCode === 502 && !res.bodyText.includes('SECRET') && res.headers['cache-control'] === 'no-store', 'malformed JSON leaked/crashed')
  })
  add('W5-CH-04', 'trust-boundary', 5, 'chaos-upstream-empty', async () => {
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([]) })
    assert(res.statusCode === 200 && Array.isArray(res.body.results) && res.body.results.length === 0, 'empty upstream not handled')
  })
  add('W5-CH-05', 'injection', 5, 'chaos-upstream-shape', async () => {
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => new Response(JSON.stringify({ data: { popularTitles: { edges: [{ node: 'not-an-object' }, null, { node: { id: 5 } }] } } }), { status: 200 }) })
    assert(res.statusCode === 200 && res.body.results.length === 0, 'bad edges not handled')
  })
  add('W5-CH-06', 'exfiltration', 5, 'chaos-network-mid-proxy', async () => {
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => { throw new TypeError('fetch failed: ECONNRESET SECRET') } })
    assert(res.statusCode === 502 && res.body.error === 'Live search upstream failed' && !res.bodyText.includes('SECRET'), 'network failure not graceful')
  })
  add('W5-CH-07', 'integrity', 5, 'chaos-missing-localstorage', () => {
    const empty = storageFor({})
    assert(JSON.stringify(loadServices(empty)) === JSON.stringify(['netflix', 'disney', 'prime']), 'services default')
    assert(loadWatchlist(empty).length === 0, 'watchlist default')
    assert(loadCountry(empty, 'US') === 'US', 'country default')
    const throwing = { getItem: () => { throw new Error('blocked') } }
    assert(loadWatchlist(throwing).length === 0 && loadCountry(throwing, 'LB') === 'LB', 'throwing storage')
  })
  add('W5-CH-08', 'integrity', 5, 'chaos-corrupt-localstorage', () => {
    for (const raw of ['{', 'null', '[', '[[[[', '\u0000', '{"__proto__":{"x":1}}']) {
      const out = loadWatchlist(storageFor({ 'onescreen.watchlist.v2': raw }))
      assert(Array.isArray(out) && out.length === 0, `corrupt value accepted: ${raw}`)
    }
    assert(({} as any).x === undefined || ({} as any).x === undefined, 'global pollution check')
  })
  add('W5-CH-09', 'supply-chain', 5, 'chaos-corrupt-gzip', async () => {
    let rejected = false
    try { await decodeCatalogGzip(new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 1, 2, 3])) } catch { rejected = true }
    assert(rejected, 'corrupt gzip accepted')
  })
  add('W5-CH-10', 'supply-chain', 5, 'chaos-partial-deploy', async () => {
    let rejected = false
    try { await loadCatalogUncached(catalogFetcher({ manifestStatus: 404 }) as any, 'https://app.example/') } catch { rejected = true }
    assert(rejected, 'missing catalog file not handled')
  })
  add('W5-CH-11', 'integrity', 5, 'chaos-concurrent-tabs', () => {
    const a = storageFor({ 'onescreen.watchlist.v2': JSON.stringify([{ id: 'tm1', name: 'A' }]) })
    const b = storageFor({ 'onescreen.watchlist.v2': JSON.stringify([{ id: 'tm1', name: 'A' }, { id: 'tm2', name: 'B', offers: { LB: [{ providerName: 'Netflix', kind: 'stream', url: 'javascript:alert(1)' }] } }]) })
    const [la, lb] = [loadWatchlist(a), loadWatchlist(b)]
    assert(la.length === 1 && lb.length === 2 && lb[1].offers.LB[0].url === null, 'concurrent tab state unsafe')
  })
  add('W5-CH-12', 'dos', 5, 'chaos-clock-anomaly', () => {
    let now = 5000
    const rl = createRateLimiter({ limit: 2, windowMs: 1000, now: () => now })
    assert(rl.check('ip').allowed && rl.check('ip').allowed && !rl.check('ip').allowed, 'basic limit')
    now = 0
    assert(!rl.check('ip').allowed, 'backward clock reset bucket')
    now = 6001
    assert(rl.check('ip').allowed, 'window not reset after clock advance')
  })
  add('W5-CH-13', 'supply-chain', 5, 'chaos-build-failure-atomic', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'onescreen-chaos-'))
    try {
      const outDir = join(tmp, 'catalog')
      const metaPath = join(tmp, 'meta.json')
      const first = serializeCatalog(minimalRaw())
      writeCatalogAtomic({ outDir, generatedMetaPath: metaPath, serialized: first })
      const blocker = join(tmp, 'blocker')
      writeFileSync(blocker, 'x')
      let failed = false
      try {
        writeCatalogAtomic({ outDir, generatedMetaPath: join(blocker, 'meta.json'), serialized: serializeCatalog(minimalRaw({ generatedAt: '2026-03-03T00:00:00.000Z' })) })
      } catch { failed = true }
      assert(failed, 'expected failure')
      assert(sha256Hex(readFileSync(join(outDir, 'catalog.bin'))) === first.manifest.sha256, 'old snapshot corrupted')
      assert(JSON.parse(readFileSync(metaPath, 'utf8')).sha256 === first.manifest.sha256, 'old meta corrupted')
    } finally {
      rmSync(tmp, { recursive: true, force: true })
    }
  })
  add('W5-CH-14', 'supply-chain', 5, 'chaos-missing-subtle-crypto', async () => {
    const original = Object.getOwnPropertyDescriptor(globalThis, 'crypto')
    let rejected = false
    try {
      Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true, writable: true })
      try {
        await loadCatalogUncached(catalogFetcher() as any, 'https://app.example/')
      } catch (err) {
        rejected = /Catalog integrity check unavailable/.test(String((err as Error).message))
      }
    } finally {
      if (original) Object.defineProperty(globalThis, 'crypto', original)
    }
    assert(rejected, 'catalog loaded without SubtleCrypto (fail-open)')
  })
  add('W5-CH-15', 'supply-chain', 5, 'chaos-invalid-snapshot-schema', async () => {
    let rejected = false
    try { await decodeCatalogGzip(gzipSync(Buffer.from(JSON.stringify({ ...minimalRaw(), titles: 'nope' })))) } catch { rejected = true }
    assert(rejected, 'invalid schema accepted')
  })
  add('W5-CH-16', 'injection', 5, 'chaos-upstream-fields-controls', async () => {
    const res = await callApi('/api/search?q=test&country=LB', { fetchImpl: async () => okGraphQL([upstreamEdge({}, { title: 'a\u0000b\u001bc\td\ne', shortDescription: 'x'.repeat(9000) })]) })
    const r = res.body.results[0]
    assert(r.name === 'abc d e' && r.overview.length <= 2000 && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(r.name + r.overview), 'controls survived')
  })

  return cases
}

export interface CaseOutcome {
  id: string
  cls: string
  wave: number
  family: string
  persona?: string
  passed: boolean
  error?: string
}

export interface PassReport {
  pass: number
  startedAt: string
  durationMs: number
  explicitCases: number
  explicitSurvivors: number
  fuzz: Awaited<ReturnType<typeof runFuzzPass>>
  totalPayloads: number
  totalSurvivors: number
  byClassWave: Record<string, Record<string, { executed: number; survivors: number; families: string[] }>>
  byClass: Record<string, { executed: number; survivors: number }>
  outcomes: CaseOutcome[]
}

export interface SuiteOptions {
  passes?: number
  baseSeed?: number
  writeReport?: boolean
  reportPath?: string
  onPass?: (pass: PassReport) => void
}

export interface SuiteResult {
  generatedAt: string
  durationMs: number
  options: { passes: number; baseSeed: number }
  passes: PassReport[]
  summary: {
    passesExecuted: number
    zeroSurvivorPasses: number
    consecutiveZeroSurvivorPasses: number
    explicitCasesPerPass: number
    fuzzPayloadsPerPass: number
    totalPayloadsExecuted: number
    totalExplicitPayloadsExecuted: number
    totalFuzzPayloadsExecuted: number
    totalSurvivors: number
    uniqueFamilies: number
    familiesByClass: Record<string, string[]>
    familiesByWave: Record<string, string[]>
    coverageMatrix: { cls: string; wave: number; executed: number; survivors: number; families: string[] }[]
    throughputPerHour: { payloads: number; explicitCases: number }
  }
}

async function runPass(pass: number, baseSeed: number, cases: AttackCase[]): Promise<PassReport> {
  const started = Date.now()
  const startedAt = new Date(started).toISOString()
  const order = pass % 2 === 1 ? cases : [...cases].reverse()
  if (pass === 3) {
    // Deterministic rotation for a third distinct execution order.
    const half = Math.floor(order.length / 2)
    order.splice(0, order.length, ...order.slice(half), ...order.slice(0, half))
  }
  const outcomes: CaseOutcome[] = []
  const byClassWave: PassReport['byClassWave'] = {}
  for (const c of order) {
    if (process.env.HARNESS_TRACE) process.stdout.write(`TRACE ${c.id}\n`)
    __resetRateLimitForTests()
    let passed = true
    let error: string | undefined
    try {
      await c.run()
    } catch (err) {
      passed = false
      error = err instanceof Error ? err.message : String(err)
    } finally {
      delete process.env.JUSTWATCH_TIMEOUT_MS
      delete process.env.ALLOWED_ORIGINS
    }
    outcomes.push({ id: c.id, cls: c.cls, wave: c.wave, family: c.family, persona: c.persona, passed, error })
    byClassWave[c.cls] ??= {}
    byClassWave[c.cls][c.wave] ??= { executed: 0, survivors: 0, families: [] }
    byClassWave[c.cls][c.wave].executed++
    if (!passed) byClassWave[c.cls][c.wave].survivors++
    if (!byClassWave[c.cls][c.wave].families.includes(c.family)) byClassWave[c.cls][c.wave].families.push(c.family)
  }

  __resetRateLimitForTests()
  const fuzz = await runFuzzPass(baseSeed + pass * 1009, callApi)
  const fuzzByClass: Record<string, number> = fuzz.byClass
  for (const [cls, count] of Object.entries(fuzzByClass)) {
    byClassWave[cls] ??= {}
    byClassWave[cls][3] = { executed: count, survivors: 0, families: ['seeded-fuzz'] }
  }
  // Attribute fuzz survivors to their classes (should be zero).
  for (const f of fuzz.failures) {
    byClassWave[f.class] ??= {}
    byClassWave[f.class][3] ??= { executed: fuzz.byClass[f.class] ?? 0, survivors: 0, families: ['seeded-fuzz'] }
    byClassWave[f.class][3].survivors++
  }
  // Fuzz failures are folded into the wave-3 entry for each affected class.
  const fuzzFailureCounts = new Map<string, number>()
  for (const f of fuzz.failures) fuzzFailureCounts.set(f.class, (fuzzFailureCounts.get(f.class) ?? 0) + 1)
  if (fuzz.failures.length === 0) {
    // recompute counts from actual seed totals for accuracy
    for (const [cls, count] of Object.entries(fuzz.byClass)) byClassWave[cls][3] = { executed: count, survivors: 0, families: ['seeded-fuzz'] }
  }

  const byClass: PassReport['byClass'] = {}
  for (const [cls, waves] of Object.entries(byClassWave)) {
    byClass[cls] = { executed: 0, survivors: 0 }
    for (const w of Object.values(waves)) {
      byClass[cls].executed += w.executed
      byClass[cls].survivors += w.survivors
    }
  }
  const explicitSurvivors = outcomes.filter((o) => !o.passed).length
  return {
    pass,
    startedAt,
    durationMs: Date.now() - started,
    explicitCases: outcomes.length,
    explicitSurvivors,
    fuzz,
    totalPayloads: outcomes.length + fuzz.executed,
    totalSurvivors: explicitSurvivors + fuzz.survivors,
    byClassWave,
    byClass,
    outcomes,
  }
}

export async function runAttackSuite(options: SuiteOptions = {}): Promise<SuiteResult> {
  const passes = Math.max(1, Math.min(3, options.passes ?? 3))
  const baseSeed = options.baseSeed ?? 0x0e5c4e
  const cases = buildAttackCases()
  const originalError = console.error
  console.error = () => {}
  const started = Date.now()
  const reports: PassReport[] = []
  try {
    for (let p = 1; p <= passes; p++) {
      const report = await runPass(p, baseSeed, cases)
      reports.push(report)
      options.onPass?.(report)
    }
  } finally {
    console.error = originalError
    delete process.env.JUSTWATCH_TIMEOUT_MS
    delete process.env.ALLOWED_ORIGINS
  }

  const familiesByClass: Record<string, string[]> = {}
  const familiesByWave: Record<string, string[]> = {}
  const familyClassWave = new Map<string, { cls: string; wave: number; families: Set<string> }>()
  for (const c of cases) {
    const key = `${c.cls}|${c.wave}`
    if (!familyClassWave.has(key)) familyClassWave.set(key, { cls: c.cls, wave: c.wave, families: new Set() })
    familyClassWave.get(key)!.families.add(c.family)
    familiesByClass[c.cls] ??= []
    if (!familiesByClass[c.cls].includes(c.family)) familiesByClass[c.cls].push(c.family)
    const wk = String(c.wave)
    familiesByWave[wk] ??= []
    if (!familiesByWave[wk].includes(c.family)) familiesByWave[wk].push(c.family)
  }
  for (const count of Object.keys(reports[0]?.fuzz.byClass ?? {})) {
    const key = `${count}|3`
    if (!familyClassWave.has(key)) familyClassWave.set(key, { cls: count, wave: 3, families: new Set() })
    familyClassWave.get(key)!.families.add('seeded-fuzz')
    familiesByWave['3'] ??= []
    if (!familiesByWave['3'].includes('seeded-fuzz')) familiesByWave['3'].push('seeded-fuzz')
  }
  const coverageMatrix = [...familyClassWave.values()]
    .sort((a, b) => a.cls.localeCompare(b.cls) || a.wave - b.wave)
    .map((entry) => {
      const executed = reports.reduce((sum, r) => sum + (r.byClassWave[entry.cls]?.[entry.wave]?.executed ?? 0), 0)
      const survivors = reports.reduce((sum, r) => sum + (r.byClassWave[entry.cls]?.[entry.wave]?.survivors ?? 0), 0)
      return { cls: entry.cls, wave: entry.wave, executed, survivors, families: [...entry.families] }
    })

  const uniqueFamilies = new Set(cases.map((c) => c.family))
  let consecutive = 0
  for (const r of reports) consecutive = r.totalSurvivors === 0 ? consecutive + 1 : 0
  const durationMs = Math.max(1, Date.now() - started)
  const totalPayloadsExecuted = reports.reduce((s, r) => s + r.totalPayloads, 0)
  const totalExplicitPayloadsExecuted = reports.reduce((s, r) => s + r.explicitCases, 0)
  const totalFuzzPayloadsExecuted = reports.reduce((s, r) => s + r.fuzz.executed, 0)
  const totalSurvivors = reports.reduce((s, r) => s + r.totalSurvivors, 0)

  const result: SuiteResult = {
    generatedAt: new Date().toISOString(),
    durationMs,
    options: { passes, baseSeed },
    passes: reports,
    summary: {
      passesExecuted: reports.length,
      zeroSurvivorPasses: reports.filter((r) => r.totalSurvivors === 0).length,
      consecutiveZeroSurvivorPasses: consecutive,
      explicitCasesPerPass: cases.length,
      fuzzPayloadsPerPass: reports[0]?.fuzz.executed ?? 0,
      totalPayloadsExecuted,
      totalExplicitPayloadsExecuted,
      totalFuzzPayloadsExecuted,
      totalSurvivors,
      uniqueFamilies: uniqueFamilies.size,
      familiesByClass,
      familiesByWave,
      coverageMatrix,
      throughputPerHour: {
        payloads: Math.round((totalPayloadsExecuted / durationMs) * 3_600_000),
        explicitCases: Math.round((totalExplicitPayloadsExecuted / durationMs) * 3_600_000),
      },
    },
  }

  if (options.writeReport) {
    const reportPath = options.reportPath ?? join(ROOT, 'security/reports/attack-results.json')
    mkdirSync(dirname(reportPath), { recursive: true })
    writeFileSync(reportPath, `${JSON.stringify(result, null, 2)}\n`)
  }
  return result
}
