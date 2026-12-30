// @vitest-environment node
import { afterEach, describe, expect, it, vi } from 'vitest'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import {
  CATALOG_COUNTRIES,
  CATALOG_FILE,
  MAX_CATALOG_JSON_BYTES,
  validateCatalogManifest,
  validateCatalogRaw,
  titlesFromCatalog,
} from '../../shared/catalog-schema.js'
import { sanitizeProviderUrl, sanitizePosterUrl } from '../../shared/security.js'
import { decodeCatalogGzip, loadCatalogUncached, searchCatalog, availabilityFor } from '../../src/catalog'
import { serializeCatalog, writeCatalogAtomic } from '../../scripts/lib/catalog-format.mjs'
import { CATALOG_COUNTRIES as CLIENT_CATALOG_COUNTRIES } from '../../src/countries'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const CATALOG_DIR = join(ROOT, 'public', 'catalog')
const MANIFEST_PATH = join(CATALOG_DIR, 'manifest.json')
const BIN_PATH = join(CATALOG_DIR, CATALOG_FILE)
const META_PATH = join(ROOT, 'src', 'catalogMeta.generated.json')

const manifestText = readFileSync(MANIFEST_PATH, 'utf8')
const manifest = JSON.parse(manifestText)
const bin = readFileSync(BIN_PATH)
const meta = JSON.parse(readFileSync(META_PATH, 'utf8'))

function minimalCatalog(overrides: Record<string, any> = {}) {
  return {
    generatedAt: '2026-01-01T00:00:00.000Z',
    countries: ['LB'],
    providers: [{ id: '1', name: 'Netflix', short: 'NFLX' }],
    titles: [
      {
        id: 'tm1',
        t: 'Title',
        y: 2020,
        k: 'movie',
        r: 7.5,
        p: '123',
        d: 'Desc',
        o: { LB: [[0, 's', 'https://www.netflix.com/title/1']] },
      },
    ],
    ...overrides,
  }
}

function mockFetcher(overrides: { manifest?: string; bin?: Uint8Array; manifestStatus?: number; binStatus?: number } = {}) {
  return vi.fn(async (url: any) => {
    const u = String(url)
    if (u.endsWith('/catalog/manifest.json')) {
      return new Response(overrides.manifest ?? manifestText, { status: overrides.manifestStatus ?? 200 })
    }
    if (u.endsWith(`/catalog/${CATALOG_FILE}`)) {
      return new Response(overrides.bin ?? bin, { status: overrides.binStatus ?? 200 })
    }
    return new Response('not found', { status: 404 })
  })
}

describe('catalog snapshot — F-03/F-12 integrity and data hygiene', () => {
  it('committed snapshot verifies offline (checksum, compiled pin, schema)', () => {
    const result = spawnSync(process.execPath, [join(ROOT, 'scripts', 'verify-catalog.mjs')], {
      cwd: ROOT,
      encoding: 'utf8',
    })
    expect(result.status, result.stderr).toBe(0)
    expect(result.stdout).toContain('catalog OK: 1651 titles')
    const sha = createHash('sha256').update(bin).digest('hex')
    expect(sha).toBe(manifest.sha256)
    expect(meta).toEqual(manifest)
    expect(bin.length).toBe(manifest.bytes)
    expect(manifest.titles).toBe(1651)
    expect(manifest.providers).toBe(207)
  })

  it('old executable part-*.js chunks are gone and the catalog directory has only data files', () => {
    expect(readdirSync(CATALOG_DIR).sort()).toEqual([CATALOG_FILE, 'manifest.json'])
    expect(existsSync(join(CATALOG_DIR, 'manifest.js'))).toBe(false)
    expect(existsSync(join(CATALOG_DIR, 'part-0.js'))).toBe(false)
  })

  it('every snapshot offer URL is https, allowlisted and idempotent; posters are canonical', async () => {
    const raw = validateCatalogRaw(JSON.parse((await import('node:zlib')).gunzipSync(bin).toString('utf8')))
    let offers = 0
    for (const t of raw.titles) {
      for (const list of Object.values(t.o)) {
        for (const entry of list) {
          if (entry.length === 3) {
            offers++
            const url = entry[2]
            expect(String(url).startsWith('https://')).toBe(true)
            expect(String(url)).not.toContain('intranet.justwatch.com')
            expect(sanitizeProviderUrl(url)).toBe(url)
          }
        }
      }
    }
    expect(offers).toBe(30_460)
    const titles = titlesFromCatalog(raw)
    expect(titles).toHaveLength(1651)
    for (const t of titles) {
      if (t.posterUrl) expect(sanitizePosterUrl(t.posterUrl)).toBe(t.posterUrl)
      expect(Object.keys(t.offers)).not.toContain('__proto__')
    }
    expect(CLIENT_CATALOG_COUNTRIES).toEqual(new Set(CATALOG_COUNTRIES))
    expect(titles[0].offers.LB).toBeDefined()
    expect(availabilityFor(titles[0], 'LB').stream.length).toBeGreaterThan(0)
  })

  it('client search is bounded and availability never reads inherited keys', async () => {
    const titles = await decodeCatalogGzip(bin)
    expect(searchCatalog(titles, 'the').length).toBeLessThanOrEqual(60)
    expect(searchCatalog(titles, 'the', 5)).toHaveLength(5)
    expect(searchCatalog(titles, 'a'.repeat(100_000))).toEqual([])
    expect(searchCatalog(titles, 'the', 1e9)).toHaveLength(100)
    expect(searchCatalog(titles, 'the', -5)).toHaveLength(1)
    const poisoned = {
      ...titles[0],
      offers: Object.create({ LB: [{ providerName: 'Evil', kind: 'stream', url: 'javascript:alert(1)' }] }),
    }
    // Own-property lookup: inherited keys must not be treated as offers.
    expect(availabilityFor(poisoned as any, 'LB')).toEqual({ stream: [], rent: [], buy: [] })
    expect(availabilityFor(titles[0], '__proto__')).toEqual({ stream: [], rent: [], buy: [] })
    expect(availabilityFor(titles[0], 'constructor')).toEqual({ stream: [], rent: [], buy: [] })
  })
})

describe('catalog loader — F-03 tamper, corruption and schema fail-closed', () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('loads and verifies the real snapshot through a mocked fetch', async () => {
    const fetcher = mockFetcher()
    const titles = await loadCatalogUncached(fetcher as any, 'https://app.example/')
    expect(titles).toHaveLength(1651)
    expect(fetcher).toHaveBeenCalledTimes(2)
    expect(String(fetcher.mock.calls[0][0])).toBe('https://app.example/catalog/manifest.json')
    expect(String(fetcher.mock.calls[1][0])).toBe(`https://app.example/catalog/${CATALOG_FILE}`)
    expect(titles.find((t) => t.name === 'Interstellar')?.year).toBe('2014')
  })

  it('rejects manifest tampering and missing documentation before fetching the blob', async () => {
    const badManifests = [
      { ...manifest, sha256: '0'.repeat(64) },
      { ...manifest, bytes: manifest.bytes + 1 },
      { ...manifest, titles: 1 },
      { ...manifest, providers: 0 },
      { ...manifest, generatedAt: '2020-01-01T00:00:00.000Z' },
      { ...manifest, file: '../evil.bin' },
      { ...manifest, version: 2 },
      { ...manifest, sha256: 'not-hex' },
    ]
    for (const bad of badManifests) {
      const fetcher = mockFetcher({ manifest: JSON.stringify(bad) })
      await expect(loadCatalogUncached(fetcher as any, 'https://app.example/'), JSON.stringify(bad).slice(0, 120)).rejects.toThrow(
        /Catalog integrity check failed|catalog_schema|invalid manifest|unexpected catalog file|unsupported catalog version/,
      )
      expect(fetcher).toHaveBeenCalledTimes(1)
    }
    await expect(
      loadCatalogUncached(mockFetcher({ manifestStatus: 500 }) as any, 'https://app.example/'),
    ).rejects.toThrow('Catalog manifest unavailable')
    await expect(
      loadCatalogUncached(mockFetcher({ manifest: '{bad json' }) as any, 'https://app.example/'),
    ).rejects.toThrow('invalid_json')
    await expect(
      loadCatalogUncached(mockFetcher({ manifest: 'x'.repeat(5000) }) as any, 'https://app.example/'),
    ).rejects.toThrow('response_too_large')
  })

  it('rejects corrupted / truncated / unavailable blobs', async () => {
    const tampered = Buffer.from(bin)
    tampered[tampered.length - 1] ^= 0xff
    await expect(
      loadCatalogUncached(mockFetcher({ bin: tampered }) as any, 'https://app.example/'),
    ).rejects.toThrow('Catalog integrity check failed: digest mismatch')
    await expect(
      loadCatalogUncached(mockFetcher({ bin: bin.subarray(0, bin.length - 1) }) as any, 'https://app.example/'),
    ).rejects.toThrow('Catalog integrity check failed: wrong size')
    await expect(
      loadCatalogUncached(mockFetcher({ binStatus: 404 }) as any, 'https://app.example/'),
    ).rejects.toThrow('Catalog data unavailable')
  })

  it('decodeCatalogGzip fails gracefully on corrupt gzip, bad UTF-8/JSON, schema, and bombs', async () => {
    expect(await decodeCatalogGzip(bin)).toHaveLength(1651)
    await expect(decodeCatalogGzip(new Uint8Array([1, 2, 3, 4]))).rejects.toThrow(/could not be decompressed/)
    await expect(decodeCatalogGzip(gzipSync(Buffer.from([0xff, 0xfe, 0xfd])))).rejects.toThrow(/not valid UTF-8/)
    await expect(decodeCatalogGzip(gzipSync(Buffer.from('{not json')))).rejects.toThrow(/not valid JSON/)
    await expect(decodeCatalogGzip(gzipSync(Buffer.from('{}')))).rejects.toThrow(/invalid generatedAt/)
    await expect(decodeCatalogGzip(gzipSync(Buffer.from('null')))).rejects.toThrow(/catalog root must be an object/)
    await expect(decodeCatalogGzip(gzipSync(Buffer.alloc(MAX_CATALOG_JSON_BYTES + 500_000, 0x20)))).rejects.toThrow(
      /exceeds size limit/,
    )
  })

  it('decodes a valid handcrafted gzip snapshot and rejects non-canonical/unsafe snapshot URLs fail-closed', async () => {
    const raw = minimalCatalog()
    raw.titles[0].o.LB = [[0, 's', 'https://www.netflix.com/title/2'] as any]
    const gz = gzipSync(Buffer.from(JSON.stringify(raw)))
    const titles = await decodeCatalogGzip(new Uint8Array(gz))
    expect(titles[0].offers.LB[0].url).toBe('https://www.netflix.com/title/2')

    // The build script upgrades http/tracking URLs before writing; the
    // snapshot validator itself only accepts canonical https URLs and rejects
    // every bypass variant (fail closed).
    for (const bad of [
      'http://www.netflix.com/title/2',
      'https://WWW.NETFLIX.COM/title/2',
      'https://www.netflix.com@evil.example/title/2',
      'https://user:pass@www.netflix.com/title/2',
      'https://www.netflix.com:8443/title/2',
      'https://www.netflix.com\\@evil.example/title/2',
      ' https://www.netflix.com/title/2',
      'https://www.netflix.com/title/2\r\nX: y',
      'https://www.netflix.com%2eevil.example/title/2',
      'https://evil.example/title/2',
    ]) {
      const c = minimalCatalog()
      c.titles[0].o.LB = [[0, 's', bad] as any]
      expect(() => validateCatalogRaw(c), JSON.stringify(bad)).toThrow(/invalid offer url/)
    }
  })
})

describe('catalog schema validation (shared/catalog-schema.js)', () => {
  it('accepts a minimal valid catalog and rebuilds clean Title objects', () => {
    const valid = validateCatalogRaw(minimalCatalog())
    expect(valid.titles).toHaveLength(1)
    const titles = titlesFromCatalog(valid)
    expect(titles[0]).toMatchObject({ id: 'tm1', name: 'Title', year: '2020', rating: 7.5, mediaType: 'movie' })
    expect(titles[0].posterUrl).toBe('https://images.justwatch.com/poster/123/s592/poster.jpg')
  })

  it('rejects every malformed shape / boundary violation', () => {
    const bad: [string, any][] = []
    const push = (name: string, mutate: (c: any) => void) => {
      const c = minimalCatalog()
      mutate(c)
      bad.push([name, c])
    }
    bad.push(['null root', null])
    push('empty countries', (c) => (c.countries = []))
    push('unknown country', (c) => (c.countries = ['XX']))
    push('duplicate country', (c) => (c.countries = ['LB', 'LB']))
    push('providers not array', (c) => (c.providers = {}))
    push('provider invalid name', (c) => (c.providers[0].name = ''))
    push('titles empty', (c) => (c.titles = []))
    push('duplicate title id', (c) => c.titles.push({ ...c.titles[0] }))
    push('bad title id', (c) => (c.titles[0].id = 'bad id'))
    push('bad media type', (c) => (c.titles[0].k = 'book'))
    push('bad year', (c) => (c.titles[0].y = 1700))
    push('bad rating', (c) => (c.titles[0].r = 11))
    push('bad poster', (c) => (c.titles[0].p = '../x'))
    push('bad description', (c) => (c.titles[0].d = 42))
    push('invalid offer url scheme', (c) => (c.titles[0].o.LB = [[0, 's', 'javascript:alert(1)']]))
    push('blocked offer url host', (c) => (c.titles[0].o.LB = [[0, 's', 'https://intranet.justwatch.com/x']]))
    push('bad provider index', (c) => (c.titles[0].o.LB = [[5, 's', 'https://www.netflix.com/1']]))
    push('bad kind', (c) => (c.titles[0].o.LB = [[0, 'x', 'https://www.netflix.com/1']]))
    push('too many offers', (c) => (c.titles[0].o.LB = Array.from({ length: 13 }, () => [0, 's', 'https://www.netflix.com/1'])))
    push('offer not array', (c) => (c.titles[0].o.LB = 'nope'))
    push('unknown offer country', (c) => (c.titles[0].o.XX = [[0, 's', 'https://www.netflix.com/1']]))

    for (const [name, catalog] of bad) {
      expect(() => validateCatalogRaw(catalog), name).toThrow()
    }

    const proto = JSON.parse(
      JSON.stringify(minimalCatalog()).replace('"LB":[[0,"s","https://www.netflix.com/title/1"]]', '"__proto__":[[0,"s","https://www.netflix.com/title/1"]]'),
    )
    expect(() => validateCatalogRaw(proto)).toThrow(/invalid offer country key/)
    expect(({} as any).polluted).toBeUndefined()
  })

  it('manifest validation enforces version, file, hash, size and count bounds', () => {
    const valid = validateCatalogManifest(manifest)
    expect(valid).toEqual(manifest)
    for (const mutate of [
      (m: any) => (m.file = '../../x'),
      (m: any) => (m.sha256 = 'ABC'),
      (m: any) => (m.bytes = 0),
      (m: any) => (m.bytes = 99_000_000),
      (m: any) => (m.titles = 999_999),
      (m: any) => (m.providers = -1),
      (m: any) => (m.version = 99),
      (m: any) => (m.generatedAt = ''),
    ]) {
      const m = { ...manifest }
      mutate(m)
      expect(() => validateCatalogManifest(m)).toThrow()
    }
  })
})

describe('catalog build pipeline — F-03 atomic writes and argument validation', () => {
  const tmpDirs: string[] = []
  afterEach(() => {
    for (const d of tmpDirs.splice(0)) rmSync(d, { recursive: true, force: true })
  })

  it('rejects invalid popularCount arguments before touching the snapshot or network', () => {
    const before = createHash('sha256').update(readFileSync(BIN_PATH)).digest('hex')
    for (const arg of ['abc', '0', '5001', '-1', '1e3', '']) {
      const result = spawnSync(process.execPath, [join(ROOT, 'scripts', 'fetch-catalog.mjs'), arg], {
        cwd: ROOT,
        encoding: 'utf8',
        timeout: 10_000,
      })
      expect(result.status, `arg=${arg}`).toBe(1)
      expect(result.stderr).toContain('fetch-catalog failed:')
    }
    const after = createHash('sha256').update(readFileSync(BIN_PATH)).digest('hex')
    expect(after).toBe(before)
  })

  it('serializes a catalog with a self-consistent manifest and hash', () => {
    const serialized = serializeCatalog(minimalCatalog())
    expect(serialized.manifest.sha256).toBe(createHash('sha256').update(serialized.gzip).digest('hex'))
    expect(serialized.manifest.bytes).toBe(serialized.gzip.length)
    expect(serialized.manifest.titles).toBe(1)
    expect(serialized.manifest.file).toBe(CATALOG_FILE)
  })

  it('writes atomically and preserves the previous snapshot when a failure happens mid-write', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'onescreen-catalog-'))
    tmpDirs.push(tmp)
    const outDir = join(tmp, 'catalog')
    const metaPath = join(tmp, 'catalogMeta.generated.json')
    const first = serializeCatalog(minimalCatalog())
    writeCatalogAtomic({ outDir, generatedMetaPath: metaPath, serialized: first })
    expect(readFileSync(join(outDir, CATALOG_FILE))).toEqual(first.gzip)
    expect(readFileSync(join(outDir, 'manifest.json'), 'utf8')).toBe(first.manifestJson)
    expect(JSON.parse(readFileSync(metaPath, 'utf8'))).toEqual(first.manifest)

    // Failure before swap: generatedMetaPath's parent is a file, so temp
    // preparation fails after outDir exists. The old snapshot must survive.
    const blocker = join(tmp, 'blocker')
    writeFileSync(blocker, 'not a directory')
    const second = serializeCatalog(minimalCatalog({ generatedAt: '2026-02-02T00:00:00.000Z' }))
    expect(() =>
      writeCatalogAtomic({ outDir, generatedMetaPath: join(blocker, 'meta.json'), serialized: second }),
    ).toThrow()
    expect(readFileSync(join(outDir, CATALOG_FILE))).toEqual(first.gzip)
    expect(readFileSync(join(outDir, 'manifest.json'), 'utf8')).toBe(first.manifestJson)
    expect(JSON.parse(readFileSync(metaPath, 'utf8'))).toEqual(first.manifest)

    // Invalid catalogs are rejected before any file is written.
    expect(() => serializeCatalog(minimalCatalog({ titles: [] }))).toThrow()
  })
})

describe('deployment/config review — F-06 headers, CSP, supply-chain scripts', () => {
  const vercel = JSON.parse(readFileSync(join(ROOT, 'vercel.json'), 'utf8'))
  const globalHeaders: Record<string, string> = Object.fromEntries(
    vercel.headers.find((h: any) => h.source === '/(.*)').headers.map((h: any) => [h.key, h.value]),
  )

  it('vercel.json sets CSP, frame, nosniff, referrer, permissions, COOP and HSTS headers', () => {
    const csp = globalHeaders['Content-Security-Policy']
    expect(csp).toContain("default-src 'self'")
    expect(csp).toContain("script-src 'self'")
    expect(csp).not.toContain("script-src 'self' 'unsafe-inline'")
    expect(csp).not.toContain('unsafe-eval')
    expect(csp).toContain("object-src 'none'")
    expect(csp).toContain("base-uri 'none'")
    expect(csp).toContain("frame-ancestors 'none'")
    expect(csp).toContain('img-src \'self\' https://images.justwatch.com data:')
    expect(csp).toContain("connect-src 'self' https://onescreen-inky.vercel.app")
    expect(globalHeaders['X-Frame-Options']).toBe('DENY')
    expect(globalHeaders['X-Content-Type-Options']).toBe('nosniff')
    expect(globalHeaders['Referrer-Policy']).toBe('strict-origin-when-cross-origin')
    expect(globalHeaders['Permissions-Policy']).toContain('camera=()')
    expect(globalHeaders['Permissions-Policy']).toContain('microphone=()')
    expect(globalHeaders['Cross-Origin-Opener-Policy']).toBe('same-origin')
    expect(globalHeaders['Strict-Transport-Security']).toContain('max-age=63072000')
    expect(vercel.functions['api/search.js'].maxDuration).toBe(10)
    expect(vercel.buildCommand).toBe('npm run build')
    expect(vercel.outputDirectory).toBe('dist')
  })

  it('index.html has a matching CSP meta tag for GitHub Pages and no third-party fonts', () => {
    const html = readFileSync(join(ROOT, 'index.html'), 'utf8')
    const cspMatch = html.match(/http-equiv="Content-Security-Policy"\s+content="([^"]+)"/)
    expect(cspMatch).not.toBeNull()
    const csp = cspMatch![1]
    expect(csp).toContain("default-src 'self'")
    expect(csp).toContain("script-src 'self'")
    expect(csp).not.toContain('unsafe-eval')
    expect(csp).toContain("img-src 'self' https://images.justwatch.com data:")
    expect(csp).toContain("font-src 'self'")
    expect(csp).toContain("frame-src 'none'")
    expect(csp).toContain("object-src 'none'")
    expect(html).toContain('<meta name="referrer" content="strict-origin-when-cross-origin" />')
    expect(html).not.toMatch(/fonts\.googleapis\.com|fonts\.gstatic\.com/)
    expect(html).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/i)
    expect(html).not.toMatch(/<script[^>]*>[^<]+<\/script>/i)
  })

  it('source has no raw HTML sinks or dynamic script loaders outside React internals', () => {
    const files = [
      'src/App.tsx',
      'src/main.tsx',
      'src/live.ts',
      'src/catalog.ts',
      'src/security.ts',
      'src/services.ts',
      'src/countries.ts',
      'api/search.js',
      'scripts/fetch-catalog.mjs',
      'scripts/verify-catalog.mjs',
    ]
    for (const rel of files) {
      const text = readFileSync(join(ROOT, rel), 'utf8')
      expect(text, rel).not.toMatch(/dangerouslySetInnerHTML|\.innerHTML\s*=|insertAdjacentHTML|document\.write|eval\s*\(|new Function\s*\(/)
      expect(text, rel).not.toMatch(/loadScript|__CATALOG_PARTS|__CATALOG_MANIFEST/)
      expect(text, rel).not.toMatch(/fonts\.googleapis|fonts\.gstatic/)
    }
  })

  it('package.json has no hidden lifecycle/build-exec scripts and pins a lockfile', () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))
    for (const hook of ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish']) {
      expect(pkg.scripts[hook], hook).toBeUndefined()
    }
    expect(pkg.scripts.build).toBe('tsc -b && vite build')
    expect(pkg.scripts['test:security']).toBe('vitest run security/tests')
    expect(pkg.scripts['verify:catalog']).toBe('node scripts/verify-catalog.mjs')
    expect(pkg.scripts['security:attack']).toBe('tsx security/attack-harness.mts')
    expect(existsSync(join(ROOT, 'package-lock.json'))).toBe(true)
  })

  it('CI workflow pins every action by full SHA and runs build, tests, npm audit, Semgrep and gitleaks', () => {
    const workflow = readFileSync(join(ROOT, '.github/workflows/security.yml'), 'utf8')
    const uses = [...workflow.matchAll(/uses:\s*([^\s#]+)/g)].map((m) => m[1])
    expect(uses.length).toBeGreaterThanOrEqual(4)
    for (const ref of uses) expect(ref, ref).toMatch(/^[^@]+@[0-9a-f]{40}$/)
    for (const required of [
      'npm ci',
      'npm run verify:catalog',
      'npm run build',
      'npm run verify:bundle',
      'npm run test:security',
      'npm audit --audit-level=high',
      'npm run mutation',
      'npm run meta-audit',
      'npm run metrics',
      'semgrep scan',
      'security/semgrep/rules.yml',
      'semgrep==1.190.0',
      'gitleaks git --redact --exit-code 1',
      '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb',
      'fetch-depth: 0',
    ]) {
      expect(workflow, `missing ${required}`).toContain(required)
    }
    expect(workflow).toContain('permissions:\n  contents: read')
    expect(workflow).not.toMatch(/pull_request_target|write-all|contents:\s*write/)
  })

  it('nightly workflow schedules attack harness, grammar fuzz, soak/load, metrics with SHA-pinned actions', () => {
    const nightly = readFileSync(join(ROOT, '.github/workflows/nightly.yml'), 'utf8')
    expect(nightly).toMatch(/schedule:\s*\n\s*- cron: '[0-9* ,/]+'/)
    for (const ref of [...nightly.matchAll(/uses:\s*([^\s#]+)/g)].map((m) => m[1])) {
      expect(ref).toMatch(/^[^@]+@[0-9a-f]{40}$/)
    }
    for (const required of ['npm run security:attack', 'security/grammar-fuzz.mts', 'npm run soak', 'npm run metrics', 'upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02', 'if: always()']) {
      expect(nightly).toContain(required)
    }
    expect(nightly).toContain('permissions:\n  contents: read')
  })
})
