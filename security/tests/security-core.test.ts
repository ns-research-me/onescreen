// @vitest-environment node
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import {
  clampQueryInput,
  isAllowedProviderHost,
  isPlainObject,
  readJsonLimited,
  readResponseBytesLimited,
  resolveApiBase,
  sanitizeCountryCode,
  sanitizeId,
  sanitizePosterUrl,
  sanitizeProviderUrl,
  sanitizeQuery,
  sanitizeRating,
  sanitizeText,
  sanitizeYear,
} from '../../shared/security.js'
import { createRateLimiter } from '../../api/_rate-limit.js'

const COUNTRIES = new Set(['LB', 'US', 'GB'])

describe('shared/security.js — URL policy (F-01)', () => {
  const allowed: [string, string | null][] = [
    ['https://www.netflix.com/title/1', 'https://www.netflix.com/title/1'],
    ['HTTPS://WWW.NETFLIX.COM/title/1', 'https://www.netflix.com/title/1'],
    ['https://www.netflix.com:443/title/1', 'https://www.netflix.com/title/1'],
    ['https://www.netflix.com/title/1?utm_source=a&utm_medium=b&ref=c&keep=1', 'https://www.netflix.com/title/1?keep=1'],
    ['http://www.netflix.com/title/2', 'https://www.netflix.com/title/2'],
    ['https://www.disneyplus.com/movies/x#frag', 'https://www.disneyplus.com/movies/x#frag'],
    ['https://www.justwatch.com/us/tv-show/x?package=jwt', 'https://www.justwatch.com/us/tv-show/x?package=jwt'],
  ]
  for (const [raw, expected] of allowed) {
    it(`allows/normalizes ${raw}`, () => expect(sanitizeProviderUrl(raw)).toBe(expected))
  }

  const blocked = [
    'javascript:alert(1)',
    'JAVASCRIPT:alert(1)',
    ' java\tscript:alert(1)',
    'java\nscript:alert(1)',
    'vbscript:msgbox(1)',
    'data:text/html,<script>alert(1)</script>',
    'blob:https://www.netflix.com/abc',
    'file:///etc/passwd',
    'ftp://www.netflix.com/x',
    '//www.netflix.com/x',
    'https:\\\\evil.example\\x',
    'https://evil.example/track',
    'https://www.netflix.com.evil.example/title/1',
    'https://evil.netflix.com./title/1',
    'https://www.netflix.com@evil.example/title/1',
    'https://user:pass@www.netflix.com/title/1',
    'https://www.netflix.com:8443/title/1',
    'https://intranet.justwatch.com/dashboards/x',
    'http://evil.example/',
    'not a url',
    '',
    '   ',
    'https://www.netflix.com/title/' + 'a'.repeat(2100),
    null,
    undefined,
    123,
    {},
    ['https://www.netflix.com/'],
  ]
  for (const raw of blocked) {
    it(`fails closed for ${JSON.stringify(raw)?.slice(0, 80)}`, () => {
      expect(sanitizeProviderUrl(raw)).toBeNull()
    })
  }

  it('never matches suffix-confusion hosts or credentials', () => {
    for (const raw of [
      'https://netflix.com.evil.com/x',
      'https://notnetflix.com/x',
      'https://www.netflix.com%2eevil.com/x',
      'https://www.netflix.com%00.evil.com/x',
      'https://www.netflix.com\\@evil.com/x',
      'https://evil.com\\@www.netflix.com/x',
    ]) {
      const out = sanitizeProviderUrl(raw)
      if (out !== null) {
        expect(new URL(out).hostname).toMatch(/(^|\.)netflix\.com$/)
      }
    }
  })

  it('poster URLs are canonicalized to images.justwatch.com id URLs', () => {
    expect(sanitizePosterUrl('/poster/123456/{profile}/.{format}')).toBe(
      'https://images.justwatch.com/poster/123456/s592/poster.jpg',
    )
    expect(sanitizePosterUrl('https://images.justwatch.com/poster/7/s144/poster.jpg')).toBe(
      'https://images.justwatch.com/poster/7/s592/poster.jpg',
    )
    expect(sanitizePosterUrl('https://evil.example/track.png')).toBeNull()
    expect(sanitizePosterUrl('data:image/svg+xml,<svg/>')).toBeNull()
    expect(sanitizePosterUrl('javascript:alert(1)')).toBeNull()
    expect(sanitizePosterUrl(null)).toBeNull()
    expect(sanitizePosterUrl('')).toBeNull()
  })

  it('fast-check: sanitizeProviderUrl output is always safe and idempotent', () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 300 }), (input) => {
        const out = sanitizeProviderUrl(input)
        if (out === null) return true
        const url = new URL(out)
        expect(url.protocol).toBe('https:')
        expect(url.username).toBe('')
        expect(url.password).toBe('')
        expect(url.port === '' || url.port === '443').toBe(true)
        expect(isAllowedProviderHost(url.hostname)).toBe(true)
        expect(out.length).toBeLessThanOrEqual(2048)
        expect(out).not.toMatch(/^\s*(javascript|data|vbscript|http):/i)
        expect(sanitizeProviderUrl(out)).toBe(out)
        return true
      }),
      { numRuns: 400, seed: 20261223 },
    )
  })

  it('fast-check: poster sanitizer is host-pinned and idempotent', () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 200 }), (input) => {
        const out = sanitizePosterUrl(input)
        if (out === null) return true
        expect(out).toMatch(/^https:\/\/images\.justwatch\.com\/poster\/\d{1,15}\/s592\/poster\.jpg$/)
        expect(sanitizePosterUrl(out)).toBe(out)
        return true
      }),
      { numRuns: 300, seed: 20261224 },
    )
  })
})

describe('shared/security.js — text, ids, numbers, query, API base', () => {
  it('sanitizeText strips controls, collapses whitespace, caps length', () => {
    expect(sanitizeText('  <b>Hello</b>\u0000\n\tWorld  ', 300)).toBe('<b>Hello</b> World')
    expect(sanitizeText('x'.repeat(500), 100)).toHaveLength(100)
    expect(sanitizeText(123 as any)).toBe('')
    expect(sanitizeText('a\u0085b', 100)).toBe('ab')
  })

  it('sanitizeId only allows short opaque ids', () => {
    expect(sanitizeId('tm157099')).toBe('tm157099')
    expect(sanitizeId(' ts-1_a ')).toBe('ts-1_a')
    for (const bad of ['', 'a b', '__proto__', 'x'.repeat(65), '<script>', 'a/b', 'a"b', null, 5]) {
      expect(sanitizeId(bad as any), String(bad)).toBeNull()
    }
  })

  it('rating/year validators reject out-of-range and wrong-typed values', () => {
    expect(sanitizeRating(7.55)).toBe(7.6)
    expect(sanitizeRating(0)).toBe(0)
    expect(sanitizeRating(10)).toBe(10)
    for (const bad of [-1, 10.1, NaN, Infinity, '7.5', null, undefined]) expect(sanitizeRating(bad as any)).toBeNull()
    expect(sanitizeYear(2014)).toBe('2014')
    expect(sanitizeYear('2014')).toBe('2014')
    for (const bad of [9999, 17, 2014.5, '14', '20145', null, undefined]) expect(sanitizeYear(bad as any)).toBe('')
  })

  it('query validators reject controls/overlong server-side and clamp client-side', () => {
    expect(sanitizeQuery('  Inter   stellar  ')).toBe('Inter stellar')
    expect(sanitizeQuery('a'.repeat(100))).toBe('a'.repeat(100))
    for (const bad of ['', '   ', 'a'.repeat(101), 'a\u0000b', 'a\nb', 'a\tb', null, 5]) {
      expect(sanitizeQuery(bad as any), JSON.stringify(bad)).toBeNull()
    }
    expect(clampQueryInput('a'.repeat(500))).toHaveLength(100)
    expect(clampQueryInput('a\u0000b\nc\td')).toBe('abcd')
    expect(clampQueryInput('héllo')).toBe('héllo')
    expect(clampQueryInput(null as any)).toBe('')
  })

  it('country code allowlist', () => {
    expect(sanitizeCountryCode('lb', COUNTRIES)).toBe('LB')
    for (const bad of ['XX', '__proto__', 'L', 'constructor', '', null]) {
      expect(sanitizeCountryCode(bad as any, COUNTRIES)).toBeNull()
    }
  })

  it('resolveApiBase only accepts HTTPS origins (or localhost in dev)', () => {
    expect(resolveApiBase('')).toBe('')
    expect(resolveApiBase(undefined)).toBe('')
    expect(resolveApiBase('https://onescreen-inky.vercel.app')).toBe('https://onescreen-inky.vercel.app')
    expect(resolveApiBase('https://onescreen-inky.vercel.app/')).toBe('https://onescreen-inky.vercel.app')
    expect(resolveApiBase('https://user@onescreen-inky.vercel.app')).toBe('')
    expect(resolveApiBase('https://onescreen-inky.vercel.app/path')).toBe('')
    expect(resolveApiBase('https://onescreen-inky.vercel.app?x=1')).toBe('')
    expect(resolveApiBase('http://onescreen-inky.vercel.app')).toBe('')
    expect(resolveApiBase('javascript:alert(1)')).toBe('')
    expect(resolveApiBase('//onescreen-inky.vercel.app')).toBe('')
    expect(resolveApiBase('http://localhost:3000', { isDev: true })).toBe('http://localhost:3000')
    expect(resolveApiBase('http://127.0.0.1:3000', { isDev: true })).toBe('http://127.0.0.1:3000')
    expect(resolveApiBase('http://localhost:3000', { isDev: false })).toBe('')
    expect(resolveApiBase('http://evil.example', { isDev: true })).toBe('')
    expect(resolveApiBase('http://localhost.evil.example', { isDev: true })).toBe('')
  })

  it('isPlainObject rejects arrays, null and class instances', () => {
    expect(isPlainObject({})).toBe(true)
    expect(isPlainObject(Object.create(null))).toBe(true)
    for (const bad of [null, [], new Date(), 'x', 1, Object.create({ a: 1 })]) expect(isPlainObject(bad)).toBe(false)
  })

  it('bounded response readers enforce byte caps', async () => {
    const ok = new Response('{"a":1}', { status: 200 })
    expect(await readJsonLimited(ok, 100)).toEqual({ a: 1 })
    await expect(readJsonLimited(new Response('{"a":1}', { status: 200 }), 3)).rejects.toMatchObject({
      code: 'response_too_large',
    })
    await expect(readJsonLimited(new Response('{bad', { status: 200 }), 100)).rejects.toMatchObject({
      code: 'invalid_json',
    })
    const bytes = await readResponseBytesLimited(new Response(new Uint8Array([1, 2, 3]), { status: 200 }), 5)
    expect([...bytes]).toEqual([1, 2, 3])
  })

  it('rate limiter resets windows and stays bounded under many keys', () => {
    let now = 0
    const rl = createRateLimiter({ limit: 1, windowMs: 100, maxKeys: 2, now: () => now })
    expect(rl.check('a').allowed).toBe(true)
    expect(rl.check('a').allowed).toBe(false)
    now = 100
    expect(rl.check('a').allowed).toBe(true)
    rl.check('b')
    rl.check('c')
    expect(rl.size()).toBeLessThanOrEqual(2)
  })
})
