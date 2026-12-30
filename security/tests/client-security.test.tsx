// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import App from '../../src/App'
import {
  DEFAULT_SERVICES,
  MAX_RAW_STORAGE_CHARS,
  MAX_WATCHLIST_ITEMS,
  loadCountry,
  loadServices,
  loadWatchlist,
  sanitizeOffer,
  sanitizeTitle,
} from '../../src/security'
import { liveSearch, liveSuggest, livePopular, parseLivePayload, parseSuggestPayload } from '../../src/live'
import {
  clampQueryInput,
  resolveApiBase,
  sanitizePosterUrl,
  sanitizeProviderUrl,
  sanitizeText,
} from '../../shared/security.js'
import { SERVICES } from '../../src/services'

function mapStorage(entries: Record<string, string | null>) {
  return {
    getItem: (key: string) => (Object.prototype.hasOwnProperty.call(entries, key) ? entries[key] : null),
  }
}

function liveEnvelope(results: unknown[]) {
  return new Response(JSON.stringify({ source: 'justwatch-live', country: 'LB', results }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  })
}

const evilWatchlistTitle = {
  id: 'tmw1',
  mediaType: 'movie',
  name: '<img src=x onerror="window.__xss=1">',
  year: '2020',
  overview: '<script>window.__xss=4</script>',
  posterUrl: 'https://evil.example/watchlist.png',
  rating: 8.2,
  offers: {
    LB: [
      { providerName: 'Netflix', kind: 'stream', url: 'javascript:window.__xss=2' },
      { providerName: 'EvilStream', kind: 'stream', url: 'javascript:window.__xss=3' },
      { providerName: 'Disney Plus', kind: 'stream', url: 'https://evil.example/phish' },
      { providerName: 'Netflix', kind: 'rent', url: 'http://www.netflix.com/title/9' },
    ],
  },
}

const evilLiveTitle = {
  id: 'tmlive1',
  name: 'Live <b>Title</b>',
  year: '2024',
  type: 'movie',
  posterUrl: 'https://evil.example/live.png',
  rating: 9,
  overview: '<script>window.__xss=5</script>',
  offers: [
    { provider: 'Netflix', kind: 'stream', monetization: 'FLATRATE', url: 'javascript:window.__xss=6' },
    { provider: 'Disney Plus', kind: 'stream', monetization: 'FLATRATE', url: 'https://evil.example/phish' },
    { provider: 'Netflix', kind: 'rent', monetization: 'RENT', url: 'http://www.netflix.com/title/9' },
  ],
}

function appFetch() {
  return vi.fn(async (input: any) => {
    const url = new URL(String(input), 'https://app.example')
    if (url.pathname.endsWith('/api/search')) {
      if (url.searchParams.get('popular') === '1') return liveEnvelope([evilLiveTitle])
      if (url.searchParams.get('suggest') === '1') return liveEnvelope([])
      return liveEnvelope([])
    }
    return new Response('not found', { status: 404 })
  })
}

describe('client state validators — F-02 localStorage poisoning & prototype safety', () => {
  beforeEach(() => {
    localStorage.clear()
    delete (window as any).__xss
  })
  afterEach(() => {
    cleanup()
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
    vi.useRealTimers()
  })

  it('sanitizeTitle rebuilds only known fields, sanitizes URLs, caps offers, rejects bad entries', () => {
    const raw = JSON.parse(
      '{"id":"tm1","name":"X\\u0000 Y","mediaType":"tv","year":"2020","overview":"o","posterUrl":"https://evil.example/p.png","rating":"9.9","extra":"drop","offers":{"__proto__":[{"providerName":"Evil","kind":"stream","url":"javascript:alert(1)"}],"LB":[{"providerName":"Netflix","kind":"stream","url":"javascript:alert(1)"},{"providerName":"Netflix","kind":"stream","url":"https://www.netflix.com/title/1"},{"providerName":"Bad","kind":"other","url":"https://www.netflix.com/2"},{"providerName":123,"kind":"stream"}],"US":"not-array","XX":[]}}',
    )
    const clean = sanitizeTitle(raw)!
    expect(clean).not.toBeNull()
    expect(Object.keys(clean).sort()).toEqual(['id', 'mediaType', 'name', 'offers', 'overview', 'posterUrl', 'rating', 'year'])
    expect(clean.name).toBe('X Y')
    expect(clean.mediaType).toBe('tv')
    expect(clean.posterUrl).toBeNull()
    expect(clean.rating).toBeNull()
    expect(clean.extra).toBeUndefined()
    expect(Object.keys(clean.offers)).toEqual(['LB'])
    expect(clean.offers.LB).toHaveLength(2)
    expect(clean.offers.LB[0].url).toBeNull()
    expect(clean.offers.LB[1].url).toBe('https://www.netflix.com/title/1')
    expect(Object.prototype.hasOwnProperty.call(clean.offers, '__proto__')).toBe(false)
    expect(({} as any).polluted).toBeUndefined()
    for (const bad of [null, [], 'x', {}, { id: 'tm1' }, { id: 'bad id', name: 'x' }, { id: 'tm1', name: '' }]) {
      expect(sanitizeTitle(bad as any), JSON.stringify(bad)).toBeNull()
    }
    expect(sanitizeOffer(null)).toBeNull()
    expect(sanitizeOffer({ providerName: 'x', kind: 'stream', url: 'https://evil.example' })?.url).toBeNull()
  })

  it('sanitizeTitle caps offer lists and countries', () => {
    const raw = {
      id: 'tm2',
      name: 'Caps',
      offers: {
        LB: Array.from({ length: 100 }, () => ({ providerName: 'Netflix', kind: 'stream', url: 'https://www.netflix.com/1' })),
      },
    }
    expect(sanitizeTitle(raw)!.offers.LB).toHaveLength(12)
    const countries: Record<string, any[]> = {}
    for (const c of ['LB', 'US', 'GB', 'AE', 'SA', 'EG', 'QA', 'KW', 'FR', 'DE', 'CA', 'AU']) countries[c] = [{ providerName: 'Netflix', kind: 'stream', url: null }]
    expect(Object.keys(sanitizeTitle({ id: 'tm3', name: 'C', offers: countries })!.offers)).toHaveLength(12)
  })

  it('loadWatchlist survives corrupt JSON, caps at 200, drops invalid items and dedupes', () => {
    expect(loadWatchlist(mapStorage({ 'onescreen.watchlist.v2': '{bad' }))).toEqual([])
    expect(loadWatchlist(mapStorage({ 'onescreen.watchlist.v2': '{"a":1}' }))).toEqual([])
    expect(loadWatchlist(mapStorage({ 'onescreen.watchlist.v2': 'null' }))).toEqual([])
    expect(loadWatchlist(mapStorage({ 'onescreen.watchlist.v2': 'x'.repeat(MAX_RAW_STORAGE_CHARS + 1) }))).toEqual([])
    expect(loadWatchlist({ getItem: () => { throw new Error('storage blocked') } })).toEqual([])

    const many = Array.from({ length: 250 }, (_, i) => ({ id: `tm${i}`, name: `Title ${i}` }))
    many.unshift({ id: 'tm0', name: 'Duplicate' }, null as any, { id: 'bad id', name: 'Bad' }, { id: 'tmx', name: '' } as any)
    const out = loadWatchlist(mapStorage({ 'onescreen.watchlist.v2': JSON.stringify(many) }))
    expect(out).toHaveLength(MAX_WATCHLIST_ITEMS)
    expect(new Set(out.map((t) => t.id)).size).toBe(out.length)
    expect(out[0]).toMatchObject({ id: 'tm0', name: 'Duplicate' })
    expect(out[1].name).toBe('Title 1')

    const stored = loadWatchlist(mapStorage({ 'onescreen.watchlist.v2': JSON.stringify([evilWatchlistTitle]) }))
    expect(stored[0].posterUrl).toBeNull()
    expect(stored[0].offers.LB.every((o) => o.url === null || o.url.startsWith('https://'))).toBe(true)
    expect(stored[0].offers.LB.some((o) => o.url === null)).toBe(true)
    expect(({} as any).polluted).toBeUndefined()
  })

  it('loadWatchlist does not pollute Object.prototype via __proto__ keys', () => {
    const payload =
      '[{"id":"tm1","name":"X","offers":{"__proto__":[{"providerName":"Evil","kind":"stream","url":"javascript:alert(1)"}]},"__proto__":{"polluted":true}}]'
    const out = loadWatchlist(mapStorage({ 'onescreen.watchlist.v2': payload }))
    expect(out).toHaveLength(1)
    expect(({} as any).polluted).toBeUndefined()
    expect(Object.getPrototypeOf(out[0].offers)).toBe(Object.prototype)
    expect(Object.prototype.hasOwnProperty.call(out[0].offers, '__proto__')).toBe(false)
  })

  it('loadServices accepts only known service ids and preserves an explicit empty selection', () => {
    expect(loadServices(mapStorage({}))).toEqual([...DEFAULT_SERVICES])
    expect(loadServices(mapStorage({ 'onescreen.services': '{bad' }))).toEqual([...DEFAULT_SERVICES])
    expect(loadServices(mapStorage({ 'onescreen.services': '{"a":1}' }))).toEqual([...DEFAULT_SERVICES])
    expect(loadServices(mapStorage({ 'onescreen.services': '"netflix"' }))).toEqual([...DEFAULT_SERVICES])
    expect(loadServices(mapStorage({ 'onescreen.services': '[]' }))).toEqual([])
    expect(
      loadServices(mapStorage({ 'onescreen.services': JSON.stringify(['netflix', 'bogus', '__proto__', 'netflix', 'hulu']) })),
    ).toEqual(['netflix', 'hulu'])
    const all = SERVICES.map((s) => s.id)
    expect(loadServices(mapStorage({ 'onescreen.services': JSON.stringify([...all, ...all, 'extra']) }))).toHaveLength(SERVICES.length)
  })

  it('loadCountry rejects hostile/unknown values and falls back to a validated detected country', () => {
    expect(loadCountry(mapStorage({}), 'US')).toBe('US')
    expect(loadCountry(mapStorage({}), 'XX')).toBe('LB')
    expect(loadCountry(mapStorage({ 'onescreen.country': '"US"' }), 'GB')).toBe('US')
    for (const raw of ['"__proto__"', '"constructor"', '"XX"', 'US', '{bad', 'null', '"LB ']) {
      expect(loadCountry(mapStorage({ 'onescreen.country': raw }), 'GB'), raw).toBe('GB')
    }
  })
})

describe('live response validation — F-08 untrusted API payloads', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it('parseLivePayload enforces the envelope and sanitizes every field', () => {
    expect(() => parseLivePayload(null)).toThrow()
    expect(() => parseLivePayload({})).toThrow()
    expect(() => parseLivePayload({ source: 'other', results: [] })).toThrow()
    expect(() => parseLivePayload({ source: 'justwatch-live', results: 'nope' })).toThrow()
    const out = parseLivePayload({
      source: 'justwatch-live',
      results: [
        evilLiveTitle,
        { id: 'bad id', name: 'Drop' },
        null,
        { id: 'tm2', name: 'No offers', offers: 'nope', rating: '9.5', year: 9999 },
      ],
    })
    expect(out).toHaveLength(2)
    expect(out[0].posterUrl).toBeNull()
    expect(out[0].overview).toBe('<script>window.__xss=5</script>')
    expect(out[0].offers).toEqual([
      { provider: 'Netflix', kind: 'stream', url: null },
      { provider: 'Disney Plus', kind: 'stream', url: null },
      { provider: 'Netflix', kind: 'rent', url: 'https://www.netflix.com/title/9' },
    ])
    expect(out[1]).toMatchObject({ rating: null, year: '', offers: [] })
    const many = Array.from({ length: 100 }, (_, i) => ({ id: `tm${i}`, name: `T${i}` }))
    expect(parseLivePayload({ source: 'justwatch-live', results: many })).toHaveLength(60)
  })

  it('parseSuggestPayload sanitizes and ranks suggestions, dropping invalid entries', () => {
    expect(() => parseSuggestPayload({ source: 'x', results: [] }, 'a')).toThrow()
    const out = parseSuggestPayload(
      {
        source: 'justwatch-live',
        results: [
          { id: 'tm1', name: 'The Matrix', posterUrl: 'https://evil.example/x.png', rating: 'bad' },
          { id: 'tm2', name: 'Matrix', posterUrl: '/poster/9/{profile}/.{format}', rating: 8.7 },
          { id: 'tm3', name: 'Other' },
          null,
          { id: 'bad id', name: 'Drop' },
        ],
      },
      'matrix',
    )
    expect(out.map((s) => s.id)).toEqual(['tm2', 'tm1', 'tm3'])
    expect(out[0].posterUrl).toBe('https://images.justwatch.com/poster/9/s592/poster.jpg')
    expect(out[1].posterUrl).toBeNull()
    expect(out[1].rating).toBeNull()
  })

  it('liveSearch/livePopular/liveSuggest send encoded params and enforce response size', async () => {
    const fetchMock = vi.fn(async (input: any) => {
      const url = new URL(String(input), 'https://app.example')
      expect(url.pathname).toBe('/api/search')
      return liveEnvelope([evilLiveTitle])
    })
    vi.stubGlobal('fetch', fetchMock)
    const titles = await liveSearch('  Inter\r\nstellar  ', 'LB')
    expect(titles).toHaveLength(1)
    const calledUrl = new URL(String(fetchMock.mock.calls[0][0]), 'https://app.example')
    expect(calledUrl.searchParams.get('q')).toBe('Interstellar')
    expect(calledUrl.searchParams.get('country')).toBe('LB')
    expect(titles[0].offers.LB.every((o) => o.url === null || o.url.startsWith('https://'))).toBe(true)
    expect((await livePopular('US'))[0].id).toBe('tmlive1')
    expect((await liveSuggest('m', 'LB'))).toEqual([])
    expect(fetchMock).toHaveBeenCalledTimes(2)

    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ source: 'justwatch-live', results: [], pad: 'x'.repeat(1_000_100) }), { status: 200 })))
    await expect(liveSearch('test', 'LB')).rejects.toThrow('response_too_large')
    vi.stubGlobal('fetch', vi.fn(async () => new Response('nope', { status: 500 })))
    await expect(livePopular('LB')).rejects.toThrow('Live search responded 500')
  })
})

describe('React app rendering — XSS, URL safety and input bounds (F-01/F-02/F-07)', () => {
  beforeEach(() => {
    localStorage.clear()
    delete (window as any).__xss
    vi.stubGlobal('fetch', appFetch())
  })
  afterEach(() => {
    cleanup()
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  it('renders hostile live + poisoned localStorage data as inert text with safe links only', async () => {
    localStorage.setItem('onescreen.watchlist.v2', JSON.stringify([evilWatchlistTitle]))
    localStorage.setItem('onescreen.services', JSON.stringify(['netflix', 'bogus', '__proto__']))
    localStorage.setItem('onescreen.country', JSON.stringify('__proto__'))
    // A hostile stored country falls back to the *detected* country, and the
    // fixture offers are LB-only. Pin detection to LB so the test does not
    // depend on the runner's timezone/browser language (e.g. UTC + en-US
    // detects US, where this title has no offers and renders no links).
    vi.spyOn(Intl, 'DateTimeFormat').mockImplementation(
      () => ({ resolvedOptions: () => ({ timeZone: 'Asia/Beirut' }) }) as Intl.DateTimeFormat,
    )

    const { container } = render(<App />)
    const liveHeading = await screen.findByRole('heading', { name: /Live <b>Title<\/b>/ })
    expect(liveHeading.querySelector('b')).toBeNull()
    expect(liveHeading.textContent).toContain('<b>Title</b>')

    // No hostile poster/image URL survives, no injected markup exists.
    expect(container.querySelector('img[src="https://evil.example/live.png"]')).toBeNull()
    expect(container.querySelector('img[src="https://evil.example/watchlist.png"]')).toBeNull()
    for (const img of Array.from(container.querySelectorAll('img'))) {
      expect(img.getAttribute('src') ?? '').toMatch(/^https:\/\/images\.justwatch\.com\/poster\/\d+\/s592\/poster\.jpg$/)
    }
    expect(container.querySelectorAll('script')).toHaveLength(0)
    expect((window as any).__xss).toBeUndefined()

    // The watchlist card survived validation with neutralized URLs and is rendered.
    const watchlistSection = screen.getByRole('region', { name: 'Watchlist' })
    const watchlistHeading = await within(watchlistSection).findByRole('heading', {
      name: /<img src=x onerror="window\.__xss=1">/,
    })
    expect(watchlistHeading.querySelector('img')).toBeNull()

    // Open detail for the hostile watchlist item: links must be https, no javascript:/evil.
    const watchlistButtons = within(watchlistSection).getAllByRole('button', { name: /Where to watch/ })
    fireEvent.click(watchlistButtons[0])
    const dialog = await screen.findByRole('dialog')
    const dialogTitle = within(dialog).getByRole('heading', { level: 2 })
    expect(dialogTitle.textContent).toBe('<img src=x onerror="window.__xss=1">')
    expect(dialogTitle.querySelector('img')).toBeNull()
    expect(within(dialog).getByText(/<script>window\.__xss=4<\/script>/)).toBeTruthy()
    expect(dialog.querySelector('script')).toBeNull()
    const links = Array.from(dialog.querySelectorAll('a'))
    expect(links.length).toBeGreaterThan(0)
    for (const a of links) {
      const href = a.getAttribute('href') ?? ''
      expect(href).toMatch(/^https:\/\//)
      expect(href).not.toContain('evil.example')
      expect(href).not.toMatch(/^javascript:/i)
      expect(a.getAttribute('target')).toBe('_blank')
      expect(a.getAttribute('rel')).toContain('noopener')
      expect(a.getAttribute('rel')).toContain('noreferrer')
      expect(a.getAttribute('referrerpolicy')).toBe('no-referrer')
    }
    const netflixLinks = within(dialog).getAllByRole('link', { name: /Netflix/ }).map((a) => a.getAttribute('href'))
    expect(netflixLinks).toEqual(expect.arrayContaining(['https://www.netflix.com/', 'https://www.netflix.com/title/9']))
    expect(within(dialog).getByRole('link', { name: /Disney\+/ }).getAttribute('href')).toBe('https://www.disneyplus.com/')
    expect(within(dialog).queryByRole('link', { name: /EvilStream/ })).toBeNull()
    expect((window as any).__xss).toBeUndefined()
  })

  it('does not crash on structurally malformed live results and still renders them safely', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        liveEnvelope([
          {
            id: 'tmlive2',
            name: 'Bad Shape',
            year: '2020',
            type: 'movie',
            posterUrl: 'javascript:alert(1)',
            rating: '9.9',
            overview: null,
            offers: 'nope',
          },
        ]),
      ),
    )
    const { container } = render(<App />)
    const heading = await screen.findByRole('heading', { name: 'Bad Shape' })
    expect(heading).toBeTruthy()
    expect(container.querySelector('img[src^="javascript"]')).toBeNull()
    expect(container.textContent).not.toContain('9.9')
  })

  it('does not crash when every localStorage key holds corrupt JSON', async () => {
    localStorage.setItem('onescreen.watchlist.v2', '{"a":1}')
    localStorage.setItem('onescreen.services', '"netflix"')
    localStorage.setItem('onescreen.country', '{"x":1}')
    vi.stubGlobal('fetch', vi.fn(async () => liveEnvelope([])))
    render(<App />)
    await waitFor(() => expect(document.querySelector('.grid[aria-busy="true"]')).toBeNull())
    expect(screen.getByText('My watchlist')).toBeTruthy()
    expect(screen.getByText(/3 of \d+/)).toBeTruthy()
  })

  it('bounds search, service-filter and country-filter inputs at the UI level', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: any) => {
      const url = new URL(String(input), 'https://app.example')
      if (url.searchParams.get('suggest') === '1') return liveEnvelope([])
      return liveEnvelope([])
    }))
    render(<App />)
    await waitFor(() => expect(document.querySelector('.grid[aria-busy="true"]')).toBeNull())
    const search = screen.getByRole('combobox', { name: 'Search titles' }) as HTMLInputElement
    expect(search.maxLength).toBe(100)
    fireEvent.change(search, { target: { value: 'x'.repeat(250) } })
    expect(search.value).toHaveLength(100)
    fireEvent.change(search, { target: { value: 'abc\u0000def' } })
    expect(search.value).toBe('abcdef')

    fireEvent.click(screen.getByRole('button', { name: /Show all/ }))
    const serviceFilter = screen.getByRole('searchbox', { name: 'Filter services' }) as HTMLInputElement
    expect(serviceFilter.maxLength).toBe(60)
    fireEvent.change(serviceFilter, { target: { value: 'y'.repeat(200) } })
    expect(serviceFilter.value).toHaveLength(60)

    fireEvent.click(screen.getByRole('button', { name: /Country for availability/ }))
    const countryFilter = screen.getByRole('searchbox', { name: 'Search countries' }) as HTMLInputElement
    expect(countryFilter.maxLength).toBe(60)
    fireEvent.change(countryFilter, { target: { value: 'z'.repeat(200) } })
    expect(countryFilter.value).toHaveLength(60)
  })
})

describe('client helpers sanity', () => {
  it('clamp/resolve/url helpers exported for the UI behave consistently', () => {
    expect(clampQueryInput('a'.repeat(101))).toHaveLength(100)
    expect(resolveApiBase('https://onescreen-inky.vercel.app')).toBe('https://onescreen-inky.vercel.app')
    expect(sanitizeProviderUrl('https://evil.example')).toBeNull()
    expect(sanitizePosterUrl('https://evil.example/p.png')).toBeNull()
    expect(sanitizeText('<b>x</b>')).toBe('<b>x</b>')
  })
})
