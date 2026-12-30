// @vitest-environment node
// Four-way differential: independently written reference oracle vs live proxy
// vs catalog snapshot search vs trending wall. Shared titles/countries must
// agree on offers; ranking and 12-country snapshot limits are documented
// intentional divergences.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import handler, { __resetRateLimitForTests } from '../../api/search.js'
import { makeReq, makeRes } from './helpers'
import { parseLivePayload } from '../../src/live'
import { searchCatalog, availabilityFor } from '../../src/catalog'
import { validateCatalogRaw, titlesFromCatalog } from '../../shared/catalog-schema.js'
import { sanitizeProviderUrl, sanitizePosterUrl } from '../../shared/security.js'
import type { Availability, Title } from '../../src/types'

const PROVIDER_IDS: Record<string, number> = { Netflix: 1, 'OSN+': 2, 'Paramount+': 3, 'Apple TV': 4, 'JioHotstar': 5, Max: 6, 'Prime Video': 7 }
const PROVIDER_ORDER = Object.keys(PROVIDER_IDS)

interface FixtureTitle {
  id: string
  name: string
  year: number
  poster: string
  rating: number
  overview: string
  offers: Record<string, { provider: string; kind: 'stream' | 'rent' | 'buy'; url: string }[]>
}

const FIXTURE: FixtureTitle[] = [
  {
    id: 'tm2', name: 'Inception', year: 2010, poster: '1002', rating: 8.8, overview: 'Dreams within dreams.',
    offers: {
      LB: [{ provider: 'Netflix', kind: 'stream', url: 'https://www.netflix.com/title/70131314' }],
      US: [{ provider: 'Netflix', kind: 'stream', url: 'https://www.netflix.com/title/70131314' }],
    },
  },
  {
    id: 'tm1', name: 'Interstellar', year: 2014, poster: '449990', rating: 8.7, overview: 'A voyage beyond time.',
    offers: {
      LB: [
        { provider: 'Netflix', kind: 'stream', url: 'https://www.netflix.com/title/70305903' },
        { provider: 'OSN+', kind: 'stream', url: 'https://osnplus.com/en/movie/19038' },
      ],
      US: [
        { provider: 'Paramount+', kind: 'stream', url: 'https://www.paramountplus.com/movies/interstellar/1' },
        { provider: 'Apple TV', kind: 'rent', url: 'https://tv.apple.com/us/movie/interstellar/umc.cmc.1' },
      ],
      IN: [{ provider: 'JioHotstar', kind: 'stream', url: 'https://www.hotstar.com/in/movies/interstellar/1' }],
    },
  },
  {
    id: 'tm3', name: 'The Matrix', year: 1999, poster: '1003', rating: 8.7, overview: 'Follow the white rabbit.',
    offers: {
      LB: [
        { provider: 'Apple TV', kind: 'rent', url: 'https://tv.apple.com/lb/movie/the-matrix/umc.cmc.2' },
        { provider: 'Apple TV', kind: 'buy', url: 'https://tv.apple.com/lb/movie/the-matrix/umc.cmc.2' },
      ],
      US: [{ provider: 'Max', kind: 'stream', url: 'https://play.hbomax.com/movie/the-matrix' }],
    },
  },
  {
    id: 'tm4', name: 'Interstellar: The Science', year: 2020, poster: '1004', rating: 7.1, overview: 'Documentary.',
    offers: {
      LB: [{ provider: 'Prime Video', kind: 'stream', url: 'https://www.primevideo.com/detail/1' }],
      US: [{ provider: 'Prime Video', kind: 'stream', url: 'https://www.primevideo.com/detail/1' }],
    },
  },
]
const POPULARITY_ORDER = ['tm2', 'tm1', 'tm3', 'tm4']
const COUNTRY = ['LB', 'US', 'IN'] as const
const L = ['LB', 'US'] as const // countries present in the 12-country catalog schema

function toUpstreamNode(t: FixtureTitle) {
  return {
    node: {
      id: t.id,
      objectType: 'MOVIE',
      content: {
        title: t.name,
        originalReleaseYear: t.year,
        shortDescription: t.overview,
        posterUrl: `/poster/${t.poster}/{profile}/.{format}`,
        scoring: { imdbScore: t.rating },
      },
      offers: Object.entries(t.offers).flatMap(([country, offers]) =>
        offers.map((o) => ({
          country,
          monetizationType: o.kind === 'stream' ? 'FLATRATE' : o.kind === 'rent' ? 'RENT' : 'BUY',
          standardWebURL: o.url,
          package: { packageId: PROVIDER_IDS[o.provider], clearName: o.provider, shortName: o.provider },
        })),
      ),
    },
  }
}

// Mock upstream that behaves like JustWatch for this fixture only: search
// returns matching titles in a fixed upstream order, popular returns the
// popularity order. Offers are filtered to requested country/language.
function upstreamFor(query: string, variables: any, country: string) {
  const popular = !query.includes('searchQuery')
  const q = String(variables?.q ?? '').toLowerCase()
  let list = FIXTURE.filter((t) => POPULARITY_ORDER.includes(t.id))
  if (!popular) {
    // Upstream returns the documentary before the exact title (popularity-ish
    // order), intentionally different from local exact-match ranking.
    const ordered = ['tm4', 'tm1', 'tm2', 'tm3'].map((id) => FIXTURE.find((t) => t.id === id)!)
    list = ordered.filter((t) => t.name.toLowerCase().includes(q))
  } else {
    list = POPULARITY_ORDER.map((id) => FIXTURE.find((t) => t.id === id)!)
  }
  return {
    data: {
      popularTitles: {
        edges: list.map((t) => ({
          node: {
            ...toUpstreamNode(t).node,
            offers: toUpstreamNode(t).node.offers.filter((o: any) => o.country === country),
          },
        })),
      },
    },
  }
}

function oracleAvailability(t: FixtureTitle, country: string): Availability {
  const pick = (kind: 'stream' | 'rent' | 'buy') =>
    (t.offers[country] ?? [])
      .filter((o) => o.kind === kind)
      .map((o) => ({ providerName: o.provider, url: sanitizeProviderUrl(o.url) }))
  return { stream: pick('stream'), rent: pick('rent'), buy: pick('buy') }
}

function oracleSearch(query: string, country: string) {
  const q = query.toLowerCase().trim()
  return FIXTURE.filter((t) => q && t.name.toLowerCase().includes(q))
    .map((t) => ({ id: t.id, name: t.name, availability: oracleAvailability(t, country) }))
    .sort((a, b) => (a.name.toLowerCase() === q ? -1 : 0) - (b.name.toLowerCase() === q ? -1 : 0))
}

async function apiCall(url: string, fetchImpl: any) {
  __resetRateLimitForTests()
  const original = globalThis.fetch
  globalThis.fetch = fetchImpl
  try {
    const res = makeRes()
    await handler(makeReq(url, { headers: { 'x-real-ip': '192.0.2.10' } }) as any, res as any)
    return res
  } finally {
    globalThis.fetch = original
  }
}

function titleFromLive(r: ReturnType<typeof parseLivePayload>[number], country: string): Title {
  return {
    id: r.id,
    mediaType: r.type,
    name: r.name,
    year: r.year,
    overview: r.overview,
    posterUrl: r.posterUrl,
    rating: r.rating,
    offers: { [country]: r.offers.map((o) => ({ providerName: o.provider, kind: o.kind, url: o.url })) },
  }
}

// Documented catalog contract divergence: the snapshot stores deep-link URLs
// for stream offers; rent/buy entries carry provider + kind only and the UI
// falls back to the service homeUrl. Compare those with url omitted.
function catalogComparable(avail: Availability, oracle: Availability) {
  expect(avail.stream).toEqual(oracle.stream)
  for (const kind of ['rent', 'buy'] as const) {
    expect(avail[kind].map((p) => p.providerName)).toEqual(oracle[kind].map((p) => p.providerName))
    expect(avail[kind].every((p) => p.url === null)).toBe(true)
  }
}

function catalogTitles() {
  const raw = validateCatalogRaw({
    generatedAt: '2026-01-01T00:00:00.000Z',
    countries: [...L],
    providers: PROVIDER_ORDER.map((name) => ({ id: String(PROVIDER_IDS[name]), name, short: name })),
    titles: POPULARITY_ORDER.map((id) => {
      const t = FIXTURE.find((x) => x.id === id)!
      const o: Record<string, any[]> = {}
      for (const country of L) {
        const list = (t.offers[country] ?? []).map((offer) => [
          PROVIDER_ORDER.indexOf(offer.provider),
          offer.kind === 'stream' ? 's' : offer.kind === 'rent' ? 'r' : 'b',
          ...(offer.kind === 'stream' ? [offer.url] : []),
        ])
        if (list.length) o[country] = list
      }
      return { id: t.id, t: t.name, y: t.year, k: 'movie', r: t.rating, p: t.poster, d: t.overview, o }
    }),
  })
  return titlesFromCatalog(raw)
}

function liveFetchFixture() {
  return async (_url: string, init: any) => {
    const body = JSON.parse(String(init.body))
    const query = String(body.query)
    const country = /country:\s*([A-Z]{2})/.exec(query)?.[1] ?? 'LB'
    return new Response(JSON.stringify(upstreamFor(query, body.variables, country)), { status: 200, headers: { 'content-type': 'application/json' } })
  }
}

describe('Round 2/3 differential: oracle vs live proxy vs catalog vs trending wall', () => {
  beforeEach(() => {
    __resetRateLimitForTests()
    vi.spyOn(console, 'error').mockImplementation(() => {})
  })
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('all shared titles/countries agree on offers across all four implementations (zero unexplained divergences)', async () => {
    const catalog = catalogTitles()
    const fetchImpl = liveFetchFixture()
    let comparisons = 0
    for (const country of COUNTRY) {
      for (const query of ['interstellar', 'inception', 'matrix', 'zzzz']) {
        const oracle = oracleSearch(query, country)
        // live proxy search
        const liveRes = await apiCall(`/api/search?q=${encodeURIComponent(query)}&country=${country}`, fetchImpl)
        expect(liveRes.statusCode).toBe(200)
        const live = parseLivePayload(liveRes.body).map((r) => titleFromLive(r, country))
        // catalog search
        const cat = searchCatalog(catalog, query)
        const liveById = new Map(live.map((t) => [t.id, t]))
        const catById = new Map(cat.map((t) => [t.id, t]))
        const oracleIds = oracle.map((o) => o.id).sort()

        if (country === 'IN') {
          // Documented divergence: catalog snapshot only carries 12 countries,
          // so matching titles still appear but IN availability is empty,
          // while live/oracle carry real IN offers.
          expect([...catById.keys()].sort()).toEqual(oracleIds)
          for (const o of oracle) {
            const l = liveById.get(o.id)!
            expect(availabilityFor(l, country), `${query}/${country}/${o.id}`).toEqual(o.availability)
            expect(availabilityFor(catById.get(o.id)!, country), `catalog IN ${query}/${o.id}`).toEqual({ stream: [], rent: [], buy: [] })
            comparisons++
          }
          continue
        }

        expect([...liveById.keys()].sort(), `live ids ${query}/${country}`).toEqual(oracleIds)
        expect([...catById.keys()].sort(), `catalog ids ${query}/${country}`).toEqual(oracleIds)
        for (const o of oracle) {
          expect(availabilityFor(liveById.get(o.id)!, country), `live offers ${query}/${country}/${o.id}`).toEqual(o.availability)
          catalogComparable(availabilityFor(catById.get(o.id)!, country), o.availability)
          // posters agree after canonical sanitization
          expect(liveById.get(o.id)!.posterUrl).toBe(catById.get(o.id)!.posterUrl)
          expect(sanitizePosterUrl(catById.get(o.id)!.posterUrl!)).toBe(catById.get(o.id)!.posterUrl)
          comparisons++
        }
      }
    }
    expect(comparisons).toBeGreaterThanOrEqual(12)
  })

  it('intentional ranking divergence: live search keeps upstream order while catalog/oracle put exact match first; sets agree', async () => {
    const catalog = catalogTitles()
    const liveRes = await apiCall('/api/search?q=interstellar&country=LB', liveFetchFixture())
    const liveNames = parseLivePayload(liveRes.body).map((r) => r.name)
    const catNames = searchCatalog(catalog, 'interstellar').map((t) => t.name)
    const oracleNames = oracleSearch('interstellar', 'LB').map((o) => o.name)
    expect(catNames).toEqual(oracleNames)
    expect(catNames).toEqual(['Interstellar', 'Interstellar: The Science'])
    expect(liveNames).toEqual(['Interstellar: The Science', 'Interstellar'])
    expect([...liveNames].sort()).toEqual([...catNames].sort())
  })

  it('trending wall (live popular and catalog snapshot order) matches the oracle popularity order and offers', async () => {
    const catalog = catalogTitles()
    const liveRes = await apiCall('/api/search?popular=1&country=LB', liveFetchFixture())
    const livePopular = parseLivePayload(liveRes.body).map((r) => titleFromLive(r, 'LB'))
    const oracleIds = ['tm2', 'tm1', 'tm3', 'tm4']
    expect(livePopular.map((t) => t.id)).toEqual(oracleIds)
    expect(catalog.slice(0, 48).map((t) => t.id)).toEqual(oracleIds)
    for (const t of livePopular) {
      const fixture = FIXTURE.find((f) => f.id === t.id)!
      const oracle = oracleAvailability(fixture, 'LB')
      expect(availabilityFor(t, 'LB')).toEqual(oracle)
      catalogComparable(availabilityFor(catalog.find((c) => c.id === t.id)!, 'LB'), oracle)
    }
  })

  it('documents the intentional catalog rent/buy fallback divergence (no deep-link URL in snapshot)', () => {
    const catalog = catalogTitles()
    const matrix = catalog.find((t) => t.id === 'tm3')!
    const avail = availabilityFor(matrix, 'LB')
    const oracle = oracleAvailability(FIXTURE.find((t) => t.id === 'tm3')!, 'LB')
    expect(oracle.rent[0].url).toMatch(/^https:\/\/tv\.apple\.com\//)
    expect(avail.rent[0]).toEqual({ providerName: 'Apple TV', url: null })
    expect(avail.rent.map((p) => p.providerName)).toEqual(oracle.rent.map((p) => p.providerName))
  })
})
