import type { Title } from './types'
import {
  MAX_API_RESPONSE_BYTES,
  MAX_OVERVIEW_LENGTH,
  MAX_PROVIDER_LENGTH,
  MAX_TITLE_LENGTH,
  isPlainObject,
  readJsonLimited,
  resolveApiBase,
  sanitizeId,
  sanitizePosterUrl,
  sanitizeProviderUrl,
  sanitizeRating,
  sanitizeText,
  sanitizeYear,
  clampQueryInput,
} from '../shared/security.js'
import { isSupportedCountry } from './countries'

/**
 * Live search via the /api/search serverless function (api/search.js), which
 * proxies JustWatch server-side because JustWatch blocks browser calls.
 *
 * On the Vercel deployment /api/search exists on the same origin, so search
 * is truly live: any title, queried in real time. On GitHub Pages there is
 * no /api, these calls fail, and the app falls back to the baked-in catalog
 * (and says so in the UI). VITE_API_BASE is public build configuration and is
 * validated: only HTTPS origins (or localhost in dev) are accepted.
 */

const RAW_API_BASE = import.meta.env.VITE_API_BASE as string | undefined
const API_BASE = resolveApiBase(RAW_API_BASE, { isDev: import.meta.env.DEV })

const MAX_LIVE_RESULTS = 60
const MAX_SUGGESTIONS = 8
const MAX_OFFERS = 24

interface LiveOffer {
  provider: string
  kind: 'stream' | 'rent' | 'buy'
  url: string | null
}

export interface LiveResult {
  id: string
  name: string
  year: string
  type: 'movie' | 'tv'
  posterUrl: string | null
  rating: number | null
  overview: string
  offers: LiveOffer[]
}

export interface Suggestion {
  id: string
  name: string
  year: string
  type: 'movie' | 'tv'
  posterUrl: string | null
  rating: number | null
}

function parseLiveOffer(input: unknown): LiveOffer | null {
  if (!isPlainObject(input)) return null
  const provider = sanitizeText(input.provider, MAX_PROVIDER_LENGTH)
  if (!provider) return null
  const kind = input.kind === 'stream' || input.kind === 'rent' || input.kind === 'buy' ? input.kind : null
  if (!kind) return null
  return { provider, kind, url: sanitizeProviderUrl(input.url) }
}

function parseLiveResult(input: unknown): LiveResult | null {
  if (!isPlainObject(input)) return null
  const id = sanitizeId(input.id)
  const name = sanitizeText(input.name, MAX_TITLE_LENGTH)
  if (!id || !name) return null
  const offers: LiveOffer[] = []
  if (Array.isArray(input.offers)) {
    for (const raw of input.offers.slice(0, MAX_OFFERS)) {
      const offer = parseLiveOffer(raw)
      if (offer) offers.push(offer)
    }
  }
  return {
    id,
    name,
    year: sanitizeYear(input.year),
    type: input.type === 'tv' ? 'tv' : 'movie',
    posterUrl: sanitizePosterUrl(input.posterUrl),
    rating: sanitizeRating(input.rating),
    overview: sanitizeText(input.overview, MAX_OVERVIEW_LENGTH),
    offers,
  }
}

export function parseLivePayload(payload: unknown): LiveResult[] {
  if (!isPlainObject(payload) || payload.source !== 'justwatch-live' || !Array.isArray(payload.results)) {
    throw new Error('Unexpected live search response')
  }
  const out: LiveResult[] = []
  for (const raw of payload.results.slice(0, MAX_LIVE_RESULTS)) {
    const parsed = parseLiveResult(raw)
    if (parsed) out.push(parsed)
  }
  return out
}

function parseSuggestion(input: unknown): Suggestion | null {
  if (!isPlainObject(input)) return null
  const id = sanitizeId(input.id)
  const name = sanitizeText(input.name, MAX_TITLE_LENGTH)
  if (!id || !name) return null
  return {
    id,
    name,
    year: sanitizeYear(input.year),
    type: input.type === 'tv' ? 'tv' : 'movie',
    posterUrl: sanitizePosterUrl(input.posterUrl),
    rating: sanitizeRating(input.rating),
  }
}

export function parseSuggestPayload(payload: unknown, query: string): Suggestion[] {
  if (!isPlainObject(payload) || payload.source !== 'justwatch-live' || !Array.isArray(payload.results)) {
    throw new Error('Unexpected suggest response')
  }
  const out: Suggestion[] = []
  for (const raw of payload.results.slice(0, 32)) {
    const parsed = parseSuggestion(raw)
    if (parsed) out.push(parsed)
  }
  return rankSuggestions(out, query).slice(0, MAX_SUGGESTIONS)
}

async function fetchLiveJson(params: Record<string, string>, timeoutMs: number): Promise<unknown> {
  const qs = new URLSearchParams(params)
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const res = await fetch(`${API_BASE}/api/search?${qs}`, { signal: controller.signal })
    if (!res.ok) throw new Error(`Live search responded ${res.status}`)
    return await readJsonLimited(res, MAX_API_RESPONSE_BYTES)
  } finally {
    clearTimeout(timeout)
  }
}

function safeCountry(country: string): string {
  return isSupportedCountry(country) ? country : 'LB'
}

function toTitle(r: LiveResult, country: string): Title {
  return {
    id: r.id,
    mediaType: r.type,
    name: r.name,
    year: r.year,
    overview: r.overview,
    posterUrl: r.posterUrl,
    rating: r.rating,
    offers: {
      [country]: r.offers.map((o) => ({
        providerName: o.provider,
        kind: o.kind,
        url: o.url,
      })),
    },
  }
}

function cleanQuery(query: string): string {
  return clampQueryInput(query).trim()
}

export async function liveSearch(query: string, country: string): Promise<Title[]> {
  const q = cleanQuery(query)
  if (!q) return []
  const safe = safeCountry(country)
  const payload = await fetchLiveJson({ q, country: safe }, 12_000)
  return parseLivePayload(payload).map((r) => toTitle(r, safe))
}

export async function livePopular(country: string): Promise<Title[]> {
  const safe = safeCountry(country)
  const payload = await fetchLiveJson({ popular: '1', country: safe }, 12_000)
  return parseLivePayload(payload).map((r) => toTitle(r, safe))
}

const norm = (s: string) =>
  s.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').trim()

/** Re-rank suggestions so exact/prefix matches beat merely-popular ones. */
export function rankSuggestions(list: Suggestion[], query: string): Suggestion[] {
  const q = norm(clampQueryInput(query))
  const score = (s: Suggestion) => {
    const name = norm(s.name)
    let base = 0
    if (name === q) base = 100
    else if (name.startsWith(q)) base = 80
    else if (name.split(' ').some((w) => w.startsWith(q))) base = 60
    else if (name.includes(q)) base = 40
    return base + (s.rating ?? 0)
  }
  return [...list].sort((a, b) => score(b) - score(a))
}

/** Live autocomplete suggestions (lightweight: no offers). */
export async function liveSuggest(query: string, country: string): Promise<Suggestion[]> {
  const q = cleanQuery(query)
  if (q.length < 2) return []
  const safe = safeCountry(country)
  const payload = await fetchLiveJson({ suggest: '1', q, country: safe }, 8000)
  return parseSuggestPayload(payload, q)
}
