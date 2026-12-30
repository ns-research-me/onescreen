/**
 * OneScreen live search — Vercel serverless function.
 *
 * A fixed-target proxy in front of JustWatch's public GraphQL API. The
 * browser calls /api/search on the same origin (or from an explicitly
 * allowed origin) and this function calls JustWatch server-side.
 *
 * Usage:
 *   GET /api/search?q=Interstellar&country=LB   -> live title search
 *   GET /api/search?popular=1&country=LB        -> live trending titles
 *   GET /api/search?suggest=1&q=inter&country=LB -> autocomplete suggestions
 *
 * Every input is validated (fail closed), every upstream field is normalized
 * through shared/security.js, and failures return a generic error with a
 * request id — never upstream internals.
 */
import { randomUUID } from 'node:crypto'
import {
  MAX_ID_LENGTH,
  MAX_OVERVIEW_LENGTH,
  MAX_PROVIDER_LENGTH,
  MAX_QUERY_LENGTH,
  MAX_TITLE_LENGTH,
  MAX_UPSTREAM_RESPONSE_BYTES,
  readJsonLimited,
  sanitizeCountryCode,
  sanitizeId,
  sanitizePosterUrl,
  sanitizeProviderUrl,
  sanitizeQuery,
  sanitizeRating,
  sanitizeText,
  sanitizeYear,
} from '../shared/security.js'
import { createRateLimiter } from './_rate-limit.js'

// Countries the UI offers. Anything else is rejected before it can be
// interpolated into the GraphQL query.
const COUNTRIES = new Set([
  'AD', 'AE', 'AG', 'AL', 'AO', 'AR', 'AT', 'AU', 'AZ', 'BA',
  'BB', 'BE', 'BF', 'BG', 'BH', 'BM', 'BO', 'BR', 'BS', 'BY',
  'BZ', 'CA', 'CD', 'CH', 'CI', 'CL', 'CM', 'CO', 'CR', 'CU',
  'CV', 'CY', 'CZ', 'DE', 'DK', 'DO', 'DZ', 'EC', 'EE', 'EG',
  'ES', 'FI', 'FJ', 'FR', 'GB', 'GF', 'GG', 'GH', 'GI', 'GQ',
  'GR', 'GT', 'GY', 'HK', 'HN', 'HR', 'HU', 'ID', 'IE', 'IL',
  'IN', 'IQ', 'IS', 'IT', 'JM', 'JO', 'JP', 'KE', 'KR', 'KW',
  'LB', 'LC', 'LI', 'LT', 'LU', 'LV', 'LY', 'MA', 'MC', 'MD',
  'ME', 'MG', 'MK', 'ML', 'MT', 'MU', 'MW', 'MX', 'MY', 'MZ',
  'NE', 'NG', 'NI', 'NL', 'NO', 'NZ', 'OM', 'PA', 'PE', 'PF',
  'PG', 'PH', 'PK', 'PL', 'PS', 'PT', 'PY', 'QA', 'RO', 'RS',
  'RU', 'SA', 'SC', 'SE', 'SG', 'SI', 'SK', 'SM', 'SN', 'SV',
  'TC', 'TD', 'TH', 'TN', 'TR', 'TT', 'TW', 'TZ', 'UA', 'UG',
  'US', 'UY', 'VA', 'VE', 'XK', 'YE', 'ZA', 'ZM', 'ZW',
])

const JUSTWATCH_URL = 'https://apis.justwatch.com/graphql'
const MAX_QUERY_LENGTH_HTTP = MAX_QUERY_LENGTH
const SEARCH_LIMIT = 30
const POPULAR_LIMIT = 48
const SUGGEST_LIMIT = 8
const MAX_EDGES_INSPECTED = 100
const MAX_RAW_OFFERS = 80
const MAX_QUERY_PARAM_KEYS = 16

const DEFAULT_ALLOWED_ORIGINS = ['https://ns-research-me.github.io']
const ALLOWED_PARAMS = new Set(['q', 'country', 'popular', 'suggest'])

const MONETIZATION_KIND = {
  FLATRATE: 'stream',
  FREE: 'stream',
  ADS: 'stream',
  RENT: 'rent',
  BUY: 'buy',
}

// In-memory, per-instance limiter. Configurable for tests/ops via env.
const RATE_LIMIT_MAX = Number.parseInt(process.env.RATE_LIMIT_MAX ?? '', 10) || 60
const RATE_LIMIT_WINDOW_MS = Number.parseInt(process.env.RATE_LIMIT_WINDOW_MS ?? '', 10) || 60_000
const rateLimiter = createRateLimiter({
  limit: RATE_LIMIT_MAX,
  windowMs: RATE_LIMIT_WINDOW_MS,
  maxKeys: 5000,
})

/** Test-only hook; not reachable over HTTP. */
export function __resetRateLimitForTests() {
  rateLimiter.reset()
}

function upstreamError(code) {
  const err = new Error(code)
  err.code = code
  err.isUpstream = true
  return err
}

function getTimeoutMs() {
  const parsed = Number.parseInt(process.env.JUSTWATCH_TIMEOUT_MS ?? '', 10)
  if (Number.isFinite(parsed) && parsed >= 10 && parsed <= 15_000) return parsed
  return 8000
}

function fields(country) {
  // `country` is validated against COUNTRIES before this is ever called.
  return `
    id objectType
    content(country: ${country}, language: en) {
      title originalReleaseYear shortDescription posterUrl
      scoring { imdbScore tmdbScore }
    }
    offers(country: ${country}, platform: WEB) {
      monetizationType standardWebURL
      package { packageId clearName shortName }
    }`
}

async function justWatch(query, variables = {}) {
  let res
  try {
    res = await fetch(JUSTWATCH_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': 'Mozilla/5.0' },
      body: JSON.stringify({ query, variables }),
      signal: AbortSignal.timeout(getTimeoutMs()),
    })
  } catch (err) {
    if (err?.name === 'TimeoutError' || err?.name === 'AbortError') throw upstreamError('timeout')
    throw upstreamError('network')
  }

  if (!res.ok) {
    try {
      // Fire-and-forget: an unconsumed/teed body cancellation may not settle
      // promptly, and we must never hang the handler on error cleanup.
      void res.body?.cancel?.()
    } catch {
      /* ignore cancellation errors */
    }
    throw upstreamError(`status_${res.status}`)
  }

  let json
  try {
    json = await readJsonLimited(res, MAX_UPSTREAM_RESPONSE_BYTES)
  } catch (err) {
    throw upstreamError(err?.code === 'response_too_large' ? 'too_large' : 'invalid_json')
  }
  if (!json || typeof json !== 'object' || Array.isArray(json)) throw upstreamError('bad_shape')
  if (json.errors) throw upstreamError('graphql_error')
  if (!json.data || typeof json.data !== 'object' || Array.isArray(json.data)) {
    throw upstreamError('bad_shape')
  }
  return json.data
}

function normalizeOffers(rawOffers) {
  const offers = []
  const seen = new Set()
  const counts = { stream: 0, rent: 0, buy: 0 }
  const caps = { stream: 8, rent: 5, buy: 5 }
  if (!Array.isArray(rawOffers)) return offers

  for (const o of rawOffers.slice(0, MAX_RAW_OFFERS)) {
    if (!o || typeof o !== 'object' || Array.isArray(o)) continue
    const kind = MONETIZATION_KIND[o.monetizationType]
    if (!kind || !o.package || typeof o.package !== 'object' || Array.isArray(o.package)) continue
    const provider = sanitizeText(o.package.clearName, MAX_PROVIDER_LENGTH)
    if (!provider) continue
    // Skip physical media and channel add-ons; they aren't the service itself.
    if (/dvd|blu-ray|amazon channel|apple tv channel|roku premium channel/i.test(provider)) continue
    const rawPackageId =
      typeof o.package.packageId === 'string' || typeof o.package.packageId === 'number'
        ? String(o.package.packageId).slice(0, MAX_ID_LENGTH)
        : ''
    if (!rawPackageId) continue
    const key = `${rawPackageId}:${kind}`
    if (seen.has(key) || counts[kind] >= caps[kind]) continue
    seen.add(key)
    counts[kind]++
    offers.push({
      provider,
      kind,
      monetization: o.monetizationType,
      url: sanitizeProviderUrl(o.standardWebURL),
    })
  }
  return offers
}

function normalizeNode(node) {
  if (!node || typeof node !== 'object' || Array.isArray(node)) return null
  const c = node.content
  if (!c || typeof c !== 'object' || Array.isArray(c)) return null
  const name = sanitizeText(c.title, MAX_TITLE_LENGTH)
  if (!name) return null
  const id = sanitizeId(node.id)
  if (!id) return null
  const scoring = c.scoring && typeof c.scoring === 'object' && !Array.isArray(c.scoring) ? c.scoring : null
  const rating = sanitizeRating(scoring?.imdbScore ?? scoring?.tmdbScore)
  return {
    id,
    name,
    year: sanitizeYear(c.originalReleaseYear),
    type: node.objectType === 'SHOW' ? 'tv' : 'movie',
    posterUrl: sanitizePosterUrl(c.posterUrl),
    rating,
    overview: sanitizeText(c.shortDescription, MAX_OVERVIEW_LENGTH),
    offers: normalizeOffers(node.offers),
  }
}

function requireCountry(country) {
  const safe = sanitizeCountryCode(country, COUNTRIES)
  if (!safe) throw new Error('Unsupported country')
  return safe
}

function edgesOf(data, limit) {
  const edges = data?.popularTitles?.edges
  if (!Array.isArray(edges)) throw upstreamError('bad_shape')
  return edges.slice(0, Math.min(limit, MAX_EDGES_INSPECTED))
}

export async function searchTitles(q, country) {
  const safeCountry = requireCountry(country)
  const safeQ = sanitizeQuery(q)
  if (!safeQ) throw new Error('Invalid query')
  const data = await justWatch(
    `query($q: String) {
      popularTitles(country: ${safeCountry}, first: ${SEARCH_LIMIT}, filter: { searchQuery: $q }) {
        edges { node { ${fields(safeCountry)} } }
      }
    }`,
    { q: safeQ },
  )
  return edgesOf(data, SEARCH_LIMIT)
    .map((e) => normalizeNode(e?.node))
    .filter(Boolean)
}

/**
 * Lightweight autocomplete suggestions: title/year/type/poster/rating only,
 * no offers — small and fast enough to call as the user types.
 */
export async function suggestTitles(q, country) {
  const safeCountry = requireCountry(country)
  const safeQ = sanitizeQuery(q)
  if (!safeQ) throw new Error('Invalid query')
  const data = await justWatch(
    `query($q: String) {
      popularTitles(country: ${safeCountry}, first: ${SUGGEST_LIMIT}, filter: { searchQuery: $q }) {
        edges { node {
          id objectType
          content(country: ${safeCountry}, language: en) {
            title originalReleaseYear posterUrl
            scoring { imdbScore tmdbScore }
          }
        } }
      }
    }`,
    { q: safeQ },
  )
  return edgesOf(data, SUGGEST_LIMIT)
    .map((e) => {
      const n = e?.node
      if (!n || typeof n !== 'object' || Array.isArray(n)) return null
      const c = n.content
      if (!c || typeof c !== 'object' || Array.isArray(c)) return null
      const name = sanitizeText(c.title, MAX_TITLE_LENGTH)
      const id = sanitizeId(n.id)
      if (!name || !id) return null
      const scoring = c.scoring && typeof c.scoring === 'object' && !Array.isArray(c.scoring) ? c.scoring : null
      const rating = sanitizeRating(scoring?.imdbScore ?? scoring?.tmdbScore)
      return {
        id,
        name,
        year: sanitizeYear(c.originalReleaseYear),
        type: n.objectType === 'SHOW' ? 'tv' : 'movie',
        posterUrl: sanitizePosterUrl(c.posterUrl),
        rating,
      }
    })
    .filter(Boolean)
}

export async function popularTitles(country) {
  const safeCountry = requireCountry(country)
  const data = await justWatch(
    `query {
      popularTitles(country: ${safeCountry}, first: ${POPULAR_LIMIT}) {
        edges { node { ${fields(safeCountry)} } }
      }
    }`,
  )
  return edgesOf(data, POPULAR_LIMIT)
    .map((e) => normalizeNode(e?.node))
    .filter(Boolean)
}

function parseAllowedOriginEnv() {
  const origins = new Set(DEFAULT_ALLOWED_ORIGINS)
  const raw = process.env.ALLOWED_ORIGINS
  if (typeof raw !== 'string') return origins
  for (const part of raw.split(',').slice(0, 32)) {
    const candidate = part.trim()
    if (!candidate || candidate.length > 200) continue
    try {
      const parsed = new URL(candidate)
      if (parsed.protocol === 'https:' && parsed.origin === candidate) origins.add(candidate)
    } catch {
      /* ignore malformed configuration entries */
    }
  }
  return origins
}

function evaluateOrigin(req) {
  const raw = req.headers?.origin
  if (raw === undefined || raw === null) return { present: false, allowed: true, origin: null }
  if (typeof raw !== 'string' || raw.length > 256) return { present: true, allowed: false, origin: null }
  let parsed
  try {
    parsed = new URL(raw)
  } catch {
    return { present: true, allowed: false, origin: null }
  }
  // Require an exact serialized origin: scheme://host[:port], nothing else.
  if (parsed.origin !== raw || parsed.protocol !== 'https:') {
    return { present: true, allowed: false, origin: null }
  }
  const hostHeader = req.headers?.host
  const host = typeof hostHeader === 'string' ? hostHeader.trim().toLowerCase() : ''
  if (host && parsed.host === host) return { present: true, allowed: true, origin: raw }
  if (parseAllowedOriginEnv().has(raw)) return { present: true, allowed: true, origin: raw }
  return { present: true, allowed: false, origin: null }
}

function getClientKey(req) {
  const headers = req.headers ?? {}
  const realIp = typeof headers['x-real-ip'] === 'string' ? headers['x-real-ip'].trim() : ''
  const xff = typeof headers['x-forwarded-for'] === 'string' ? headers['x-forwarded-for'].split(',')[0].trim() : ''
  const candidate = realIp || xff
  return /^[0-9a-fA-F:.]{2,64}$/.test(candidate) ? candidate : 'unknown'
}

function baseHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff')
  res.setHeader('Referrer-Policy', 'no-referrer')
  res.setHeader('X-Frame-Options', 'DENY')
  res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'")
  res.setHeader('Vary', 'Origin')
}

function sendJson(res, status, payload, extraHeaders = {}) {
  for (const [key, value] of Object.entries(extraHeaders)) res.setHeader(key, value)
  if (!Object.keys(extraHeaders).some((k) => k.toLowerCase() === 'cache-control')) {
    res.setHeader('Cache-Control', 'no-store')
  }
  res.status(status).json(payload)
}

export default async function handler(req, res) {
  baseHeaders(res)
  const method = typeof req.method === 'string' ? req.method.toUpperCase() : ''
  const origin = evaluateOrigin(req)
  const requestId = randomUUID()

  if (!origin.allowed) {
    return sendJson(res, 403, { error: 'Origin not allowed', requestId })
  }
  if (origin.present) {
    res.setHeader('Access-Control-Allow-Origin', origin.origin)
  }
  if (method === 'OPTIONS') {
    if (origin.present) {
      res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS')
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type')
      res.setHeader('Access-Control-Max-Age', '600')
    }
    res.setHeader('Cache-Control', 'no-store')
    res.status(204).end()
    return
  }
  if (method !== 'GET') {
    res.setHeader('Allow', 'GET, OPTIONS')
    return sendJson(res, 405, { error: 'Method not allowed', requestId })
  }

  let url
  try {
    url = new URL(req.url ?? '', 'https://local.invalid')
  } catch {
    return sendJson(res, 400, { error: 'Invalid request URL', requestId })
  }
  const keys = [...url.searchParams.keys()]
  if (keys.length > MAX_QUERY_PARAM_KEYS || keys.some((k) => !ALLOWED_PARAMS.has(k))) {
    return sendJson(res, 400, { error: 'Unsupported query parameter', requestId })
  }
  for (const key of keys) {
    if (url.searchParams.getAll(key).length > 1) {
      return sendJson(res, 400, { error: 'Duplicate query parameter', requestId })
    }
  }

  for (const flag of ['popular', 'suggest']) {
    const value = url.searchParams.get(flag)
    if (value !== null && value !== '0' && value !== '1') {
      return sendJson(res, 400, { error: `Invalid ${flag} flag`, requestId })
    }
  }
  const popular = url.searchParams.get('popular') === '1'
  const suggest = url.searchParams.get('suggest') === '1'
  if (popular && suggest) {
    return sendJson(res, 400, { error: 'Use either popular=1 or suggest=1, not both', requestId })
  }
  if (popular && url.searchParams.has('q')) {
    return sendJson(res, 400, { error: 'q is not allowed with popular=1', requestId })
  }

  const country = sanitizeCountryCode(url.searchParams.get('country') ?? 'LB', COUNTRIES)
  if (!country) {
    return sendJson(res, 400, { error: 'Unsupported country', requestId })
  }

  let q = null
  if (!popular) {
    const rawQ = url.searchParams.get('q')
    if (rawQ === null || rawQ.trim() === '') {
      return sendJson(res, 400, { error: 'Missing q (or pass popular=1)', requestId })
    }
    q = sanitizeQuery(rawQ)
    if (!q) {
      return sendJson(res, 400, { error: `q must be 1-${MAX_QUERY_LENGTH_HTTP} printable characters`, requestId })
    }
  }

  const limit = rateLimiter.check(getClientKey(req))
  res.setHeader('X-RateLimit-Limit', String(RATE_LIMIT_MAX))
  res.setHeader('X-RateLimit-Remaining', String(limit.remaining))
  if (!limit.allowed) {
    return sendJson(
      res,
      429,
      { error: 'Too many requests', requestId },
      { 'Retry-After': String(limit.retryAfterSec) },
    )
  }

  try {
    const results = popular
      ? await popularTitles(country)
      : suggest
        ? await suggestTitles(q, country)
        : await searchTitles(q, country)
    return sendJson(
      res,
      200,
      {
        source: 'justwatch-live',
        country,
        query: popular ? null : q,
        popular,
        suggest,
        results,
      },
      { 'Cache-Control': 'public, s-maxage=3600, stale-while-revalidate=86400' },
    )
  } catch (err) {
    const code = err?.isUpstream && typeof err.code === 'string' ? err.code : 'internal'
    // Server-side only: never return upstream messages, headers or bodies.
    console.error(JSON.stringify({ event: 'onescreen_upstream_error', requestId, code }))
    if (code === 'timeout') {
      return sendJson(res, 504, { error: 'Live search upstream timed out', requestId })
    }
    return sendJson(res, 502, { error: 'Live search upstream failed', requestId })
  }
}
