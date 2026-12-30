// Schema + limits for the baked catalog snapshot (public/catalog/catalog.bin
// and manifest.json) and its compiled hash pin. Shared by the catalog loader,
// the build/verify scripts and the security tests.
import {
  MAX_ID_LENGTH,
  MAX_OVERVIEW_LENGTH,
  MAX_PROVIDER_LENGTH,
  MAX_TITLE_LENGTH,
  MAX_URL_LENGTH,
  isAllowedProviderHost,
  isPlainObject,
  sanitizeId,
  sanitizePosterUrl,
  sanitizeRating,
  sanitizeText,
} from './security.js'

export const CATALOG_VERSION = 1
export const CATALOG_FILE = 'catalog.bin'
export const CATALOG_COUNTRIES = ['LB', 'US', 'GB', 'AE', 'SA', 'EG', 'QA', 'KW', 'FR', 'DE', 'CA', 'AU']
export const MAX_CATALOG_PROVIDERS = 500
export const MAX_CATALOG_TITLES = 5000
export const MAX_CATALOG_OFFERS_PER_TITLE = 12
export const MAX_CATALOG_COUNTRIES_PER_TITLE = 20
export const MAX_CATALOG_GZIP_BYTES = 2_000_000
export const MAX_CATALOG_JSON_BYTES = 8_000_000
export const MAX_CATALOG_MANIFEST_BYTES = 4096

const COUNTRY_SET = new Set(CATALOG_COUNTRIES)
const KIND_MAP = { s: 'stream', r: 'rent', b: 'buy' }

export class CatalogSchemaError extends Error {
  constructor(message) {
    super(message)
    this.name = 'CatalogSchemaError'
    this.code = 'catalog_schema'
  }
}

function fail(message) {
  throw new CatalogSchemaError(message)
}

// Hot-path strict URL check for the integrity-pinned snapshot: the URL must
// already be canonical https on an allowlisted host, with no credentials,
// non-default port, controls, whitespace or backslashes. This avoids a full
// URL/searchParams parse for all ~30k offers on every page load while keeping
// the same fail-closed policy (snapshot output is passed through
// sanitizeProviderUrl at build time; tests cover bypass variants).
const SNAPSHOT_OFFER_URL = /^https:\/\/([a-z0-9.-]+)(?::443)?(?:[/?#]|$)/
const SNAPSHOT_URL_BAD_CHARS = /[\u0000-\u0020\u007f-\u009f\\]/

function validateSnapshotOfferUrl(raw) {
  if (typeof raw !== 'string' || raw.length > MAX_URL_LENGTH) return null
  if (SNAPSHOT_URL_BAD_CHARS.test(raw)) return null
  const match = SNAPSHOT_OFFER_URL.exec(raw)
  if (!match) return null
  if (!isAllowedProviderHost(match[1])) return null
  return raw
}

export function validateCatalogManifest(raw) {
  if (!isPlainObject(raw)) fail('manifest must be an object')
  if (raw.version !== CATALOG_VERSION) fail('unsupported catalog version')
  if (raw.file !== CATALOG_FILE) fail('unexpected catalog file')
  if (typeof raw.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(raw.sha256)) fail('invalid manifest sha256')
  if (!Number.isInteger(raw.bytes) || raw.bytes <= 0 || raw.bytes > MAX_CATALOG_GZIP_BYTES) fail('invalid manifest bytes')
  if (!Number.isInteger(raw.titles) || raw.titles <= 0 || raw.titles > MAX_CATALOG_TITLES) fail('invalid manifest titles')
  if (!Number.isInteger(raw.providers) || raw.providers < 0 || raw.providers > MAX_CATALOG_PROVIDERS) {
    fail('invalid manifest providers')
  }
  const generatedAt = sanitizeText(raw.generatedAt, 64)
  if (!generatedAt) fail('invalid manifest generatedAt')
  return {
    version: raw.version,
    file: raw.file,
    sha256: raw.sha256,
    bytes: raw.bytes,
    titles: raw.titles,
    providers: raw.providers,
    generatedAt,
  }
}

/**
 * Strictly validate and rebuild a raw catalog. Any bad entry throws
 * (fail closed) — the snapshot is integrity-pinned and rebuilt by script, so
 * corruption or tampering must surface as an error, never as partial data.
 */
export function validateCatalogRaw(raw) {
  if (!isPlainObject(raw)) fail('catalog root must be an object')
  const generatedAt = sanitizeText(raw.generatedAt, 64)
  if (!generatedAt) fail('invalid generatedAt')

  if (!Array.isArray(raw.countries) || raw.countries.length === 0 || raw.countries.length > 200) {
    fail('invalid countries')
  }
  const countries = []
  const countrySeen = new Set()
  for (const c of raw.countries) {
    if (typeof c !== 'string' || !COUNTRY_SET.has(c) || countrySeen.has(c)) fail('invalid country entry')
    countrySeen.add(c)
    countries.push(c)
  }

  if (!Array.isArray(raw.providers) || raw.providers.length > MAX_CATALOG_PROVIDERS) fail('invalid providers')
  const providers = []
  for (const p of raw.providers) {
    if (!isPlainObject(p)) fail('invalid provider')
    const rawId = typeof p.id === 'string' || typeof p.id === 'number' ? String(p.id).slice(0, MAX_ID_LENGTH) : ''
    const name = sanitizeText(p.name, MAX_PROVIDER_LENGTH)
    if (!rawId || !name) fail('invalid provider fields')
    const short = sanitizeText(p.short, MAX_PROVIDER_LENGTH)
    providers.push({ id: rawId, name, short })
  }

  if (!Array.isArray(raw.titles) || raw.titles.length === 0 || raw.titles.length > MAX_CATALOG_TITLES) {
    fail('invalid titles')
  }
  const titles = []
  const titleSeen = new Set()
  for (const t of raw.titles) {
    if (!isPlainObject(t)) fail('invalid title')
    const id = sanitizeId(t.id)
    if (!id || titleSeen.has(id)) fail('invalid or duplicate title id')
    titleSeen.add(id)

    const title = sanitizeText(t.t, MAX_TITLE_LENGTH)
    if (!title) fail('invalid title name')
    if (t.k !== 'movie' && t.k !== 'tv') fail('invalid media type')
    if (!(t.y === null || (Number.isInteger(t.y) && t.y >= 1800 && t.y <= 2200))) fail('invalid year')
    if (!(t.r === null || (typeof t.r === 'number' && Number.isFinite(t.r) && t.r >= 0 && t.r <= 10))) {
      fail('invalid rating')
    }
    if (!(t.p === null || (typeof t.p === 'string' && /^\d{1,15}$/.test(t.p)))) fail('invalid poster id')
    if (typeof t.d !== 'string') fail('invalid description')
    const description = sanitizeText(t.d, MAX_OVERVIEW_LENGTH)
    if (!isPlainObject(t.o)) fail('invalid offers map')
    const offerKeys = Object.keys(t.o)
    if (offerKeys.length > MAX_CATALOG_COUNTRIES_PER_TITLE) fail('too many offer countries')

    const offers = {}
    for (const country of offerKeys) {
      if (!COUNTRY_SET.has(country)) fail('invalid offer country key')
      const list = t.o[country]
      if (!Array.isArray(list) || list.length > MAX_CATALOG_OFFERS_PER_TITLE) fail('invalid offer list')
      const cleanList = []
      for (const entry of list) {
        if (!Array.isArray(entry) || (entry.length !== 2 && entry.length !== 3)) fail('invalid offer entry')
        const [idx, kind, rawUrl] = entry
        if (!Number.isInteger(idx) || idx < 0 || idx >= providers.length) fail('invalid provider index')
        if (kind !== 's' && kind !== 'r' && kind !== 'b') fail('invalid offer kind')
        if (entry.length === 3) {
          const url = validateSnapshotOfferUrl(rawUrl)
          if (!url) fail('invalid offer url')
          cleanList.push([idx, kind, url])
        } else {
          cleanList.push([idx, kind])
        }
      }
      if (cleanList.length > 0) offers[country] = cleanList
    }

    titles.push({
      id,
      t: title,
      y: t.y,
      k: t.k,
      r: t.r === null ? null : sanitizeRating(t.r),
      p: t.p,
      d: description,
      o: offers,
    })
  }

  return { generatedAt, countries, providers, titles }
}

/** Convert a validated raw catalog into UI Title objects. */
export function titlesFromCatalog(raw) {
  const providers = Array.isArray(raw?.providers) ? raw.providers : []
  const titles = Array.isArray(raw?.titles) ? raw.titles : []
  return titles.map((t) => ({
    id: t.id,
    mediaType: t.k,
    name: t.t,
    year: t.y ? String(t.y) : '',
    overview: t.d,
    posterUrl: t.p ? sanitizePosterUrl(`/poster/${t.p}/s592/poster.jpg`) : null,
    rating: t.r,
    offers: Object.fromEntries(
      Object.entries(t.o).map(([country, offers]) => [
        country,
        offers.map(([idx, kind, url]) => ({
          providerName: providers[idx]?.name ?? 'Unknown',
          kind: KIND_MAP[kind] ?? 'buy',
          url: url ?? null,
        })),
      ]),
    ),
  }))
}
