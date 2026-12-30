import type { CatalogOffer, Provider, Title } from './types'
import {
  MAX_OVERVIEW_LENGTH,
  MAX_PROVIDER_LENGTH,
  MAX_TITLE_LENGTH,
  isPlainObject,
  sanitizeId,
  sanitizePosterUrl,
  sanitizeProviderUrl,
  sanitizeRating,
  sanitizeText,
  sanitizeYear,
} from '../shared/security.js'
import { SERVICES } from './services'
import { detectCountry, isSupportedCountry } from './countries'

export const DEFAULT_SERVICES = ['netflix', 'disney', 'prime'] as const
export const MAX_WATCHLIST_ITEMS = 200
export const MAX_OFFERS_PER_COUNTRY = 12
export const MAX_RAW_STORAGE_CHARS = 512_000
export const MAX_OFFERS_COUNTRIES = 200

const SERVICE_IDS = new Set(SERVICES.map((s) => s.id))
const OFFER_KINDS = new Set(['stream', 'rent', 'buy'])
const COUNTRY_KEY = /^[A-Z]{2}$/

export { clampQueryInput, sanitizePosterUrl, sanitizeProviderUrl, sanitizeText } from '../shared/security.js'

// Self-monitoring: loaders and saveStored record recoverable storage problems
// so the UI can tell the user their state was reset safely instead of silently
// discarding it. Consumed once on App mount.
const storageIssues = new Set<string>()

function noteStorageIssue(key: string, reason: string) {
  storageIssues.add(`${key}:${reason}`)
}

export function consumeStorageIssues(): string[] {
  const out = [...storageIssues]
  storageIssues.clear()
  return out
}

export function saveStored(key: string, value: unknown): boolean {
  try {
    if (typeof localStorage === 'undefined') {
      noteStorageIssue(key, 'unavailable')
      return false
    }
    localStorage.setItem(key, JSON.stringify(value))
    return true
  } catch {
    noteStorageIssue(key, 'write-failed')
    return false
  }
}

function readRaw(key: string, storage: Pick<Storage, 'getItem'> | undefined): string | null {
  try {
    const raw = storage?.getItem(key)
    if (raw === null || raw === undefined) return null
    if (typeof raw !== 'string' || raw.length === 0 || raw.length > MAX_RAW_STORAGE_CHARS) {
      noteStorageIssue(key, 'oversized')
      return null
    }
    return raw
  } catch {
    noteStorageIssue(key, 'unavailable')
    return null
  }
}

function parseStoredJson(raw: string | null): unknown {
  if (raw === null) return undefined
  try {
    return JSON.parse(raw)
  } catch {
    return undefined
  }
}

function getStorage(storage?: Pick<Storage, 'getItem'>): Pick<Storage, 'getItem'> | undefined {
  if (storage) return storage
  try {
    return typeof localStorage === 'undefined' ? undefined : localStorage
  } catch {
    return undefined
  }
}

export function sanitizeOffer(input: unknown): CatalogOffer | null {
  if (!isPlainObject(input)) return null
  const providerName = sanitizeText(input.providerName, MAX_PROVIDER_LENGTH)
  if (!providerName) return null
  const kind = typeof input.kind === 'string' && OFFER_KINDS.has(input.kind) ? input.kind : null
  if (!kind) return null
  return {
    providerName,
    kind: kind as CatalogOffer['kind'],
    url: sanitizeProviderUrl(input.url),
  }
}

/**
 * Rebuild a Title from untrusted JSON (localStorage, API, catalog snapshot).
 * Only known fields/types survive; URLs and posters are re-sanitized, country
 * keys are restricted to ISO-shaped supported codes (so "__proto__" can never
 * be used as a lookup key), and every list is bounded.
 */
export function sanitizeTitle(input: unknown): Title | null {
  if (!isPlainObject(input)) return null
  const id = sanitizeId(input.id)
  const name = sanitizeText(input.name, MAX_TITLE_LENGTH)
  if (!id || !name) return null

  const offers: Record<string, CatalogOffer[]> = {}
  if (isPlainObject(input.offers)) {
    const keys = Object.keys(input.offers).slice(0, MAX_OFFERS_COUNTRIES)
    for (const key of keys) {
      if (!COUNTRY_KEY.test(key) || !isSupportedCountry(key)) continue
      const rawList = input.offers[key]
      if (!Array.isArray(rawList)) continue
      const list: CatalogOffer[] = []
      for (const rawOffer of rawList.slice(0, MAX_OFFERS_PER_COUNTRY)) {
        const offer = sanitizeOffer(rawOffer)
        if (offer) list.push(offer)
      }
      if (list.length > 0) offers[key] = list
    }
  }

  return {
    id,
    mediaType: input.mediaType === 'tv' ? 'tv' : 'movie',
    name,
    year: sanitizeYear(input.year),
    overview: sanitizeText(input.overview, MAX_OVERVIEW_LENGTH),
    posterUrl: sanitizePosterUrl(input.posterUrl),
    rating: sanitizeRating(input.rating),
    offers,
  }
}

export function loadServices(storage?: Pick<Storage, 'getItem'>): string[] {
  const key = 'onescreen.services'
  const raw = readRaw(key, getStorage(storage))
  if (raw === null) return [...DEFAULT_SERVICES]
  const parsed = parseStoredJson(raw)
  if (!Array.isArray(parsed)) {
    noteStorageIssue(key, 'corrupt')
    return [...DEFAULT_SERVICES]
  }
  const out: string[] = []
  for (const item of parsed.slice(0, SERVICES.length * 2)) {
    if (typeof item === 'string' && SERVICE_IDS.has(item) && !out.includes(item)) out.push(item)
    if (out.length >= SERVICES.length) break
  }
  if (out.length !== parsed.length) noteStorageIssue(key, 'repaired')
  return out
}

export function loadWatchlist(storage?: Pick<Storage, 'getItem'>): Title[] {
  const key = 'onescreen.watchlist.v2'
  const raw = readRaw(key, getStorage(storage))
  if (raw === null) return []
  const parsed = parseStoredJson(raw)
  if (!Array.isArray(parsed)) {
    noteStorageIssue(key, 'corrupt')
    return []
  }
  const out: Title[] = []
  const seen = new Set<string>()
  for (const item of parsed.slice(0, MAX_WATCHLIST_ITEMS * 2)) {
    const title = sanitizeTitle(item)
    if (!title || seen.has(title.id)) continue
    seen.add(title.id)
    out.push(title)
    if (out.length >= MAX_WATCHLIST_ITEMS) break
  }
  if (out.length !== parsed.length) noteStorageIssue(key, 'repaired')
  return out
}

export function loadCountry(storage?: Pick<Storage, 'getItem'>, detected?: string): string {
  const key = 'onescreen.country'
  const fallback = typeof detected === 'string' && isSupportedCountry(detected) ? detected : 'LB'
  const raw = readRaw(key, getStorage(storage))
  if (raw === null) return fallback
  const parsed = parseStoredJson(raw)
  if (typeof parsed === 'string' && isSupportedCountry(parsed)) return parsed
  noteStorageIssue(key, 'corrupt')
  return fallback
}

export function safeTitleForStorage(title: Title): Title | null {
  return sanitizeTitle(title)
}

export function safeProviderList(providers: Provider[] | undefined): Provider[] {
  if (!Array.isArray(providers)) return []
  const out: Provider[] = []
  for (const p of providers.slice(0, MAX_OFFERS_PER_COUNTRY)) {
    if (!p || typeof p !== 'object') continue
    const providerName = sanitizeText((p as Provider).providerName, MAX_PROVIDER_LENGTH)
    if (!providerName) continue
    out.push({ providerName, url: sanitizeProviderUrl((p as Provider).url) })
  }
  return out
}

export { detectCountry }
