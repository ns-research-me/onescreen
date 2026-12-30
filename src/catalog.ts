import type { Availability, Provider, Title } from './types'
import {
  MAX_QUERY_LENGTH,
  bytesToHex,
  clampQueryInput,
  readJsonLimited,
  readResponseBytesLimited,
} from '../shared/security.js'
import {
  MAX_CATALOG_GZIP_BYTES,
  MAX_CATALOG_JSON_BYTES,
  MAX_CATALOG_MANIFEST_BYTES,
  titlesFromCatalog,
  validateCatalogManifest,
  validateCatalogRaw,
} from '../shared/catalog-schema.js'
import catalogMeta from './catalogMeta.generated.json'

/**
 * Real catalog data, fetched from JustWatch (12 countries of offers; live
 * search covers all 139 — see countries.ts) by scripts/fetch-catalog.mjs and
 * shipped as an integrity-pinned gzip blob under public/catalog/.
 *
 * The snapshot is data, never executable script: manifest.json and catalog.bin
 * are fetched, the SHA-256 is checked against the hash compiled into this
 * bundle, decompression is streamed with a hard cap, and the decoded JSON is
 * strictly schema-validated before use.
 */

const compiledPin = catalogMeta as {
  version: number
  file: string
  sha256: string
  bytes: number
  titles: number
  providers: number
  generatedAt: string
}

let catalogPromise: Promise<Title[]> | null = null

function bytesToArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength)
  copy.set(bytes)
  return copy.buffer
}

async function readDecompressedLimited(stream: ReadableStream<Uint8Array>, maxBytes: number): Promise<string> {
  const reader = stream.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      if (!ArrayBuffer.isView(value)) throw new Error('Catalog data is invalid')
      const chunk = new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
      total += chunk.byteLength
      if (total > maxBytes) {
        try {
          void reader.cancel()
        } catch {
          /* ignore */
        }
        throw new Error('Catalog data exceeds size limit')
      }
      chunks.push(chunk)
    }
  } finally {
    try {
      reader.releaseLock()
    } catch {
      /* ignore */
    }
  }
  const merged = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    merged.set(chunk, offset)
    offset += chunk.byteLength
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(merged)
  } catch {
    throw new Error('Catalog data is not valid UTF-8')
  }
}

/** Decompress + parse + schema-validate gzip catalog bytes. Exported for tests. */
export async function decodeCatalogGzip(bytes: Uint8Array): Promise<Title[]> {
  let text: string
  try {
    const stream = new Blob([bytesToArrayBuffer(bytes)])
      .stream()
      .pipeThrough(new DecompressionStream('gzip'))
    text = await readDecompressedLimited(stream, MAX_CATALOG_JSON_BYTES)
  } catch (err) {
    throw new Error(`Catalog data could not be decompressed: ${err instanceof Error ? err.message : 'invalid gzip'}`)
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    throw new Error('Catalog data is not valid JSON')
  }
  const raw = validateCatalogRaw(parsed)
  return titlesFromCatalog(raw)
}

export async function loadCatalogUncached(
  fetcher: typeof fetch = fetch,
  baseUrl: string = import.meta.env.BASE_URL ?? './',
): Promise<Title[]> {
  const base = typeof baseUrl === 'string' && baseUrl.length <= 256 ? (baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`) : './'

  const manifestRes = await fetcher(`${base}catalog/manifest.json`, {
    headers: { Accept: 'application/json' },
  })
  if (!manifestRes.ok) throw new Error('Catalog manifest unavailable')
  const manifestRaw = await readJsonLimited(manifestRes, MAX_CATALOG_MANIFEST_BYTES)
  const manifest = validateCatalogManifest(manifestRaw)
  const pinnedKeys = ['version', 'file', 'sha256', 'bytes', 'titles', 'providers', 'generatedAt'] as const
  for (const key of pinnedKeys) {
    if (manifest[key] !== compiledPin[key]) {
      throw new Error('Catalog integrity check failed: manifest does not match compiled pin')
    }
  }

  const binRes = await fetcher(`${base}catalog/${compiledPin.file}`)
  if (!binRes.ok) throw new Error('Catalog data unavailable')
  const bytes = await readResponseBytesLimited(binRes, MAX_CATALOG_GZIP_BYTES)
  if (bytes.byteLength !== compiledPin.bytes) throw new Error('Catalog integrity check failed: wrong size')

  if (!globalThis.crypto?.subtle) throw new Error('Catalog integrity check unavailable')
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytesToArrayBuffer(bytes)))
  if (bytesToHex(digest) !== compiledPin.sha256) {
    throw new Error('Catalog integrity check failed: digest mismatch')
  }

  return decodeCatalogGzip(bytes)
}

export function loadCatalog(): Promise<Title[]> {
  if (!catalogPromise) {
    const pending = loadCatalogUncached()
    catalogPromise = pending
    // Allow a later retry after a transient failure; callers still see the
    // original rejection from the promise they awaited.
    pending.catch(() => {
      if (catalogPromise === pending) catalogPromise = null
    })
  }
  return catalogPromise
}

/** Test-only hook so suites can exercise boot/fallback states in isolation. */
export function __resetCatalogCacheForTests() {
  catalogPromise = null
}

const normalize = (s: string) =>
  s
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9 ]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()

/** Ranked client-side search: exact > starts-with > word match > substring. */
export function searchCatalog(catalog: Title[], query: string, limit = 60): Title[] {
  if (!Array.isArray(catalog)) return []
  const q = normalize(clampQueryInput(query, MAX_QUERY_LENGTH))
  if (!q) return []
  const safeLimit = Number.isFinite(limit) ? Math.max(1, Math.min(100, Math.trunc(limit))) : 60
  const words = q.split(' ')
  const scored: { t: Title; score: number }[] = []
  for (const t of catalog) {
    if (!t || typeof t !== 'object') continue
    const name = normalize(typeof t.name === 'string' ? t.name : '')
    let score = -1
    if (name === q) score = 100
    else if (name.startsWith(q)) score = 80
    else if (words.every((w) => name.split(' ').some((nw) => nw.startsWith(w)))) score = 60
    else if (name.includes(q)) score = 40
    else if (words.every((w) => name.includes(w))) score = 20
    const rating = typeof t.rating === 'number' && Number.isFinite(t.rating) ? t.rating : 0
    if (score >= 0) scored.push({ t, score: score + rating / 100 })
  }
  return scored
    .sort((a, b) => b.score - a.score)
    .slice(0, safeLimit)
    .map((s) => s.t)
}

export function availabilityFor(title: Title, country: string): Availability {
  const offersMap = title && typeof title === 'object' ? title.offers : null
  const offers =
    offersMap && typeof offersMap === 'object' && Object.prototype.hasOwnProperty.call(offersMap, country)
      ? offersMap[country]
      : []
  const list = Array.isArray(offers) ? offers : []
  const pick = (kind: 'stream' | 'rent' | 'buy'): Provider[] =>
    list
      .filter((o) => o && typeof o === 'object' && o.kind === kind)
      .map((o) => ({ providerName: o.providerName, url: o.url }))
  return { stream: pick('stream'), rent: pick('rent'), buy: pick('buy') }
}
