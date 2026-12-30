// Shared security primitives used by the Vercel proxy, the catalog build
// script and the React client. Pure ESM, no dependencies, no DOM/Node globals
// at module scope, so every runtime can import the same policy.
import { ALLOWED_PROVIDER_HOSTS, ALLOWED_PROVIDER_SUFFIXES } from './link-hosts.js'

export const MAX_QUERY_LENGTH = 100
export const MAX_URL_LENGTH = 2048
export const MAX_TITLE_LENGTH = 300
export const MAX_OVERVIEW_LENGTH = 2000
export const MAX_PROVIDER_LENGTH = 120
export const MAX_ID_LENGTH = 64
export const MAX_API_RESPONSE_BYTES = 1_000_000
export const MAX_UPSTREAM_RESPONSE_BYTES = 2_000_000

// Never allowed, even if a suffix rule would otherwise match.
const DENIED_PROVIDER_HOSTS = new Set(['intranet.justwatch.com'])

// C0/C1 controls. Newlines/tabs are handled separately where display text
// is allowed to contain them.
const CONTROL_CHARS = /[\u0000-\u001f\u007f-\u009f]/
const CONTROL_CHARS_GLOBAL = /[\u0000-\u001f\u007f-\u009f]/g

export function hasControlChars(value) {
  return typeof value === 'string' && CONTROL_CHARS.test(value)
}

/** Strip controls and cap length. Always returns a string. */
export function sanitizeText(value, maxLength = MAX_TITLE_LENGTH) {
  if (typeof value !== 'string') return ''
  const cleaned = value
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g, '')
    .replace(/[\t\n\r]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim()
  if (maxLength <= 0) return ''
  return cleaned.length > maxLength ? cleaned.slice(0, maxLength).trim() : cleaned
}

const RESERVED_IDS = new Set(['__proto__', 'prototype', 'constructor'])

/** JustWatch-style opaque id: short, ASCII, no separators that matter. */
export function sanitizeId(value) {
  if (typeof value !== 'string') return null
  const id = value.trim()
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(id)) return null
  if (RESERVED_IDS.has(id)) return null
  return id
}

export function sanitizeRating(value) {
  if (typeof value !== 'number' || !Number.isFinite(value)) return null
  if (value < 0 || value > 10) return null
  return Math.round(value * 10) / 10
}

export function sanitizeYear(value) {
  if (typeof value === 'number') {
    if (Number.isInteger(value) && value >= 1800 && value <= 2200) return String(value)
    return ''
  }
  if (typeof value === 'string' && /^(?:18|19|20|21)\d{2}$/.test(value)) return value
  return ''
}

/** Strict strict-ish query validator for the server: rejects instead of truncating. */
export function sanitizeQuery(raw) {
  if (typeof raw !== 'string') return null
  if (CONTROL_CHARS.test(raw)) return null
  const q = raw.trim().replace(/\s+/g, ' ')
  if (q.length === 0 || q.length > MAX_QUERY_LENGTH) return null
  return q
}

/** Client-side keystroke clamp: strips controls and caps code units at 100. */
export function clampQueryInput(raw, maxLength = MAX_QUERY_LENGTH) {
  if (typeof raw !== 'string') return ''
  return raw.replace(CONTROL_CHARS_GLOBAL, '').slice(0, maxLength)
}

export function sanitizeCountryCode(raw, allowedCountries) {
  if (typeof raw !== 'string') return null
  const code = raw.trim().toUpperCase()
  if (!/^[A-Z]{2}$/.test(code)) return null
  if (!allowedCountries || typeof allowedCountries.has !== 'function') return null
  return allowedCountries.has(code) ? code : null
}

export function isAllowedProviderHost(hostname) {
  if (typeof hostname !== 'string') return false
  const host = hostname.toLowerCase()
  if (!host || host.length > 253) return false
  if (DENIED_PROVIDER_HOSTS.has(host)) return false
  if (ALLOWED_PROVIDER_HOSTS.has(host)) return true
  for (const suffix of ALLOWED_PROVIDER_SUFFIXES) {
    if (host === suffix || host.endsWith(`.${suffix}`)) return true
  }
  return false
}

/**
 * Deep-link policy: HTTPS only (legacy http: links are upgraded, never kept),
 * no credentials, default port only, host must be on the pinned provider
 * allowlist. Fails closed with null.
 */
export function sanitizeProviderUrl(raw, options = {}) {
  const { upgradeHttp = true, stripTracking = true } = options
  if (typeof raw !== 'string') return null
  const input = raw.trim()
  if (!input || input.length > MAX_URL_LENGTH) return null
  if (CONTROL_CHARS.test(input)) return null

  let url
  try {
    url = new URL(input)
  } catch {
    return null
  }
  if (url.username || url.password) return null

  if (url.protocol === 'http:' && upgradeHttp) {
    // Assigning protocol to an explicit default port keeps the port empty.
    url.protocol = 'https:'
  }
  if (url.protocol !== 'https:') return null
  if (url.port && url.port !== '443') return null

  const host = url.hostname.toLowerCase()
  if (!isAllowedProviderHost(host)) return null

  if (stripTracking) {
    for (const key of [...url.searchParams.keys()]) {
      if (key.toLowerCase().startsWith('utm_') || key.toLowerCase() === 'ref') {
        url.searchParams.delete(key)
      }
    }
  }
  const out = url.toString()
  if (out.length > MAX_URL_LENGTH) return null
  return out
}

/**
 * Poster policy: extract the JustWatch poster id and rebuild a canonical URL
 * on images.justwatch.com. Any raw URL/host is discarded.
 */
export function sanitizePosterUrl(raw) {
  if (typeof raw !== 'string') return null
  const input = raw.trim()
  if (!input || input.length > MAX_URL_LENGTH || CONTROL_CHARS.test(input)) return null
  const match = input.match(/\/poster\/(\d{1,15})\//)
  if (!match) return null
  return `https://images.justwatch.com/poster/${match[1]}/s592/poster.jpg`
}

export function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

export function resolveApiBase(raw, options = {}) {
  const { isDev = false } = options
  if (raw === undefined || raw === null) return ''
  if (typeof raw !== 'string') return ''
  const input = raw.trim()
  if (!input) return ''
  let url
  try {
    url = new URL(input)
  } catch {
    return ''
  }
  if (url.username || url.password) return ''
  if (url.search || url.hash) return ''
  if (url.pathname !== '/' && url.pathname !== '') return ''
  const localHost = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]'
  if (url.protocol === 'https:') return url.origin
  if (isDev && url.protocol === 'http:' && localHost) return url.origin
  return ''
}

function makeError(code) {
  const err = new Error(code)
  err.code = code
  return err
}

/** Read a fetch Response body as bytes with a hard byte cap. */
export async function readResponseBytesLimited(res, maxBytes) {
  if (!res || typeof res !== 'object') throw makeError('invalid_response')
  const header = res.headers?.get?.('content-length')
  if (header && /^\d+$/.test(header.trim()) && Number(header) > maxBytes) {
    try {
      void res.body?.cancel?.()
    } catch {
      /* ignore cancellation errors */
    }
    throw makeError('response_too_large')
  }
  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader()
    const chunks = []
    let total = 0
    try {
      for (;;) {
        const { done, value } = await reader.read()
        if (done) break
        if (!ArrayBuffer.isView(value)) throw makeError('invalid_response')
        const chunk = new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
        total += chunk.byteLength
        if (total > maxBytes) {
          try {
            void reader.cancel()
          } catch {
            /* ignore cancellation errors */
          }
          throw makeError('response_too_large')
        }
        chunks.push(chunk)
      }
    } finally {
      try {
        reader.releaseLock()
      } catch {
        /* already released */
      }
    }
    const merged = new Uint8Array(total)
    let offset = 0
    for (const chunk of chunks) {
      merged.set(chunk, offset)
      offset += chunk.byteLength
    }
    return merged
  }
  if (typeof res.arrayBuffer !== 'function') throw makeError('invalid_response')
  const buffer = await res.arrayBuffer()
  if (!ArrayBuffer.isView(buffer) && !(buffer instanceof ArrayBuffer) && typeof buffer?.byteLength !== 'number') {
    throw makeError('invalid_response')
  }
  if (buffer.byteLength > maxBytes) throw makeError('response_too_large')
  return new Uint8Array(buffer)
}

/**
 * Read a fetch Response body as text with a hard byte cap. Uses the stream
 * when available so a hostile upstream cannot force unbounded buffering.
 */
export async function readResponseTextLimited(res, maxBytes) {
  const bytes = await readResponseBytesLimited(res, maxBytes)
  return new TextDecoder().decode(bytes)
}

export async function readJsonLimited(res, maxBytes) {
  const text = await readResponseTextLimited(res, maxBytes)
  try {
    return JSON.parse(text)
  } catch {
    throw makeError('invalid_json')
  }
}

/** Decode and hash helpers shared by the catalog loader and its tests. */
export function bytesToHex(bytes) {
  let out = ''
  for (const b of bytes) out += b.toString(16).padStart(2, '0')
  return out
}
