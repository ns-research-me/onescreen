#!/usr/bin/env node
/**
 * Offline integrity check for the committed catalog snapshot. Runs in CI and
 * can be run locally without network access. Exits non-zero on any mismatch.
 */
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { gunzipSync } from 'node:zlib'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  CATALOG_FILE,
  MAX_CATALOG_GZIP_BYTES,
  MAX_CATALOG_JSON_BYTES,
  validateCatalogManifest,
  validateCatalogRaw,
} from '../shared/catalog-schema.js'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const OUT_DIR = join(ROOT, 'public', 'catalog')
const META_PATH = join(ROOT, 'src', 'catalogMeta.generated.json')

function assert(condition, message) {
  if (!condition) throw new Error(message)
}

try {
  const manifest = validateCatalogManifest(JSON.parse(readFileSync(join(OUT_DIR, 'manifest.json'), 'utf8')))
  assert(manifest.file === CATALOG_FILE, 'unexpected catalog file name')
  const bytes = readFileSync(join(OUT_DIR, manifest.file))
  assert(bytes.length > 0 && bytes.length <= MAX_CATALOG_GZIP_BYTES, 'catalog size out of bounds')
  assert(bytes.length === manifest.bytes, 'catalog bytes do not match manifest')
  const sha256 = createHash('sha256').update(bytes).digest('hex')
  assert(sha256 === manifest.sha256, 'catalog sha256 does not match manifest')

  const raw = validateCatalogRaw(JSON.parse(gunzipSync(bytes).toString('utf8')))
  assert(raw.titles.length === manifest.titles, 'title count does not match manifest')
  assert(raw.providers.length === manifest.providers, 'provider count does not match manifest')
  assert(Buffer.byteLength(JSON.stringify(raw), 'utf8') <= MAX_CATALOG_JSON_BYTES, 'decompressed catalog too large')

  const meta = JSON.parse(readFileSync(META_PATH, 'utf8'))
  for (const key of ['version', 'file', 'sha256', 'bytes', 'titles', 'providers', 'generatedAt']) {
    assert(meta[key] === manifest[key], `compiled catalog pin mismatch for ${key}`)
  }
  console.log(`catalog OK: ${manifest.titles} titles, ${manifest.providers} providers, ${manifest.bytes} bytes, sha256 ${sha256.slice(0, 12)}…`)
} catch (err) {
  console.error(`catalog verification failed: ${err.message}`)
  process.exitCode = 1
}
