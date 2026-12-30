// Serialization + atomic writers for the integrity-pinned catalog snapshot.
// Kept separate from the network fetcher so the build format can be tested
// without hitting JustWatch.
import { createHash } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import {
  CATALOG_FILE,
  CATALOG_VERSION,
  MAX_CATALOG_GZIP_BYTES,
  MAX_CATALOG_JSON_BYTES,
  MAX_CATALOG_MANIFEST_BYTES,
  validateCatalogRaw,
  validateCatalogManifest,
} from '../../shared/catalog-schema.js'

export function serializeCatalog(rawInput) {
  const raw = validateCatalogRaw(rawInput)
  const json = JSON.stringify(raw)
  if (Buffer.byteLength(json, 'utf8') > MAX_CATALOG_JSON_BYTES) throw new Error('catalog JSON exceeds size limit')
  const gzip = gzipSync(Buffer.from(json, 'utf8'), { level: 9 })
  if (gzip.length > MAX_CATALOG_GZIP_BYTES) throw new Error('catalog gzip exceeds size limit')
  const sha256 = createHash('sha256').update(gzip).digest('hex')
  const manifest = validateCatalogManifest({
    version: CATALOG_VERSION,
    file: CATALOG_FILE,
    sha256,
    bytes: gzip.length,
    titles: raw.titles.length,
    providers: raw.providers.length,
    generatedAt: raw.generatedAt,
  })
  const manifestJson = `${JSON.stringify(manifest, null, 2)}\n`
  if (Buffer.byteLength(manifestJson, 'utf8') > MAX_CATALOG_MANIFEST_BYTES) throw new Error('manifest too large')
  return { raw, json, gzip, manifest, manifestJson }
}

export function metaFromManifest(manifest) {
  return {
    version: manifest.version,
    file: manifest.file,
    sha256: manifest.sha256,
    bytes: manifest.bytes,
    titles: manifest.titles,
    providers: manifest.providers,
    generatedAt: manifest.generatedAt,
  }
}

/**
 * Write catalog.bin + manifest.json + compiled src/catalogMeta.generated.json.
 * All files are prepared in temp paths first; the previous snapshot stays
 * intact if anything fails mid-way.
 */
export function writeCatalogAtomic({ outDir, generatedMetaPath, serialized }) {
  if (!outDir || !generatedMetaPath || !serialized?.gzip || !serialized?.manifestJson) {
    throw new Error('writeCatalogAtomic requires outDir, generatedMetaPath and serialized catalog')
  }
  const token = `${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}`
  const tempDir = `${outDir}.tmp-${token}`
  const backupDir = `${outDir}.bak-${token}`
  const tempMeta = `${generatedMetaPath}.tmp-${token}`
  const backupMeta = `${generatedMetaPath}.bak-${token}`
  const metaJson = `${JSON.stringify(metaFromManifest(serialized.manifest), null, 2)}\n`

  let movedOldDir = false
  let installedNewDir = false
  let movedOldMeta = false
  let installedNewMeta = false

  try {
    mkdirSync(tempDir, { recursive: true })
    writeFileSync(join(tempDir, CATALOG_FILE), serialized.gzip)
    writeFileSync(join(tempDir, 'manifest.json'), serialized.manifestJson)
    mkdirSync(dirname(generatedMetaPath), { recursive: true })
    writeFileSync(tempMeta, metaJson)

    if (existsSync(outDir)) {
      renameSync(outDir, backupDir)
      movedOldDir = true
    }
    renameSync(tempDir, outDir)
    installedNewDir = true

    if (existsSync(generatedMetaPath)) {
      renameSync(generatedMetaPath, backupMeta)
      movedOldMeta = true
    }
    renameSync(tempMeta, generatedMetaPath)
    installedNewMeta = true

    if (movedOldDir) rmSync(backupDir, { recursive: true, force: true })
    if (movedOldMeta) rmSync(backupMeta, { force: true })
    return serialized.manifest
  } catch (err) {
    // Best-effort rollback to the last known good snapshot.
    try {
      if (installedNewMeta) rmSync(generatedMetaPath, { force: true })
      if (installedNewDir) rmSync(outDir, { recursive: true, force: true })
      if (movedOldDir && existsSync(backupDir)) renameSync(backupDir, outDir)
      if (movedOldMeta && existsSync(backupMeta)) renameSync(backupMeta, generatedMetaPath)
    } catch {
      /* preserve original error */
    }
    throw err
  } finally {
    rmSync(tempDir, { recursive: true, force: true })
    rmSync(tempMeta, { force: true })
  }
}

export function readCatalogSnapshot(outDir, metaPath) {
  const manifestRaw = readFileSync(join(outDir, 'manifest.json'), 'utf8')
  const manifest = validateCatalogManifest(JSON.parse(manifestRaw))
  const bytes = readFileSync(join(outDir, manifest.file))
  const meta = JSON.parse(readFileSync(metaPath, 'utf8'))
  return { manifest, bytes, meta }
}
