import type { Title } from '../src/types'

export const CATALOG_VERSION: number
export const CATALOG_FILE: string
export const CATALOG_COUNTRIES: string[]
export const MAX_CATALOG_PROVIDERS: number
export const MAX_CATALOG_TITLES: number
export const MAX_CATALOG_OFFERS_PER_TITLE: number
export const MAX_CATALOG_COUNTRIES_PER_TITLE: number
export const MAX_CATALOG_GZIP_BYTES: number
export const MAX_CATALOG_JSON_BYTES: number
export const MAX_CATALOG_MANIFEST_BYTES: number

export interface CatalogManifest {
  version: number
  file: string
  sha256: string
  bytes: number
  titles: number
  providers: number
  generatedAt: string
}

export interface RawCatalogProvider {
  id: string
  name: string
  short: string
}

export interface RawCatalogTitle {
  id: string
  t: string
  y: number | null
  k: 'movie' | 'tv'
  r: number | null
  p: string | null
  d: string
  o: Record<string, (string | number)[][]>
}

export interface RawCatalog {
  generatedAt: string
  countries: string[]
  providers: RawCatalogProvider[]
  titles: RawCatalogTitle[]
}

export class CatalogSchemaError extends Error {
  code: string
}

export function validateCatalogManifest(raw: unknown): CatalogManifest
export function validateCatalogRaw(raw: unknown): RawCatalog
export function titlesFromCatalog(raw: RawCatalog): Title[]
