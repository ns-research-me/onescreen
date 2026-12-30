export const MAX_QUERY_LENGTH: number
export const MAX_URL_LENGTH: number
export const MAX_TITLE_LENGTH: number
export const MAX_OVERVIEW_LENGTH: number
export const MAX_PROVIDER_LENGTH: number
export const MAX_ID_LENGTH: number
export const MAX_API_RESPONSE_BYTES: number
export const MAX_UPSTREAM_RESPONSE_BYTES: number

export function hasControlChars(value: unknown): boolean
export function sanitizeText(value: unknown, maxLength?: number): string
export function sanitizeId(value: unknown): string | null
export function sanitizeRating(value: unknown): number | null
export function sanitizeYear(value: unknown): string
export function sanitizeQuery(raw: unknown): string | null
export function clampQueryInput(raw: unknown, maxLength?: number): string
export function sanitizeCountryCode(raw: unknown, allowedCountries: Set<string>): string | null
export function isAllowedProviderHost(hostname: unknown): boolean
export function sanitizeProviderUrl(
  raw: unknown,
  options?: { upgradeHttp?: boolean; stripTracking?: boolean },
): string | null
export function sanitizePosterUrl(raw: unknown): string | null
export function isPlainObject(value: unknown): value is Record<string, unknown>
export function resolveApiBase(raw: unknown, options?: { isDev?: boolean }): string
export function readResponseBytesLimited(res: Response, maxBytes: number): Promise<Uint8Array>
export function readResponseTextLimited(res: Response, maxBytes: number): Promise<string>
export function readJsonLimited(res: Response, maxBytes: number): Promise<unknown>
export function bytesToHex(bytes: Uint8Array): string
