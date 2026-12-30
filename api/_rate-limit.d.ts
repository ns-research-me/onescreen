export interface RateLimitResult {
  allowed: boolean
  remaining: number
  retryAfterSec: number
}
export interface RateLimiter {
  check(key: string): RateLimitResult
  reset(): void
  size(): number
}
export function createRateLimiter(options: {
  limit: number
  windowMs: number
  maxKeys?: number
  now?: () => number
}): RateLimiter
