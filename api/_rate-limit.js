/**
 * Small bounded fixed-window rate limiter for a single serverless instance.
 * It is a defense layer, not a global quota: cold starts and multiple
 * instances each get their own bucket. Edge caching plus the origin policy
 * are the other layers. See docs/SECURITY.md for residual risk.
 */
export function createRateLimiter({ limit, windowMs, maxKeys = 5000, now = () => Date.now() }) {
  const buckets = new Map()

  function check(rawKey) {
    const key = String(rawKey ?? 'unknown').slice(0, 128) || 'unknown'
    const t = now()
    let bucket = buckets.get(key)
    if (!bucket || t >= bucket.resetAt) {
      buckets.delete(key)
      bucket = { count: 0, resetAt: t + windowMs }
      buckets.set(key, bucket)
    }
    // Bound memory: evict oldest buckets (Map preserves insertion order).
    if (buckets.size > maxKeys) {
      for (const oldest of buckets.keys()) {
        if (buckets.size <= maxKeys) break
        if (oldest !== key) buckets.delete(oldest)
      }
    }
    if (bucket.count >= limit) {
      return {
        allowed: false,
        remaining: 0,
        retryAfterSec: Math.max(1, Math.ceil((bucket.resetAt - t) / 1000)),
      }
    }
    bucket.count += 1
    return { allowed: true, remaining: Math.max(0, limit - bucket.count), retryAfterSec: 0 }
  }

  function reset() {
    buckets.clear()
  }

  function size() {
    return buckets.size
  }

  return { check, reset, size }
}
