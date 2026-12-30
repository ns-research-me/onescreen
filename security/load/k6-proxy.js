// k6 load script for external proxy load testing (not executed in this
// environment because k6 is not installed; Node load simulation is executed
// by security/soak.mts). Example:
//   k6 run -e BASE_URL=https://onescreen-inky.vercel.app security/load/k6-proxy.js
// Keep request rates within the documented per-instance rate limit (60/min/IP)
// or use multiple origins/IPs deliberately when testing abuse resistance.
import http from 'k6/http'
import { check, sleep } from 'k6'

const BASE = __ENV.BASE_URL || 'https://onescreen-inky.vercel.app'

export const options = {
  scenarios: {
    browse: { executor: 'ramping-vus', startVUs: 1, stages: [{ duration: '30s', target: 20 }, { duration: '60s', target: 20 }, { duration: '10s', target: 0 }] },
  },
  thresholds: {
    http_req_failed: ['rate<0.05'],
    http_req_duration: ['p(95)<1500'],
  },
}

export default function () {
  const q = ['Interstellar', 'Inception', 'The Matrix', 'Parasite'][Math.floor(Math.random() * 4)]
  const res = http.get(`${BASE}/api/search?q=${encodeURIComponent(q)}&country=LB`, { headers: { Origin: 'https://ns-research-me.github.io' } })
  check(res, {
    'status is 200 or 429': (r) => r.status === 200 || r.status === 429,
    'no wildcard ACAO': (r) => r.headers['Access-Control-Allow-Origin'] !== '*',
  })
  sleep(1)
}

export function handleSummary(data) {
  return { 'security/reports/k6-summary.json': JSON.stringify(data, null, 2) }
}
