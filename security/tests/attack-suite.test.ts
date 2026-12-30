// @vitest-environment node
import { describe, expect, it } from 'vitest'
import { runAttackSuite } from '../harness/run-attacks'

describe('attack harness — Waves 1–5 (permanent regression gate)', () => {
  it('three consecutive full passes have zero survivors and introduce the expected payload families', async () => {
    const result = await runAttackSuite({ passes: 3, baseSeed: 0x0e5c4e })
    expect(result.summary.passesExecuted).toBe(3)
    expect(result.summary.zeroSurvivorPasses).toBe(3)
    expect(result.summary.consecutiveZeroSurvivorPasses).toBe(3)
    expect(result.summary.totalSurvivors).toBe(0)
    for (const p of result.passes) {
      expect(p.explicitSurvivors, `pass ${p.pass} explicit survivors: ${p.outcomes.filter((o) => !o.passed).map((o) => `${o.id}:${o.error}`).join('; ')}`).toBe(0)
      expect(p.fuzz.survivors, `pass ${p.pass} fuzz survivors: ${JSON.stringify(p.fuzz.failures.slice(0, 5))}`).toBe(0)
      expect(p.totalPayloads).toBeGreaterThan(3000)
    }
    // Every Wave-1 class has at least 5 explicit payloads; Wave 2 adds new families.
    const w1 = result.summary.coverageMatrix.filter((r) => r.wave === 1)
    const classes = ['injection', 'ssrf', 'exfiltration', 'dos', 'integrity', 'trust-boundary', 'redirect', 'supply-chain', 'config']
    for (const cls of classes) {
      const row = w1.find((r) => r.cls === cls)
      expect(row, `missing wave1 class ${cls}`).toBeTruthy()
      expect(row!.executed / 3, `class ${cls} wave1 payload count`).toBeGreaterThanOrEqual(5)
    }
    // Wave 4 personas: 6 distinct personas, at least 3 cases each.
    const personas = new Map<string, number>()
    for (const o of result.passes[0].outcomes) if (o.persona) personas.set(o.persona, (personas.get(o.persona) ?? 0) + 1)
    expect(personas.size).toBe(6)
    for (const [persona, count] of personas) expect(count, persona).toBeGreaterThanOrEqual(3)
    // Novelty: each wave introduced at least one payload family not seen before.
    const waves = Object.keys(result.summary.familiesByWave).map(Number).sort()
    expect(waves).toEqual([1, 2, 3, 4, 5])
    const seen = new Set<string>()
    for (const w of waves) {
      const families = result.summary.familiesByWave[String(w)]
      expect(families.some((f) => !seen.has(f)), `wave ${w} added no new families`).toBe(true)
      for (const f of families) seen.add(f)
    }
    expect(result.summary.uniqueFamilies).toBeGreaterThanOrEqual(40)
  }, 120_000)
})
