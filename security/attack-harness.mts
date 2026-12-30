#!/usr/bin/env tsx
/**
 * CLI entry point for the attack harness. Runs three consecutive full passes
 * (Waves 1–5), writes security/reports/attack-results.json and exits non-zero
 * if any survivor remains or any pass is not clean.
 */
import { runAttackSuite } from './harness/run-attacks'

const result = await runAttackSuite({
  passes: 3,
  writeReport: true,
  onPass: (pass) => {
    console.log(
      `pass ${pass.pass}: explicit=${pass.explicitCases} fuzz=${pass.fuzz.executed} survivors=${pass.totalSurvivors} duration=${pass.durationMs}ms`,
    )
    for (const o of pass.outcomes.filter((x) => !x.passed).slice(0, 20)) {
      console.log(`  SURVIVOR ${o.id} [${o.cls}/w${o.wave}/${o.family}]: ${o.error}`)
    }
    for (const f of pass.fuzz.failures.slice(0, 10)) {
      console.log(`  FUZZ SURVIVOR [${f.class}/${f.index}]: ${f.error}`)
    }
  },
})

console.log(
  JSON.stringify(
    {
      passes: result.summary.passesExecuted,
      zeroSurvivorPasses: result.summary.zeroSurvivorPasses,
      consecutiveZeroSurvivorPasses: result.summary.consecutiveZeroSurvivorPasses,
      explicitCasesPerPass: result.summary.explicitCasesPerPass,
      fuzzPayloadsPerPass: result.summary.fuzzPayloadsPerPass,
      totalPayloadsExecuted: result.summary.totalPayloadsExecuted,
      totalSurvivors: result.summary.totalSurvivors,
      uniqueFamilies: result.summary.uniqueFamilies,
      throughputPerHour: result.summary.throughputPerHour,
      report: 'security/reports/attack-results.json',
    },
    null,
    2,
  ),
)
if (result.summary.totalSurvivors > 0 || result.summary.consecutiveZeroSurvivorPasses < 3) process.exitCode = 1
