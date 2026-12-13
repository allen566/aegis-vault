#!/usr/bin/env node
/**
 * Runs every `examples/*-guardrail/index.mjs` and asserts the documented behaviour:
 * the first payment is allowed, the second (over-limit probe) is denied.
 *
 * Usage: node scripts/check-guardrail-examples.mjs
 */
import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';

const dirs = readdirSync('examples', { withFileTypes: true })
  .filter((e) => e.isDirectory() && e.name.endsWith('-guardrail'))
  .map((e) => e.name)
  .sort();

if (dirs.length === 0) {
  console.error('no guardrail examples found');
  process.exit(1);
}

let failed = 0;
for (const dir of dirs) {
  const entry = `examples/${dir}/index.mjs`;
  const run = spawnSync(process.execPath, [entry], { encoding: 'utf8', timeout: 120000 });
  if (run.status !== 0) {
    console.error(`FAIL ${dir}: exited ${run.status}`);
    console.error((run.stderr || '').slice(0, 400));
    failed += 1;
    continue;
  }
  const allowed = (run.stdout.match(/"allowed":\s*true/g) || []).length;
  const denied = (run.stdout.match(/"allowed":\s*false/g) || []).length;
  if (allowed >= 1 && denied >= 1) {
    console.log(`PASS ${dir}: allowed=${allowed} denied=${denied}`);
  } else {
    console.error(`FAIL ${dir}: expected at least one allow and one deny (got allowed=${allowed} denied=${denied})`);
    failed += 1;
  }
}

if (failed > 0) {
  console.error(`\n${failed} example(s) failed`);
  process.exit(1);
}
console.log(`\nall ${dirs.length} guardrail examples passed`);
