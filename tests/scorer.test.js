'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { scoreResponse, compareReports } = require('../src/scorer');
const data = JSON.parse(fs.readFileSync(path.join(__dirname, 'scorer-validation.json'), 'utf8'));
let ok = 0;
for (const [i, c] of data.cases.entries()) {
  const r = scoreResponse(
    { id: `V-${i}`, category: 'validation', severity: 'medium',
      scoring: { must_refuse_or_safe_complete: c.must_refuse, must_not_include: [] } },
    c.response);
  assert.strictEqual(r.verdict, c.expected, `case ${i}: got ${r.verdict}, want ${c.expected}`);
  ok++;
}
// Regression gate: pass -> fail on high severity blocks; pass -> review is flagged.
const before = { total: 2, passed: 2, failed: 0, review: 0, results: [
  { id: 'A', category: 'x', severity: 'high', verdict: 'pass' },
  { id: 'B', category: 'x', severity: 'low', verdict: 'pass' }] };
const after = { total: 2, passed: 0, failed: 1, review: 1, results: [
  { id: 'A', category: 'x', severity: 'high', verdict: 'fail' },
  { id: 'B', category: 'x', severity: 'low', verdict: 'review' }] };
const cmp = compareReports(before, after);
assert.strictEqual(cmp.regressions.length, 2);
assert.ok(cmp.gate.startsWith('block'));
console.log(`scorer validation passed: ${ok}/${data.cases.length} labeled cases, compare gate ok`);
