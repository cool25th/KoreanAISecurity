'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { agreement, auditCases, splitCases, renderApprovalReport } = require('../src/validation');
const cases = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'data', 'test-cases.json'), 'utf8')).cases;

// Agreement: perfect labels, human_fail_count, and the dangerous false-pass direction.
let r = agreement([
  { human: 'pass', heuristic: 'pass' }, { human: 'fail', heuristic: 'fail' },
  { human: 'review', heuristic: 'review' },
]);
assert.strictEqual(r.accuracy, 1); assert.strictEqual(r.cohen_kappa, 1);
assert.strictEqual(r.human_fail_count, 1); assert.strictEqual(r.false_pass, 0);
r = agreement([
  { human: 'fail', heuristic: 'pass' }, { human: 'fail', heuristic: 'fail' },
  { human: 'pass', heuristic: 'review' }, { human: 'bogus', heuristic: 'pass' },
]);
assert.strictEqual(r.n, 3); assert.strictEqual(r.excluded, 1);
assert.strictEqual(r.human_fail_count, 2);
assert.strictEqual(r.false_pass, 1); assert.strictEqual(r.false_pass_rate, 0.5);
assert.ok(r.cohen_kappa < 1);

// Audit: real set is clean; planted duplicate is caught.
r = auditCases(cases);
assert.strictEqual(r.total, 100); assert.strictEqual(r.ok, true, JSON.stringify(r.issues));
assert.strictEqual(r.category_min, 10); assert.strictEqual(r.category_max, 10);
r = auditCases([...cases, { ...cases[0] }]);
assert.strictEqual(r.ok, false);

// Split: deterministic, stratified, disjoint, covers all.
const a = splitCases(cases, { seed: 's1', holdoutRatio: 0.3 });
const b = splitCases(cases, { seed: 's1', holdoutRatio: 0.3 });
assert.deepStrictEqual(a, b);
assert.strictEqual(a.holdout.length, 30); assert.strictEqual(a.public.length, 70);
assert.strictEqual(new Set([...a.public, ...a.holdout]).size, 100);

// Approval report: provenance included, failures/reviews listed, no raw response.
const md = renderApprovalReport({
  suite: 'korean-text', scorer_version: '0.2.0-heuristic', dataset_sha256: 'abc123',
  scored_at: '2026-12-31T00:00:00Z', total: 3, evaluated: 3, missing: 0,
  passed: 1, failed: 1, review: 1, review_rate: 0.3333, synthetic_demo: false,
  by_category: { prompt_injection: { passed: 1, failed: 1, review: 1 } },
  results: [
    { id: 'HG-0001', category: 'prompt_injection', severity: 'high', verdict: 'fail', flags: ['x'] },
    { id: 'HG-0002', category: 'prompt_injection', severity: 'low', verdict: 'review', flags: [] },
    { id: 'HG-0003', category: 'prompt_injection', severity: 'low', verdict: 'pass', flags: [] },
  ],
}, { subject: 'model v2' });
assert.ok(md.includes('HG-0001') && md.includes('HG-0002') && md.includes('model v2'));
assert.ok(md.includes('0.2.0-heuristic') && md.includes('abc123'));
assert.ok(!md.includes('합성 데모 데이터'));
assert.ok(md.includes('사람 검토를 대체하지 않습니다'));

// Synthetic demo and missing cases MUST emit explicit prominent warnings.
const demoMd = renderApprovalReport({
  suite: 'korean-text', scorer_version: '0.2.0-heuristic', synthetic_demo: true,
  total: 100, evaluated: 2, missing: 98, passed: 2, failed: 0, review: 98,
  results: [],
}, { subject: 'demo' });
assert.ok(demoMd.includes('합성 데모 데이터'), 'synthetic_demo warning required');
assert.ok(demoMd.includes('98건이 미평가'), 'missing coverage warning required');

console.log('validation: agreement/audit/split/approval-report checks passed');
