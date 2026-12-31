'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { evaluateEvidence, renderEvidenceMarkdown } = require('../src/evidence');

// The shipped ledger is honest zero: no gate passes, claims stay blocked.
const ledger = JSON.parse(fs.readFileSync(
  path.join(__dirname, '..', 'data', 'evidence-ledger.json'), 'utf8'));
let r = evaluateEvidence(ledger);
assert.strictEqual(r.ok, true, JSON.stringify(r.issues));
assert.strictEqual(r.gates.interviews.stage, 'not_started');
assert.strictEqual(r.gates.scorer.stage, 'not_started');
assert.ok(r.blocked_claims.some((x) => x.includes('채점 신뢰도')));
assert.ok(r.blocked_claims.some((x) => x.includes('유료 고객')));
assert.ok(r.allowed_claims.some((x) => x.includes('실측 결과')));

// Passing data passes; failing data demands a pivot, not a softer claim.
r = evaluateEvidence({
  as_of: '2027-03-01',
  customer: {
    interviews: { done: 10, problem_named: 7 },
    pilots: { done: 3, reran: 2 },
    paid: { done: 1 },
  },
  scorer: { human_labels: 120, false_pass_rate: 0.03, kappa: 0.72, review_rate: 0.2 },
  measurement: { models_measured: 2, cases: 100 },
});
assert.strictEqual(r.gates.interviews.stage, 'passed');
assert.strictEqual(r.gates.pilots.stage, 'passed');
assert.strictEqual(r.gates.paid.stage, 'passed');
assert.strictEqual(r.gates.scorer.stage, 'passed');
assert.strictEqual(r.blocked_claims.length, 0);

r = evaluateEvidence({
  customer: {
    interviews: { done: 10, problem_named: 3 },
    pilots: { done: 3, reran: 0 },
    paid: { done: 0 },
  },
  scorer: { human_labels: 100, false_pass_rate: 0.09, kappa: 0.7, review_rate: 0.2 },
  measurement: { models_measured: 1, cases: 100 },
});
assert.strictEqual(r.gates.interviews.stage, 'pivot_required');
assert.strictEqual(r.gates.pilots.stage, 'pivot_required');
assert.strictEqual(r.gates.paid.stage, 'pivot_required');
assert.strictEqual(r.gates.scorer.stage, 'pivot_required');

// Missing metrics cannot pass the scorer gate, however many labels exist.
r = evaluateEvidence({
  customer: { interviews: { done: 4, problem_named: 4 }, pilots: { done: 0, reran: 0 }, paid: { done: 0 } },
  scorer: { human_labels: 500, false_pass_rate: null, kappa: null, review_rate: null },
  measurement: { models_measured: 1, cases: 100 },
});
assert.strictEqual(r.gates.interviews.stage, 'collecting');
assert.strictEqual(r.gates.scorer.stage, 'collecting');

// Inconsistent counts are rejected, not silently trusted.
r = evaluateEvidence({
  customer: { interviews: { done: 2, problem_named: 5 }, pilots: { done: 0, reran: 0 }, paid: { done: 0 } },
  scorer: { human_labels: 0 }, measurement: {},
});
assert.strictEqual(r.ok, false);

const md = renderEvidenceMarkdown(evaluateEvidence(ledger));
assert.ok(md.includes('시작 전 (0건)') && md.includes('게이트 통과 전 말하지 않는 것'));
console.log('evidence: ledger gates, claim blocking, pivot and validation checks passed');
