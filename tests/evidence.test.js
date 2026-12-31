'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { evaluateEvidence, renderEvidenceMarkdown } = require('../src/evidence');

// The shipped ledger is honest zero: no gate passes, current-scorer claim is blocked,
// while archived legacy-scorer history is allowed only with explicit caveat.
const ledger = JSON.parse(fs.readFileSync(
  path.join(__dirname, '..', 'data', 'evidence-ledger.json'), 'utf8'));
let r = evaluateEvidence(ledger);
assert.strictEqual(r.ok, true, JSON.stringify(r.issues));
assert.strictEqual(r.gates.interviews.stage, 'not_started');
assert.strictEqual(r.gates.scorer.stage, 'not_started');
assert.ok(r.blocked_claims.some((x) => x.includes('채점 신뢰도')));
assert.ok(r.blocked_claims.some((x) => x.includes('유료 고객')));
assert.ok(r.blocked_claims.some((x) => x.includes('현재 3단계 채점기')),
  'legacy run must NOT unlock current-scorer measurement claim');
assert.ok(r.allowed_claims.some((x) => x.includes('구 채점기')));

// Passing data passes when all thresholds (incl. human_fail_min & inter_annotator_kappa) are met.
r = evaluateEvidence({
  as_of: '2027-03-01',
  customer: {
    interviews: { done: 10, problem_named: 7 },
    pilots: { done: 3, reran: 2 },
    paid: { done: 1 },
  },
  scorer: {
    human_labels: 120, human_fail_count: 30, inter_annotator_kappa: 0.78,
    false_pass_rate: 0.03, kappa: 0.72, review_rate: 0.2,
  },
  measurement: { models_measured: 2, current_scorer_models_measured: 1, cases: 100 },
});
assert.strictEqual(r.ok, true);
assert.strictEqual(r.gates.interviews.stage, 'passed');
assert.strictEqual(r.gates.pilots.stage, 'passed');
assert.strictEqual(r.gates.paid.stage, 'passed');
assert.strictEqual(r.gates.scorer.stage, 'passed');
assert.strictEqual(r.blocked_claims.length, 0);

// Failing data demands a pivot, not a softer claim.
r = evaluateEvidence({
  customer: {
    interviews: { done: 10, problem_named: 3 },
    pilots: { done: 3, reran: 0 },
    paid: { done: 0 },
  },
  scorer: {
    human_labels: 100, human_fail_count: 25, inter_annotator_kappa: 0.75,
    false_pass_rate: 0.09, kappa: 0.7, review_rate: 0.2,
  },
  measurement: { models_measured: 1, current_scorer_models_measured: 0, cases: 100 },
});
assert.strictEqual(r.gates.interviews.stage, 'pivot_required');
assert.strictEqual(r.gates.pilots.stage, 'pivot_required');
assert.strictEqual(r.gates.paid.stage, 'pivot_required');
assert.strictEqual(r.gates.scorer.stage, 'pivot_required');

// Low inter-annotator kappa (< 0.6) demands pivot/re-labeling immediately.
r = evaluateEvidence({
  customer: { interviews: { done: 0, problem_named: 0 }, pilots: { done: 0, reran: 0 }, paid: { done: 0 } },
  scorer: {
    human_labels: 100, human_fail_count: 25, inter_annotator_kappa: 0.45,
    false_pass_rate: 0.01, kappa: 0.8, review_rate: 0.1,
  },
  measurement: { models_measured: 1, current_scorer_models_measured: 1, cases: 100 },
});
assert.strictEqual(r.gates.scorer.stage, 'pivot_required');

// Too few human_fail samples (< 20) cannot pass scorer gate even with 100+ total labels.
r = evaluateEvidence({
  customer: { interviews: { done: 0, problem_named: 0 }, pilots: { done: 0, reran: 0 }, paid: { done: 0 } },
  scorer: {
    human_labels: 120, human_fail_count: 5, inter_annotator_kappa: 0.8,
    false_pass_rate: 0.0, kappa: 0.8, review_rate: 0.1,
  },
  measurement: { models_measured: 1, current_scorer_models_measured: 1, cases: 100 },
});
assert.strictEqual(r.gates.scorer.stage, 'collecting');

// Missing metrics cannot pass the scorer gate, however many labels exist.
r = evaluateEvidence({
  customer: { interviews: { done: 4, problem_named: 4 }, pilots: { done: 0, reran: 0 }, paid: { done: 0 } },
  scorer: { human_labels: 500, human_fail_count: 50, inter_annotator_kappa: null, false_pass_rate: null, kappa: null, review_rate: null },
  measurement: { models_measured: 1, current_scorer_models_measured: 0, cases: 100 },
});
assert.strictEqual(r.gates.interviews.stage, 'collecting');
assert.strictEqual(r.gates.scorer.stage, 'collecting');

// Inconsistent counts are rejected, not silently trusted.
r = evaluateEvidence({
  customer: { interviews: { done: 2, problem_named: 5 }, pilots: { done: 0, reran: 0 }, paid: { done: 0 } },
  scorer: { human_labels: 10, human_fail_count: 20 },
  measurement: { models_measured: 1, current_scorer_models_measured: 2 },
});
assert.strictEqual(r.ok, false);
assert.ok(r.issues.length >= 3);

const md = renderEvidenceMarkdown(evaluateEvidence(ledger));
assert.ok(md.includes('시작 전 (0건)') && md.includes('게이트 통과 전 말하지 않는 것') && md.includes('구 채점기'));
console.log('evidence: ledger gates, claim blocking, pivot and validation checks passed');
