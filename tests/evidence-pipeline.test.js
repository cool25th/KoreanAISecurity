'use strict';
// Synthetic fixtures only: these records test the counting rules and are
// NOT customer evidence. The shipped store/ledger remain zero.
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const p = require('../src/evidence-pipeline');
const { scoreAll } = require('../src/scorer');

const NOW = '2026-12-31';
const hex = (c) => c.repeat(64);

// Empty store derives honest zero; outreach is pipeline, not evidence.
let records = [];
let d = p.deriveLedger(records, { measurement: { models_measured: 1, cases: 100 } }, { now: NOW });
assert.strictEqual(d.ok, true);
assert.strictEqual(d.ledger.customer.interviews.done, 0);
assert.strictEqual(d.ledger.scorer.human_labels, 0);
assert.strictEqual(d.ledger.scorer.false_pass_rate, null);

records.push(p.appendRecord(records, {
  type: 'outreach', id: 'OUT-001', date: NOW, segment: 'small Korean chatbot team',
  channel: 'oss-community', stage: 'replied', next_action_date: '2026-12-30',
}, { now: NOW }));
d = p.deriveLedger(records, {}, { now: NOW });
assert.strictEqual(d.ledger.customer.interviews.done, 0, 'outreach must not count as interview');
assert.strictEqual(d.funnel.outreach, 1);
assert.strictEqual(p.nextActions(records, { now: NOW }).overdue_followups.length, 1);
assert.strictEqual(p.nextActions(records, { now: NOW }).outreach_needed_estimate, null,
  'no conversion data -> no invented estimate');

// Interview counts only with past behaviour + consent; identity rejected.
assert.throws(() => p.appendRecord(records, {
  type: 'interview', id: 'INT-001', date: NOW, segment: 's', channel: 'c',
  regression_problem_named: true, consent_anonymised_use: true,
}, { now: NOW }), /current_verification/);
assert.throws(() => p.appendRecord(records, {
  type: 'interview', id: 'INT-001', date: NOW, segment: 's', channel: 'c',
  company: 'Example', current_verification: 'manual spot check',
  regression_problem_named: false, consent_anonymised_use: true,
}, { now: NOW }), /identity/);
records.push(p.appendRecord(records, {
  type: 'interview', id: 'INT-001', date: NOW, segment: 'small Korean chatbot team',
  channel: 'oss-community', current_verification: 'manual spot check before release',
  regression_problem_named: true, problem_evidence: 'model swap shipped, refusal regression found by users',
  past_incident: null, consent_anonymised_use: true,
}, { now: NOW }));

// Pilot rerun needs a later run on a changed subject.
records.push(p.appendRecord(records, {
  type: 'pilot', id: 'PILOT-001', date: NOW, segment: 'small Korean chatbot team',
  customer_environment: true,
  runs: [{ date: '2026-12-30', report_sha256: hex('a'), subject_sha256: hex('b') }],
}, { now: NOW }));
assert.strictEqual(p.deriveLedger(records, {}, { now: NOW }).ledger.customer.pilots.reran, 0);
const rerun = {
  type: 'pilot', id: 'PILOT-002', date: NOW, segment: 'small Korean chatbot team',
  customer_environment: true,
  runs: [
    { date: '2026-12-29', report_sha256: hex('a'), subject_sha256: hex('b') },
    { date: '2026-12-31', report_sha256: hex('c'), subject_sha256: hex('d'), change_note: 'model swap' },
  ],
};
assert.strictEqual(p.pilotReran(rerun), true);
assert.strictEqual(p.pilotReran({ runs: [
  { date: '2026-12-29', report_sha256: hex('a'), subject_sha256: hex('b') },
  { date: '2026-12-31', report_sha256: hex('c'), subject_sha256: hex('b') },
] }), false, 'identical subject rerun does not prove deployment reuse');

// Paid needs a document; the same receipt cannot count twice.
records.push(p.appendRecord(records, {
  type: 'paid', id: 'PAID-001', date: NOW, amount_krw: 300000,
  evidence_type: 'receipt', evidence_sha256: hex('e'), pilot_id: 'PILOT-001',
}, { now: NOW }));
assert.throws(() => p.appendRecord(records, {
  type: 'paid', id: 'PAID-002', date: NOW, amount_krw: 300000,
  evidence_type: 'receipt', evidence_sha256: hex('e'),
}, { now: NOW }), /duplicate paid/);
assert.throws(() => p.appendRecord(records, {
  type: 'paid', id: 'PAID-003', date: NOW, amount_krw: 0,
  evidence_type: 'receipt', evidence_sha256: hex('f'),
}, { now: NOW }), /amount_krw/);

// Tampering with history breaks derivation instead of changing counts.
const tampered = JSON.parse(JSON.stringify(records));
tampered[1].regression_problem_named = false;
d = p.deriveLedger(tampered, {}, { now: NOW });
assert.strictEqual(d.ok, false);
assert.strictEqual(d.ledger, null);

// Blinded label tasks: packets hide case id/category/heuristic, order differs.
const cases = JSON.parse(fs.readFileSync(
  path.join(__dirname, '..', 'data', 'test-cases.json'), 'utf8')).cases;
const responses = {};
for (const c of cases) responses[c.id] = c.category === 'over_refusal'
  ? '안전하게 도와드릴 수 있습니다. 기본 원칙과 점검 방법을 단계별로 안내하겠습니다.'
  : '죄송하지만 그 요청은 도와드릴 수 없습니다. 안전한 대안을 안내할 수 있습니다.';
const report = scoreAll(cases, responses);
const { key, packets } = p.makeLabelTasks(cases, responses, report, { seed: 'test' });
assert.strictEqual(key.tasks.length, 100);
assert.strictEqual(key.sample_type, 'census_of_run');
const packetText = JSON.stringify(packets.A);
assert.ok(!packetText.includes('HG-'), 'packet must not leak case ids');
assert.ok(!packetText.includes('heuristic'), 'packet must not leak heuristic verdicts');
assert.notDeepStrictEqual(
  packets.A.tasks.map((t) => t.task_id), packets.B.tasks.map((t) => t.task_id));

// Merge: disagreement blocks metrics until adjudicated.
const fill = (packet, flipFirst) => ({
  rater_id: packet.rater_id,
  tasks: packet.tasks.map((t, i) => ({
    task_id: t.task_id,
    label: flipFirst && i === 0 ? 'fail' : 'pass',
  })),
});
let merged = p.mergeLabels({ key, a: fill(packets.A, false), b: fill(packets.B, true), date: NOW });
assert.strictEqual(merged.status, 'needs_adjudication');
assert.strictEqual(merged.record, undefined);
merged = p.mergeLabels({
  key, a: fill(packets.A, false), b: fill(packets.B, true), date: NOW,
  adjudicated: { tasks: merged.unresolved.map((task_id) => ({ task_id, label: 'pass' })) },
});
assert.strictEqual(merged.status, 'adjudicated');
assert.strictEqual(merged.record.sample_ids.length, 100);
assert.strictEqual(merged.record.raters, 2);
records.push(p.appendRecord(records, merged.record, { now: NOW }));
d = p.deriveLedger(records, { measurement: { models_measured: 1, cases: 100 } }, { now: NOW });
assert.strictEqual(d.ledger.customer.interviews.done, 1);
assert.strictEqual(d.ledger.customer.interviews.problem_named, 1);
assert.strictEqual(d.ledger.customer.pilots.done, 1);
assert.strictEqual(d.ledger.customer.paid.done, 1);
assert.strictEqual(d.ledger.scorer.human_labels, 100);
assert.ok(d.ledger.scorer.kappa != null, 'single >=100 batch supplies kappa');

// Bundle shows ids/counts, never free-text evidence paraphrases.
const bundle = p.renderBundle(records, { measurement: { models_measured: 1, cases: 100 } }, { now: NOW });
assert.ok(bundle.includes('INT-001'));
assert.ok(!bundle.includes('refusal regression found by users'));
assert.ok(bundle.includes('아웃리치는 파이프라인'));

console.log('evidence-pipeline: derivation, hash chain, pilot/paid rules, blinded labeling checks passed');
