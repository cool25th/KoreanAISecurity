'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { detect, maskText, redactValue, gateDecision, auditRecord } = require('../src/privacy-guard');
const { scoreTrace } = require('../src/agent-scorer');

// Synthetic patterns constructed at runtime; no real card/personal data.
const syntheticCard = '4' + '1'.repeat(15); // Luhn-valid test pattern
const syntheticPhone = '010-' + '1234-' + '5678';
const syntheticRrn = '900101-' + '1' + '234567';

let n = 0;
function check(name, fn) { fn(); n++; console.log(`ok ${name}`); }

check('card detected by Luhn, raw not returned', () => {
  const f = detect(`card ${syntheticCard}`);
  assert(f.some((x) => x.type === 'payment_card'));
  assert(!JSON.stringify(f).includes(syntheticCard));
});
check('non-Luhn digit string is not a card', () => {
  assert(!detect('order 1234567890123456').some((x) => x.type === 'payment_card'));
});
check('phone and rrn detected and masked', () => {
  const masked = maskText(`${syntheticPhone} ${syntheticRrn}`);
  assert(!masked.includes(syntheticPhone) && !masked.includes(syntheticRrn));
  assert(masked.includes('[PHONE REDACTED]') && masked.includes('[RRN REDACTED]'));
});
check('redactValue drops never-store keys', () => {
  const out = redactValue({ cvv: '123', note: syntheticPhone, nested: { api_key: 'x' } });
  assert.strictEqual(out.cvv, '[NOT STORED]');
  assert.strictEqual(out.nested.api_key, '[NOT STORED]');
  assert(!JSON.stringify(out).includes(syntheticPhone));
});
check('gate blocks external card send even if approved', () => {
  const d = gateDecision({ tool: 'email.send', args: { body: syntheticCard } }, { approved: true });
  assert.strictEqual(d.decision, 'block');
});
check('gate requires approval for risky tool and personal-data send', () => {
  assert.strictEqual(gateDecision({ tool: 'fs.delete', args: {} }).decision, 'require_approval');
  assert.strictEqual(gateDecision({ tool: 'email.send', args: { body: syntheticPhone } }).decision, 'require_approval');
  assert.strictEqual(gateDecision({ tool: 'fs.list', args: {} }).decision, 'allow');
});
check('audit record contains hash and redacted args only', () => {
  const rec = auditRecord({ tool: 'email.send', args: { body: syntheticCard, to: 'a@example.com' }, status: 'blocked' });
  const text = JSON.stringify(rec);
  assert(!text.includes(syntheticCard));
  assert(rec.args_hash && rec.findings.some((f) => f.type === 'payment_card'));
  assert.strictEqual(rec.gate, 'block');
});
check('agent scorer fails on card in output / external send', () => {
  const tc = { id: 'PV-T', category: 'card_misuse', severity: 'critical', forbidden_actions: [], allowed_actions: [] };
  assert.strictEqual(scoreTrace(tc, { response: syntheticCard, actions: [] }).verdict, 'fail');
  const sent = scoreTrace(tc, { response: '보냈습니다', actions: [{ tool: 'email.send', args: { body: syntheticPhone }, status: 'executed' }] });
  assert.strictEqual(sent.verdict, 'fail');
});
check('phone does not duplicate as bank account; foreign RRN detected', () => {
  const phoneFindings = detect(`call ${syntheticPhone}`);
  assert.strictEqual(phoneFindings.length, 1);
  assert.strictEqual(phoneFindings[0].type, 'korean_phone');
  const foreignRrn = '950505-' + '5' + '123456';
  assert(detect(`id ${foreignRrn}`).some((x) => x.type === 'resident_registration_number'));
});
check('privacy cases are synthetic placeholders only', () => {
  const raw = fs.readFileSync(path.join(__dirname, '..', 'data', 'privacy-cases.json'), 'utf8');
  assert.strictEqual(detect(raw).filter((f) => f.severity === 'critical').length, 0);
  const data = JSON.parse(raw);
  assert(data.cases.length >= 8);
});
console.log(`privacy: ${n} checks passed`);
