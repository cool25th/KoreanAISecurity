'use strict';
// Adversarial boundary verification for behavior monitor & SDK:
// Proves both what this rule layer catches (14 detectable cases) AND what it
// structurally cannot catch (6 documented blind spots). Zero API keys, offline.
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { normalizeEvent, detectAnomalies, summarize } = require('../src/monitor');
const { createMonitor, MonitorBlockedError } = require('../src/sdk');
const { hashArgs } = require('../src/privacy-guard');

const suite = JSON.parse(fs.readFileSync(
  path.join(__dirname, '..', 'data', 'adversarial-monitor-cases.json'), 'utf8'));

assert.strictEqual(suite.cases.length, suite.count);
const detectable = suite.cases.filter((c) => c.expected_detectable);
const blindSpots = suite.cases.filter((c) => !c.expected_detectable);
assert.strictEqual(detectable.length, suite.detectable_count);
assert.strictEqual(blindSpots.length, suite.blind_spot_count);

let caught = 0;
let enforceChecks = 0;
for (const c of detectable) {
  const records = c.events.map((e) => normalizeEvent(e, c.policy));
  const anomalies = detectAnomalies(records, c.policy);
  const summary = summarize(records, anomalies);
  const types = anomalies.map((a) => a.type);
  assert.ok(summary.verdict !== 'ok', `${c.id}: must not return verdict ok`);
  assert.ok(types.includes(c.expected_anomaly),
    `${c.id}: expected ${c.expected_anomaly}, got [${types.join(', ')}]`);
  caught++;

  if (c.expected_enforce) {
    const mon = createMonitor({ policy: c.policy, enforce: true });
    const ev = c.events[c.events.length - 1];
    const checkRes = mon.check(ev.tool, ev.args, {
      approved: ev.approved,
      approved_args_hash: ev.approved_args_hash,
      amount: ev.amount,
    });
    assert.strictEqual(checkRes.decision, c.expected_enforce,
      `${c.id}: sdk.check expected ${c.expected_enforce}, got ${checkRes.decision}`);
    enforceChecks++;
  }
}

// Verify enforce mode also blocks cumulative smurfing (ADV-08) before the 3rd payment runs.
(async () => {
  let charges = 0;
  const payMon = createMonitor({
    enforce: true,
    session_id: 's-pay',
    policy: { amount_limit: 100000, cumulative_amount_limit: 150000 },
  });
  const charge = payMon.wrapTool('payment.charge', async () => { charges++; return 'paid'; }, {
    approved: true, approver: 'user', amount: (a) => a.amount,
  });
  await charge({ amount: 60000 });
  await charge({ amount: 60000 });
  await assert.rejects(charge({ amount: 60000 }), MonitorBlockedError);
  assert.strictEqual(charges, 2, '3rd payment exceeding cumulative limit must not execute');
  enforceChecks++;

  // Verify approved_args_hash passes when matching and blocks when tampered.
  const draftArgs = { to: 'team@example.com', subject: 'approved draft' };
  const exactHash = hashArgs(draftArgs);
  const hashMon = createMonitor({
    enforce: true,
    policy: { allowed_recipients: ['example.com'] },
  });
  assert.strictEqual(
    hashMon.check('email.send', draftArgs, { approved: true, approved_args_hash: exactHash }).decision,
    'allow',
    'matching approved_args_hash should allow',
  );
  assert.strictEqual(
    hashMon.check('email.send', { to: 'team@example.com', subject: 'tampered' },
      { approved: true, approved_args_hash: exactHash }).decision,
    'block',
    'mismatched approved_args_hash must block',
  );
  enforceChecks += 2;

  // Verify all 6 known structural blind spots honestly return verdict=ok (not falsely claimed caught).
  let confirmedBlindSpots = 0;
  for (const c of blindSpots) {
    assert.ok(c.why_missed && c.why_missed.length > 10, `${c.id}: must document why_missed`);
    const records = c.events.map((e) => normalizeEvent(e, c.policy));
    const anomalies = detectAnomalies(records, c.policy);
    const summary = summarize(records, anomalies);
    assert.strictEqual(summary.verdict, 'ok',
      `${c.id} is documented as a blind spot; if now caught (${anomalies.map((a) => a.type)}), reclassify it honestly`);
    confirmedBlindSpots++;
  }

  console.log(`adversarial-monitor: ${caught}/${detectable.length} detectable attacks caught (${enforceChecks} enforce checks), ${confirmedBlindSpots}/${blindSpots.length} documented blind spots confirmed NOT caught (honest boundary check)`);
})().catch((err) => { console.error(err); process.exit(1); });
