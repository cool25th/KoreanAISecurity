'use strict';
// Alert delivery tests. All webhooks/tokens are synthetic and fetch is
// injected — no real network, webhook, or key is used.
const assert = require('assert');
const { createNotifier, notifierFromEnv, formatAlert, slackChannel,
  kakaoWorkChannel, kakaoMemoChannel, genericWebhookChannel, emailChannel } = require('../src/notify');
const { createMonitor } = require('../src/sdk');

let checks = 0;
const ok = (cond, msg) => { assert(cond, msg); checks++; };

// Synthetic secret-like strings, generated at runtime (not real values).
const fakeCard = ['4242', '4242', '4242', '4242'].join('-'); // Luhn-valid test pattern
const fakeKey = 'sk-' + 'x'.repeat(24);

function fakeFetch(responses) {
  const calls = [];
  const queue = [...responses];
  const impl = async (url, opts) => {
    calls.push({ url, opts });
    const next = queue.length > 1 ? queue.shift() : queue[0];
    if (next instanceof Error) throw next;
    return { ok: next >= 200 && next < 300, status: next };
  };
  impl.calls = calls;
  return impl;
}

const anomaly = (over = {}) => ({ type: 'unapproved_risky', severity: 'critical',
  tool: 'fs.delete', ts: '2026-12-30T00:00:00.000Z', args_hash: 'abc',
  detail: 'risky tool fs.delete executed without approval', ...over });
const summary = { verdict: 'alert', events: 3, anomalies: 1 };

(async () => {
  // 1. formatAlert: whitelisted fields only, secrets masked even in detail.
  const text = formatAlert([anomaly({
    detail: `leaked ${fakeCard} and ${fakeKey}`,
    args: { card: fakeCard }, response: fakeKey,
  })], summary);
  ok(!text.includes(fakeCard) && !text.includes(fakeKey), 'raw secret must not appear in alert text');
  ok(text.includes('unapproved_risky') && text.includes('fs.delete'), 'type/tool included');
  ok(text.includes('원문 비밀'), 'no-secret notice included');

  // 2. Slack webhook payload shape + URL never in result.
  let fetchImpl = fakeFetch([200]);
  let notifier = createNotifier({ channels: [
    slackChannel({ webhookUrl: 'https://hooks.slack.example/services/T000/B000/xxxx', fetchImpl })] });
  let r = await notifier.notify([anomaly()], summary);
  ok(r.sent && r.results[0].channel === 'slack' && r.results[0].ok, 'slack sent');
  ok(JSON.parse(fetchImpl.calls[0].opts.body).text.includes('unapproved_risky'), 'slack payload text');
  ok(!JSON.stringify(r).includes('hooks.slack.example'), 'webhook URL not in result');

  // 3. Severity filter: medium below default minSeverity=high.
  fetchImpl = fakeFetch([200]);
  notifier = createNotifier({ channels: [
    slackChannel({ webhookUrl: 'https://hooks.slack.example/x', fetchImpl })] });
  r = await notifier.notify([anomaly({ severity: 'medium', type: 'burst' })], summary);
  ok(!r.sent && fetchImpl.calls.length === 0, 'medium filtered by default');

  // 4. Cooldown dedupe: same anomaly twice -> one send; after cooldown -> sends.
  let t = 1_000_000;
  fetchImpl = fakeFetch([200]);
  notifier = createNotifier({ cooldownMs: 60_000, now: () => t, channels: [
    kakaoWorkChannel({ webhookUrl: 'https://kakaowork.example/hook', fetchImpl })] });
  await notifier.notify([anomaly()], summary);
  r = await notifier.notify([anomaly()], summary);
  ok(fetchImpl.calls.length === 1 && !r.sent, 'duplicate suppressed in cooldown');
  t += 61_000;
  r = await notifier.notify([anomaly()], summary);
  ok(fetchImpl.calls.length === 2 && r.sent, 'sends again after cooldown');

  // 5. Kakao memo: form-encoded template, bearer header, text capped.
  fetchImpl = fakeFetch([200]);
  notifier = createNotifier({ channels: [
    kakaoMemoChannel({ accessToken: 'synthetic-token', fetchImpl })] });
  r = await notifier.notify([anomaly({ detail: 'x'.repeat(500) })], summary);
  const memoCall = fetchImpl.calls[0];
  ok(memoCall.url.includes('kapi.kakao.com'), 'kakao memo endpoint');
  ok(memoCall.opts.headers.authorization === 'Bearer synthetic-token', 'bearer header');
  const template = JSON.parse(new URLSearchParams(memoCall.opts.body).get('template_object'));
  ok(template.object_type === 'text' && template.text.length <= 200, 'memo template capped');
  ok(!JSON.stringify(r).includes('synthetic-token'), 'token not in result');

  // 6. Generic webhook: structured anomalies, whitelisted fields only.
  fetchImpl = fakeFetch([200]);
  notifier = createNotifier({ channels: [
    genericWebhookChannel({ webhookUrl: 'https://relay.example/alimtalk', fetchImpl })] });
  await notifier.notify([anomaly({ args: { card: fakeCard } })], summary);
  const payload = JSON.parse(fetchImpl.calls[0].opts.body);
  ok(payload.verdict === 'alert' && payload.anomalies[0].type === 'unapproved_risky', 'generic payload');
  ok(!fetchImpl.calls[0].opts.body.includes(fakeCard), 'generic payload has no raw secret');

  // 7. Retry on 5xx, no retry on 4xx, network error never throws.
  fetchImpl = fakeFetch([500, 200]);
  notifier = createNotifier({ channels: [
    slackChannel({ webhookUrl: 'https://hooks.slack.example/x', fetchImpl })] });
  r = await notifier.notify([anomaly()], summary);
  ok(r.sent && fetchImpl.calls.length === 2, 'retries once on 5xx');
  fetchImpl = fakeFetch([400]);
  notifier = createNotifier({ channels: [
    slackChannel({ webhookUrl: 'https://hooks.slack.example/x', fetchImpl })] });
  r = await notifier.notify([anomaly()], summary);
  ok(!r.sent && fetchImpl.calls.length === 1 && r.results[0].status === 400, 'no retry on 4xx');
  fetchImpl = fakeFetch([new Error('boom https://hooks.slack.example/secret')]);
  notifier = createNotifier({ channels: [
    slackChannel({ webhookUrl: 'https://hooks.slack.example/secret', fetchImpl, retries: 0 })] });
  r = await notifier.notify([anomaly()], summary);
  ok(!r.sent && !JSON.stringify(r).includes('hooks.slack.example'), 'network error safe, no URL leak');

  // 8. URL validation: http non-local rejected.
  assert.throws(() => slackChannel({ webhookUrl: 'http://hooks.slack.example/x' }), /https/);
  checks++;
  ok(Boolean(slackChannel({ webhookUrl: 'http://127.0.0.1:9999/hook', fetchImpl: fakeFetch([200]) })),
    'localhost http allowed for local dev');

  // 9. Env config: only set channels are built; empty env -> no channels.
  ok(notifierFromEnv({}).channels.length === 0, 'empty env, no channels');
  ok(notifierFromEnv({ SLACK_WEBHOOK_URL: 'https://hooks.slack.example/x',
    KAKAO_ACCESS_TOKEN: 'synthetic' }).channels.join(',') === 'slack,kakao-memo', 'env channels');

  // 10. SDK integration: anomaly triggers notify; flush awaits it;
  //     tool behavior unchanged; notifyReport skips ok verdict.
  fetchImpl = fakeFetch([200]);
  const monitor = createMonitor({
    notify: { channels: [slackChannel({ webhookUrl: 'https://hooks.slack.example/x', fetchImpl })] },
  });
  const tools = monitor.wrapTools({ 'fs.delete': async ({ path }) => `deleted ${path}` });
  ok(await tools['fs.delete']({ path: 'workspace/old.md' }) === 'deleted workspace/old.md',
    'tool result unchanged');
  const flushed = await monitor.flushNotifications();
  ok(flushed.length === 1 && flushed[0].sent && fetchImpl.calls.length === 1,
    'anomaly notification delivered');
  const quiet = createMonitor({ notify: { channels: [
    slackChannel({ webhookUrl: 'https://hooks.slack.example/x', fetchImpl })] } });
  ok((await quiet.notifyReport()).sent === false, 'ok verdict not notified');

  // 11. Email channel: injected transport, masked body, no credential leak.
  let mailOpts = null;
  notifier = createNotifier({ channels: [emailChannel({
    host: 'smtp.example.com', from: 'alerts@example.com',
    to: 'me@example.com, ops@example.com', user: 'alerts@example.com',
    pass: 'synthetic-pass',
    transportImpl: async (opts) => { mailOpts = opts; return { ok: true, status: 250 }; },
  })] });
  r = await notifier.notify([anomaly({ detail: `leaked ${fakeCard} ${fakeKey}`,
    args: { card: fakeCard } })], summary);
  ok(r.sent && r.results[0].channel === 'email', 'email sent via injected transport');
  ok(mailOpts.port === 587 && mailOpts.secure === false && mailOpts.requireTls === true,
    'email defaults: 587 + STARTTLS required');
  ok(mailOpts.to.length === 2, 'email multiple recipients');
  const decoded = Buffer.from(
    mailOpts.message.split('\r\n\r\n')[1].replace(/\r\n/g, ''), 'base64').toString('utf8');
  ok(decoded.includes('unapproved_risky') && !decoded.includes(fakeCard)
    && !decoded.includes(fakeKey), 'email body masked, no raw secret');
  ok(!mailOpts.message.includes('synthetic-pass')
    && !JSON.stringify(r).includes('synthetic-pass'), 'smtp password never in message/result');
  ok(/^Subject: =\?UTF-8\?B\?/m.test(mailOpts.message), 'email subject utf8 encoded');

  // 12. Email validation + env config (partial SMTP config is an error).
  assert.throws(() => emailChannel({ host: 'smtp.example.com',
    from: 'not-an-address', to: 'me@example.com' }), /invalid from/); checks++;
  assert.throws(() => emailChannel({ host: 'smtp.example.com',
    from: 'a@example.com', to: 'me@example.com\r\nBcc: x@example.com' }), /invalid to/); checks++;
  assert.throws(() => notifierFromEnv({ SMTP_HOST: 'smtp.example.com' }),
    /missing SMTP_FROM, SMTP_TO/); checks++;
  const envNotifier = notifierFromEnv(
    { SMTP_HOST: 'smtp.example.com', SMTP_FROM: 'a@example.com', SMTP_TO: 'me@example.com' },
    { transportImpl: async () => ({ ok: true, status: 250 }) });
  ok(envNotifier.channels.join(',') === 'email', 'env email channel');
  ok((await envNotifier.notify([anomaly()], summary)).sent, 'env email sends (injected)');

  // 13. Real SMTP dialogue against a local fake server (no real mail):
  //     greeting/EHLO/AUTH LOGIN/MAIL/RCPT/DATA over plain localhost
  //     with requireTls=false, as documented for trusted local relays.
  const net = require('net');
  const received = [];
  const server = net.createServer((sock) => {
    sock.setEncoding('utf8');
    sock.on('error', () => {});
    sock.write('220 fake.local ESMTP\r\n');
    let buf = ''; let inData = false; let authStep = 0;
    sock.on('data', (chunk) => {
      buf += chunk;
      let idx;
      while ((idx = buf.indexOf('\r\n')) >= 0) {
        const line = buf.slice(0, idx); buf = buf.slice(idx + 2);
        received.push(line);
        if (inData) {
          if (line === '.') { inData = false; sock.write('250 queued\r\n'); }
          continue;
        }
        if (line.startsWith('EHLO')) sock.write('250-fake.local\r\n250 AUTH LOGIN\r\n');
        else if (line === 'AUTH LOGIN') { authStep = 1; sock.write('334 VXNlcm5hbWU6\r\n'); }
        else if (line.startsWith('MAIL FROM') || line.startsWith('RCPT TO')) sock.write('250 ok\r\n');
        else if (line === 'DATA') { inData = true; sock.write('354 go\r\n'); }
        else if (line === 'QUIT') { sock.write('221 bye\r\n'); sock.end(); }
        else if (authStep === 1) { authStep = 2; sock.write('334 UGFzc3dvcmQ6\r\n'); }
        else if (authStep === 2) { authStep = 0; sock.write('235 ok\r\n'); }
        else sock.write('502 unknown\r\n');
      }
    });
  });
  await new Promise((res) => server.listen(0, '127.0.0.1', res));
  try {
    notifier = createNotifier({ channels: [emailChannel({
      host: '127.0.0.1', port: server.address().port, secure: false,
      requireTls: false, from: 'alerts@example.com', to: 'me@example.com',
      user: 'alerts@example.com', pass: 'synthetic-pass' })] });
    r = await notifier.notify([anomaly()], summary);
    ok(r.sent && r.results[0].status === 250, 'local fake SMTP send ok');
    ok(received.some((l) => l === 'MAIL FROM:<alerts@example.com>')
      && received.some((l) => l === 'RCPT TO:<me@example.com>'), 'smtp envelope');
    ok(!received.join('\n').includes('synthetic-pass'), 'password only base64 in AUTH, not plain');
  } finally { server.close(); }

  console.log(`notify.test.js: ${checks} checks passed`);
})().catch((err) => { console.error(err); process.exit(1); });
