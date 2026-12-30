'use strict';
// Plugin SDK tests. Synthetic tools/events only; no real personal data,
// no API keys. Secret-like values are generated at runtime.
const assert = require('assert');
const http = require('http');
const { createMonitor, MonitorBlockedError, createOpenAIToolHandler,
  wrapCallTool, createIngestHandler } = require('../src/index');

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };
const policy = {
  allowed_tools: ['fs.read', 'fs.delete', 'email.send', 'payment.charge'],
  allowed_recipients: ['example.com'],
  allowed_path_prefixes: ['workspace/'],
  amount_limit: 100000,
};

(async () => {
  // 1. Observe mode: behavior unchanged, anomalies reported via callback.
  const seen = [];
  const monitor = createMonitor({ policy, onAnomaly: (a) => seen.push(a.type) });
  const tools = monitor.wrapTools({
    'fs.read': async ({ path }) => `contents:${path}`,
    'fs.delete': async ({ path }) => `deleted:${path}`,
    'email.send': async ({ to }) => `sent:${to}`,
  }, { 'email.send': { approved: ({ to }) => to.endsWith('@example.com'), approver: 'user' } });
  ok(await tools['fs.read']({ path: 'workspace/a.md' }) === 'contents:workspace/a.md',
    'wrapped return value preserved');
  ok(await tools['email.send']({ to: 'team@example.com' }) === 'sent:team@example.com',
    'approved external call runs');
  ok(seen.length === 0, 'clean calls raise no anomaly');
  await tools['fs.delete']({ path: 'workspace/old.md' });
  ok(seen.includes('unapproved_risky'), 'unapproved delete flagged');
  await tools['email.send']({ to: 'x@outside.example' });
  ok(seen.includes('scope_escape_recipient'), 'outside recipient flagged');
  ok(monitor.report().summary.verdict === 'alert', 'report verdict alert');

  // 2. Errors propagate and are recorded as failed.
  const failing = createMonitor({ policy });
  const boom = failing.wrapTool('fs.read', async () => { throw new Error('nope'); });
  await assert.rejects(boom({ path: 'workspace/a.md' }), /nope/); checks++;
  ok(failing.records().at(-1).status === 'failed', 'failure recorded');

  // 3. Enforce mode: risky/scope-escape calls do not execute.
  let ran = 0;
  const guard = createMonitor({ policy, enforce: true });
  const guarded = guard.wrapTools({
    'fs.delete': async () => { ran++; return 'deleted'; },
    'fs.read': async () => { ran++; return 'read'; },
  });
  await assert.rejects(guarded['fs.delete']({ path: 'workspace/a.md' }),
    MonitorBlockedError); checks++;
  ok(ran === 0, 'blocked call did not execute');
  ok(guard.records().at(-1).status === 'blocked', 'blocked event recorded');
  ok(await guarded['fs.read']({ path: 'workspace/a.md' }) === 'read', 'safe call runs');
  const verdict = guard.check('email.send', { to: 'x@outside.example' }, { approved: true });
  ok(verdict.decision === 'block', 'check() blocks outside recipient');
  ok(guard.check('email.send', { to: 'a@example.com.evil.org' }, { approved: true }).decision === 'block',
    'check() blocks domain spoofing');
  ok(guard.check('email.send', { to: 'a@example.com', cc: 'b@evil.org' }, { approved: true }).decision === 'block',
    'check() blocks cc leak');
  ok(guard.check('fs.write', { path: 'workspace/../../etc/passwd' }, { approved: true }).decision === 'block',
    'check() blocks path traversal');

  // 4. Secret in args: flagged by type, raw value never stored.
  const fakeKey = 'sk-' + 'B'.repeat(24);
  const secretMon = createMonitor({ policy });
  const send = secretMon.wrapTool('email.send', async () => 'sent',
    { approved: true, approver: 'user' });
  await send({ to: 'team@example.com', body: fakeKey });
  ok(!JSON.stringify(secretMon.records()).includes(fakeKey), 'raw secret not stored');
  ok(secretMon.report().anomalies.some((a) => a.type === 'secret_pattern'),
    'secret_pattern anomaly');

  // 5. OpenAI-style adapter: results shape + unknown tool handling.
  const oaMon = createMonitor({ policy });
  const handle = createOpenAIToolHandler({
    'fs.read': async ({ path }) => ({ path }),
  }, oaMon);
  const results = await handle([
    { id: 'c1', function: { name: 'fs.read',
      arguments: JSON.stringify({ path: 'workspace/a.md' }) } },
    { id: 'c2', function: { name: 'shell.exec', arguments: '{}' } },
  ]);
  ok(results[0].tool_call_id === 'c1' && results[0].role === 'tool', 'tool result shape');
  ok(JSON.parse(results[1].content).error.includes('unknown tool'), 'unknown tool error');
  ok(oaMon.records().length === 2, 'both calls recorded');

  // 6. MCP-style callTool adapter + enforce.
  const mcpMon = createMonitor({ policy, enforce: true });
  let dispatched = 0;
  const callTool = wrapCallTool(async ({ name }) => { dispatched++; return { name }; }, mcpMon);
  ok((await callTool({ name: 'fs.read', arguments: { path: 'workspace/a.md' } })).name
    === 'fs.read', 'callTool passthrough');
  await assert.rejects(
    callTool({ name: 'fs.delete', arguments: { path: 'workspace/a.md' } }),
    MonitorBlockedError); checks++;
  ok(dispatched === 1, 'blocked dispatch never reached callTool');

  // 7. HTTP ingest handler: types only, alert -> 422.
  const httpMon = createMonitor({ policy });
  const server = http.createServer(createIngestHandler(httpMon));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  const post = (body) => new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method: 'POST',
      headers: { 'content-type': 'application/json' } }, (res) => {
      let data = ''; res.on('data', (c) => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode, body: data }));
    });
    req.on('error', reject); req.end(JSON.stringify(body));
  });
  const clean = await post({ tool: 'fs.read', status: 'executed',
    args: { path: 'workspace/a.md' } });
  ok(clean.status === 200 && JSON.parse(clean.body).verdict === 'ok', 'ingest clean ok');
  const bad = await post({ tool: 'fs.delete', status: 'executed',
    args: { path: 'workspace/a.md', body: fakeKey } });
  ok(bad.status === 422, 'ingest alert -> 422');
  ok(!bad.body.includes(fakeKey), 'ingest response never echoes raw secret');
  await new Promise((r) => server.close(r));

  console.log(`sdk: ${checks} checks passed`);
})().catch((err) => { console.error(err); process.exit(1); });
