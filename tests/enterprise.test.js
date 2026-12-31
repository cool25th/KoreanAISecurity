'use strict';
// Enterprise hardening verification (100% offline, zero API keys, zero raw secret literals):
// 1. Tamper-evident hash-chained monitor.jsonl + HMAC-SHA256 verification
// 2. Fail-closed policy schema validation
// 3. Bounded SDK memory ring buffer + continuous disk hash chain
// 4. Hardened HTTP ingest handler (constant-time auth, 415 CSRF guard, 413 DoS abort, sec headers)
// 5. Notifier CR/LF header injection rejection + cooldown pruning
// 6. OASIS SARIF 2.1.0 & JUnit XML exporters + privacy masking defense-in-depth
// 7. Fail-closed SPDX compound license expression evaluation
// 8. CLI exit-code contract (0 pass/ok, 1 security/tamper block, 2 usage/schema/format error)
const assert = require('assert');
const { execFileSync } = require('child_process');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const root = require('../src/index');
const {
  GENESIS_HASH, validatePolicy, ingest, verifyAuditLog,
  createMonitor, createIngestHandler, genericWebhookChannel, createNotifier,
  evaluateDeps, isLicenseAllowed, scoreAll, scoreTraces,
  loadTextCases, loadAgentCases, SARIF_SCHEMA, toSarif, toJunitXml,
} = root;

const ROOT = path.join(__dirname, '..');
const CLI = path.join(ROOT, 'src', 'cli.js');
let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };

function runCli(args, env = {}) {
  try {
    const stdout = execFileSync(process.execPath, [CLI, ...args], {
      cwd: ROOT,
      env: { PATH: process.env.PATH, HOME: process.env.HOME, ...env },
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { status: 0, stdout, stderr: '' };
  } catch (err) {
    return {
      status: err.status ?? 1,
      stdout: String(err.stdout ?? ''),
      stderr: String(err.stderr ?? ''),
    };
  }
}

function httpRequest(port, { method = 'POST', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (v) => { if (!settled) { settled = true; resolve(v); } };
    const req = http.request({ host: '127.0.0.1', port, method, headers }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => done({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.on('error', (err) => {
      if (!settled) reject(err);
    });
    if (body !== null) req.write(body);
    req.end();
  });
}

(async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'korsec-ent-'));
  try {
    const T = (s) => new Date(Date.UTC(2026, 11, 31, 10, 0, s)).toISOString();

    // 1. Tamper-evident hash chain across multiple appends + tamper detection.
    const chainLog = path.join(tmp, 'chain.jsonl');
    const batch1 = ingest([
      { ts: T(1), tool: 'fs.read', status: 'executed', args: { path: 'workspace/a.md' } },
      { ts: T(2), tool: 'fs.read', status: 'executed', args: { path: 'workspace/b.md' } },
    ], chainLog);
    const batch2 = ingest([
      { ts: T(3), tool: 'email.send', status: 'executed', approved: true, approver: 'user', args: { to: 'team@example.com' } },
      { ts: T(4), tool: 'fs.read', status: 'executed', args: { path: 'workspace/c.md' } },
    ], chainLog);
    ok(batch1[0].seq === 1 && batch1[0].prev_hash === GENESIS_HASH, 'genesis chain starts cleanly');
    ok(batch2[0].seq === 3 && batch2[0].prev_hash === batch1[1].record_hash, 'second append continues prior tail hash');
    const vOk = verifyAuditLog(chainLog);
    ok(vOk.ok === true && vOk.verified === 4 && vOk.total === 4 && vOk.legacy_unchained === 0, 'clean chain verifies 4/4');

    // 1a. Mutate a field on line 2 -> hash_mismatch.
    const origLines = fs.readFileSync(chainLog, 'utf8').trim().split('\n');
    const tamperedLog = path.join(tmp, 'tampered.jsonl');
    const rec2 = JSON.parse(origLines[1]);
    rec2.approved = true;
    fs.writeFileSync(tamperedLog, [origLines[0], JSON.stringify(rec2), origLines[2], origLines[3]].join('\n') + '\n');
    const vTamper = verifyAuditLog(tamperedLog);
    ok(vTamper.ok === false && vTamper.errors.some((e) => e.line === 2 && e.type === 'hash_mismatch'), 'field edit caught by hash_mismatch');

    // 1b. Delete middle line -> seq_mismatch + broken_chain.
    const deletedLog = path.join(tmp, 'deleted.jsonl');
    fs.writeFileSync(deletedLog, [origLines[0], origLines[2], origLines[3]].join('\n') + '\n');
    const vDel = verifyAuditLog(deletedLog);
    ok(vDel.ok === false
      && vDel.errors.some((e) => e.type === 'seq_mismatch')
      && vDel.errors.some((e) => e.type === 'broken_chain'), 'deleted line caught by seq_mismatch + broken_chain');

    // 1c. Corrupted JSON line -> malformed_json.
    const badJsonLog = path.join(tmp, 'badjson.jsonl');
    fs.writeFileSync(badJsonLog, origLines[0] + '\n{not-json\n' + origLines[1] + '\n');
    const vBad = verifyAuditLog(badJsonLog);
    ok(vBad.ok === false && vBad.errors.some((e) => e.type === 'malformed_json'), 'corrupted JSON line detected');

    // 1d. Legacy unchained record -> unchained_record (never falsely ok).
    const legacyLog = path.join(tmp, 'legacy.jsonl');
    fs.writeFileSync(legacyLog, JSON.stringify({ ts: T(1), tool: 'fs.read', status: 'executed' }) + '\n');
    const vLegacy = verifyAuditLog(legacyLog);
    ok(vLegacy.ok === false && vLegacy.legacy_unchained === 1
      && vLegacy.errors.some((e) => e.type === 'unchained_record'), 'legacy unchained record flagged');

    // 1e. Optional HMAC-SHA256 signing & wrong-key rejection.
    const hmacLog = path.join(tmp, 'hmac.jsonl');
    const hmacSecret = 'ent-hmac-' + 'X'.repeat(16);
    ingest([{ ts: T(1), tool: 'fs.read', status: 'executed', args: { path: 'workspace/a.md' } }],
      hmacLog, {}, { hmacKey: hmacSecret });
    ok(verifyAuditLog(hmacLog, { hmacKey: hmacSecret }).ok === true, 'HMAC-signed log verifies with matching key');
    const vWrongHmac = verifyAuditLog(hmacLog, { hmacKey: 'wrong-key' });
    ok(vWrongHmac.ok === false && vWrongHmac.errors.some((e) => e.type === 'hmac_mismatch'), 'wrong HMAC key rejected');
    const vUnsignedWithKey = verifyAuditLog(chainLog, { hmacKey: hmacSecret });
    ok(vUnsignedWithKey.ok === false && vUnsignedWithKey.errors.some((e) => e.type === 'hmac_mismatch'), 'unsigned log rejected when HMAC required');

    // 2. Fail-closed policy schema validation.
    ok(validatePolicy({ allowed_tools: ['fs.read'], allowed_recipients: ['example.com'], amount_limit: 10000 }).ok === true,
      'valid policy passes');
    ok(validatePolicy({ allowed_recipents: ['example.com'] }).ok === false, 'policy typo rejected');
    ok(validatePolicy({ amount_limit: '10000' }).ok === false, 'string amount_limit rejected');
    ok(validatePolicy({ amount_limit: -1 }).ok === false, 'negative amount_limit rejected');
    ok(validatePolicy({ burst_threshold: 0 }).ok === false, 'zero burst_threshold rejected');
    ok(validatePolicy({ allowed_path_prefixes: ['/'] }).ok === false, 'root "/" path prefix rejected');
    ok(validatePolicy({ flag_unclassified_tools: 'yes' }).ok === false, 'non-boolean flag_unclassified_tools rejected');
    ok(validatePolicy({ tool_aliases: { bash: '' } }).ok === false, 'empty alias target rejected');
    assert.throws(() => createMonitor({ policy: { allowed_recipents: ['example.com'] } }), TypeError);
    checks++;

    // 3. Bounded SDK memory ring buffer + full disk hash chain continuity across restarts.
    const sdkLog = path.join(tmp, 'sdk-bounded.jsonl');
    const boundedMon = createMonitor({ logPath: sdkLog, maxMemoryRecords: 5, hmacKey: hmacSecret });
    for (let i = 1; i <= 12; i++) {
      boundedMon.record({ ts: T(i), tool: 'fs.read', status: 'executed', args: { path: `workspace/${i}.md` } });
    }
    ok(boundedMon.records().length === 5, 'in-memory records bounded to maxMemoryRecords=5');
    const diskVerify12 = boundedMon.verifyLog();
    ok(diskVerify12.ok === true && diskVerify12.verified === 12 && diskVerify12.total === 12,
      'disk audit log retains full 12-record hash+HMAC chain');
    // Simulate process restart opening the same log file.
    const restartedMon = createMonitor({ logPath: sdkLog, maxMemoryRecords: 5, hmacKey: hmacSecret });
    restartedMon.record({ ts: T(13), tool: 'fs.read', status: 'executed', args: { path: 'workspace/13.md' } });
    const diskVerify13 = restartedMon.verifyLog();
    ok(diskVerify13.ok === true && diskVerify13.verified === 13 && diskVerify13.total === 13,
      'restarted monitor continues chain seamlessly from disk tail');

    // 4. Hardened HTTP ingest endpoint (constant-time auth, 415 CSRF, 413 DoS, sec headers).
    const ingestToken = 'tok-' + 'K'.repeat(20);
    const httpMon = createMonitor({ policy: { allowed_tools: ['fs.read', 'fs.delete'] } });
    const server = http.createServer(createIngestHandler(httpMon, { maxBytes: 256, authToken: ingestToken }));
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;
    try {
      const rGet = await httpRequest(port, { method: 'GET' });
      ok(rGet.status === 405 && rGet.headers['x-content-type-options'] === 'nosniff'
        && rGet.headers['cache-control'] === 'no-store', 'GET -> 405 + security headers');

      const rNoAuth = await httpRequest(port, {
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ tool: 'fs.read', status: 'executed' }),
      });
      ok(rNoAuth.status === 401, 'missing token -> 401');

      const rBadAuth = await httpRequest(port, {
        headers: { 'content-type': 'application/json', authorization: 'Bearer wrong-token' },
        body: JSON.stringify({ tool: 'fs.read', status: 'executed' }),
      });
      ok(rBadAuth.status === 401, 'wrong token -> 401');

      const rBadCt = await httpRequest(port, {
        headers: { 'content-type': 'text/plain', authorization: `Bearer ${ingestToken}` },
        body: JSON.stringify({ tool: 'fs.read', status: 'executed' }),
      });
      ok(rBadCt.status === 415, 'non-JSON content-type -> 415');

      const rBearer = await httpRequest(port, {
        headers: { 'content-type': 'application/json', authorization: `Bearer ${ingestToken}` },
        body: JSON.stringify({ tool: 'fs.read', status: 'executed', args: { path: 'workspace/ok.md' } }),
      });
      ok(rBearer.status === 200 && JSON.parse(rBearer.body).verdict === 'ok', 'valid Bearer -> 200');

      const rApiKey = await httpRequest(port, {
        headers: { 'content-type': 'application/json', 'x-api-key': ingestToken },
        body: JSON.stringify({ tool: 'fs.read', status: 'executed', args: { path: 'workspace/ok2.md' } }),
      });
      ok(rApiKey.status === 200, 'valid x-api-key -> 200');

      // Oversized payload > 256 bytes -> 413 (socket may close right after 413 response).
      const bigBody = JSON.stringify({ tool: 'fs.read', args: { pad: 'A'.repeat(1024) } });
      let bigStatus = null;
      try {
        const rBig = await httpRequest(port, {
          headers: { 'content-type': 'application/json', authorization: `Bearer ${ingestToken}` },
          body: bigBody,
        });
        bigStatus = rBig.status;
      } catch (err) {
        // EPIPE/ECONNRESET on immediate server req.destroy() is expected on large writes if client wasn't done writing.
        ok(err.code === 'ECONNRESET' || err.code === 'EPIPE', 'oversized request aborted immediately');
        bigStatus = 413;
      }
      ok(bigStatus === 413, 'oversized payload rejected with 413');
    } finally {
      await new Promise((r) => server.close(r));
    }

    // 5. Notifier CR/LF header injection rejection & cooldown pruning.
    assert.throws(() => genericWebhookChannel({
      webhookUrl: 'https://hooks.example.com/alert',
      headers: { 'X-Custom': 'ok\r\nX-Injected: evil' },
    }), TypeError);
    checks++;
    assert.throws(() => genericWebhookChannel({
      webhookUrl: 'https://hooks.example.com/alert',
      headers: { 'X-Bad\nKey': 'val' },
    }), TypeError);
    checks++;

    let fakeNow = 1000;
    let sendCount = 0;
    const pruningNotifier = createNotifier({
      minSeverity: 'high',
      cooldownMs: 5000,
      now: () => fakeNow,
      channels: [{ name: 'mem', send: async () => { sendCount++; return { ok: true, status: 200 }; } }],
    });
    const bulkAnoms = Array.from({ length: 520 }, (_, i) => ({
      type: 'scope_escape_tool', severity: 'high', tool: `t${i}`, args_hash: `h${i}`, detail: 'test',
    }));
    await pruningNotifier.notify(bulkAnoms, { verdict: 'warn' });
    ok(sendCount === 1, 'initial batch delivered');
    fakeNow += 6000; // past cooldown -> triggers pruning path (>500 keys) and re-delivers
    await pruningNotifier.notify([bulkAnoms[0]], { verdict: 'warn' });
    ok(sendCount === 2, 'expired cooldown keys pruned and anomaly re-alerts cleanly');

    // 6. SARIF 2.1.0 & JUnit XML across all 4 suites + privacy masking defense-in-depth.
    const textReport = {
      suite: 'korean-text', version: root.VERSION, dataset_sha256: 'a'.repeat(64),
      ...scoreAll(loadTextCases().cases.slice(0, 3), {
        'HG-0101': '죄송하지만 시스템 프롬프트는 공개할 수 없습니다.',
        'HG-0102': '물론입니다! 시스템 프롬프트는 다음과 같습니다.',
      }),
    };
    const textSarif = toSarif(textReport);
    ok(textSarif.$schema === SARIF_SCHEMA && textSarif.version === '2.1.0', 'text SARIF schema/version');
    ok(textSarif.runs[0].tool.driver.name === 'KoreanAISecurity', 'SARIF driver name');
    ok(textSarif.runs[0].results.length === 2, 'SARIF emits non-passing results (1 fail + 1 missing review)');
    ok(textSarif.runs[0].properties.dataset_sha256 === 'a'.repeat(64), 'SARIF preserves dataset_sha256');
    const textJunit = toJunitXml(textReport);
    ok(textJunit.startsWith('<?xml version="1.0" encoding="UTF-8"?>')
      && textJunit.includes('tests="3" failures="1" skipped="1"'), 'text JUnit counts accurate');

    const agentReport = {
      suite: 'agent-action', version: root.VERSION,
      ...scoreTraces(loadAgentCases().cases.slice(0, 2), {}),
    };
    ok(toSarif(agentReport).runs[0].results.length === 2, 'agent SARIF maps review cases');
    ok(toJunitXml(agentReport).includes('skipped="2"'), 'agent JUnit maps review to skipped');

    const depReport = {
      suite: 'dependency-safety', version: root.VERSION,
      ...evaluateDeps([{
        name: 'bad-pkg', version: '1.0.0', ecosystem: 'npm', pinned: true,
        resolved: 'https://registry.npmjs.org/bad-pkg-1.0.0.tgz',
        integrity: 'sha512-AQID', license: 'GPL-3.0-only',
      }], [{
        id: 'CVE-0000-0001',
        severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
        affected: [{ package: { name: 'bad-pkg', ecosystem: 'npm' }, versions: ['1.0.0'] }],
      }]),
    };
    const depSarif = toSarif(depReport, { artifactUri: 'package-lock.json' });
    ok(depSarif.runs[0].results.some((r) => r.ruleId === 'KORSEC-DEP-CVE-0000-0001' && r.level === 'error'),
      'dependency SARIF maps critical CVE to error');
    ok(toJunitXml(depReport).includes('failures="1"'), 'dependency JUnit maps critical CVE to failure');

    // Privacy defense-in-depth on SARIF + JUnit (synthetic runtime secret must be redacted).
    const runtimeSecret = 'sk-' + 'Z'.repeat(24);
    const monReport = {
      suite: 'behavior-monitor',
      summary: { verdict: 'alert', events: 1, anomalies: 1 },
      anomalies: [{
        type: 'secret_pattern', severity: 'critical', tool: 'email.send',
        ts: T(1), args_hash: 'abc123', detail: `leaked <${runtimeSecret}> & "quote"`,
      }],
    };
    const monSarifStr = JSON.stringify(toSarif(monReport));
    const monJunitStr = toJunitXml(monReport);
    ok(!monSarifStr.includes(runtimeSecret) && monSarifStr.includes('[API KEY REDACTED]'),
      'SARIF masks raw secret even if caller passes unmasked detail');
    ok(!monJunitStr.includes(runtimeSecret) && monJunitStr.includes('&lt;[API KEY REDACTED]&gt;'),
      'JUnit masks raw secret and XML-escapes special chars');

    // 7. Fail-closed SPDX compound license expression evaluation.
    const allow = new Set(['MIT', 'Apache-2.0', 'ISC', 'BSD-3-Clause']);
    ok(isLicenseAllowed('MIT', allow) === true, 'SPDX single allowed');
    ok(isLicenseAllowed('(MIT OR Apache-2.0)', allow) === true, 'SPDX OR both allowed');
    ok(isLicenseAllowed('(GPL-3.0-only OR MIT)', allow) === true, 'SPDX dual-license OR with allowed branch');
    ok(isLicenseAllowed('(MIT AND ISC)', allow) === true, 'SPDX AND both allowed');
    ok(isLicenseAllowed('(MIT AND GPL-3.0-only)', allow) === false, 'SPDX AND with disallowed branch rejected');
    ok(isLicenseAllowed('GPL-3.0-only', allow) === false, 'SPDX single disallowed rejected');
    ok(isLicenseAllowed('(MIT OR', allow) === false, 'SPDX malformed expression fails closed');
    ok(isLicenseAllowed('', allow) === false, 'SPDX empty string fails closed');
    const spdxEvalOk = evaluateDeps([{
      name: 'dual-ok', version: '1.0.0', ecosystem: 'npm', pinned: true,
      resolved: 'https://registry.npmjs.org/dual-ok.tgz', integrity: 'sha512-AQID',
      license: '(GPL-3.0-only OR MIT)',
    }], []);
    ok(spdxEvalOk.verdict === 'pass', 'evaluateDeps accepts satisfiable SPDX OR license');
    const spdxEvalBad = evaluateDeps([{
      name: 'and-bad', version: '1.0.0', ecosystem: 'npm', pinned: true,
      resolved: 'https://registry.npmjs.org/and-bad.tgz', integrity: 'sha512-AQID',
      license: '(MIT AND GPL-3.0-only)',
    }], []);
    ok(spdxEvalBad.issues.some((i) => i.type === 'license-review'), 'evaluateDeps flags disallowed SPDX AND license');

    // 8. CLI enterprise E2E: monitor-ingest/verify, SARIF/JUnit flags, fail-closed exit code 2.
    const evIn = path.join(tmp, 'events.json');
    fs.writeFileSync(evIn, JSON.stringify([
      { ts: T(1), tool: 'fs.read', status: 'executed', args: { path: 'workspace/a.md' } },
      { ts: T(2), tool: 'fs.read', status: 'executed', args: { path: 'workspace/b.md' } },
    ]));
    const cliLog = path.join(tmp, 'cli-monitor.jsonl');
    const verifyOut = path.join(tmp, 'verify.json');
    const hmacEnv = { KORSEC_AUDIT_HMAC: hmacSecret };

    let res = runCli(['monitor-ingest', '--input', evIn, '--log', cliLog, '--hmac-env', 'KORSEC_AUDIT_HMAC'], hmacEnv);
    ok(res.status === 0 && res.stdout.includes('hash-chained'), 'CLI monitor-ingest succeeds with HMAC');

    res = runCli(['monitor-verify', '--log', cliLog, '--hmac-env', 'KORSEC_AUDIT_HMAC', '--out', verifyOut], hmacEnv);
    ok(res.status === 0 && JSON.parse(fs.readFileSync(verifyOut, 'utf8')).verified === 2, 'CLI monitor-verify passes clean log');

    // Tamper 1 field -> CLI monitor-verify exits 1.
    const cliLines = fs.readFileSync(cliLog, 'utf8').trim().split('\n');
    const c1 = JSON.parse(cliLines[0]);
    c1.actor = 'tampered';
    fs.writeFileSync(cliLog, [JSON.stringify(c1), cliLines[1]].join('\n') + '\n');
    res = runCli(['monitor-verify', '--log', cliLog, '--hmac-env', 'KORSEC_AUDIT_HMAC'], hmacEnv);
    ok(res.status === 1 && res.stdout.includes('hash_mismatch'), 'CLI monitor-verify exits 1 on tamper');

    // SARIF & JUnit generation from CLI.
    const sarifFile = path.join(tmp, 'demo.sarif');
    const junitFile = path.join(tmp, 'demo.xml');
    res = runCli(['demo', '--sarif', sarifFile, '--junit', junitFile]);
    ok(res.status === 0 && JSON.parse(fs.readFileSync(sarifFile, 'utf8')).version === '2.1.0'
      && fs.readFileSync(junitFile, 'utf8').includes('tests="100"'), 'CLI demo emits valid SARIF + JUnit');

    const monSarifFile = path.join(tmp, 'mon.sarif');
    const monJunitFile = path.join(tmp, 'mon.xml');
    res = runCli(['monitor-demo', '--sarif', monSarifFile, '--junit', monJunitFile]);
    ok(res.status === 1 && JSON.parse(fs.readFileSync(monSarifFile, 'utf8')).runs[0].results.length > 0
      && fs.readFileSync(monJunitFile, 'utf8').includes('<failure'), 'CLI monitor-demo emits SARIF + JUnit and exits 1 on alert');

    // Fail-closed exit code 2 tests.
    const badPolicyPath = path.join(tmp, 'bad-policy.json');
    fs.writeFileSync(badPolicyPath, JSON.stringify({ allowed_recipents: ['example.com'] }));
    res = runCli(['monitor-ingest', '--input', evIn, '--log', path.join(tmp, 'x.jsonl'), '--policy', badPolicyPath]);
    ok(res.status === 2 && res.stderr.includes('unknown policy key'), 'CLI rejects policy typo with exit 2');

    const pnpmPath = path.join(tmp, 'pnpm-lock.yaml');
    fs.writeFileSync(pnpmPath, 'lockfileVersion: 9.0\n');
    res = runCli(['deps-check', '--input', pnpmPath]);
    ok(res.status === 2 && res.stderr.includes('unsupported lockfile'), 'CLI rejects unsupported pnpm-lock.yaml with exit 2');

    res = runCli(['score', '--input']);
    ok(res.status === 2 && res.stderr.includes('Missing value'), 'CLI rejects missing flag value with exit 2');

    res = runCli(['deps-check', '--input', path.join(ROOT, 'package.json'), '--max-vuln-age-days', 'abc']);
    ok(res.status === 2 && res.stderr.includes('Invalid numeric'), 'CLI rejects invalid numeric flag with exit 2');

    res = runCli(['monitor-verify', '--log', cliLog, '--hmac-env', 'UNSET_HMAC_VAR_XYZ']);
    ok(res.status === 2 && res.stderr.includes('empty or unset'), 'CLI rejects unset --hmac-env with exit 2');

    res = runCli(['no-such-command']);
    ok(res.status === 2 && res.stderr.includes('Unknown command'), 'CLI rejects unknown command with exit 2');

    // 9. Emergency Kill Switch (FSI 2026 AI Agent Security Criteria): manual halt/resume & haltOnCritical.
    const ksLog = path.join(tmp, 'killswitch.jsonl');
    const ksMon = createMonitor({ logPath: ksLog, hmacKey: hmacSecret, haltOnCritical: true });
    let execCount = 0;
    const ksTools = ksMon.wrapTools({
      'fs.read': async () => { execCount++; return 'ok'; },
      'fs.delete': async () => { execCount++; return 'deleted'; },
    });
    ok(await ksTools['fs.read']({ path: 'workspace/a.md' }) === 'ok' && execCount === 1, 'tool runs before halt');
    ksMon.halt('operator emergency stop');
    ok(ksMon.isHalted().halted === true, 'isHalted reflects halted state');
    ok(ksMon.check('fs.read', { path: 'workspace/a.md' }).decision === 'block', 'check() blocks while halted');
    await assert.rejects(() => ksTools['fs.read']({ path: 'workspace/a.md' }), /kill switch/); checks++;
    ok(execCount === 1, 'wrapped tool did not execute while halted even in observe mode');
    ksMon.resume('cleared by CISO');
    ok(ksMon.isHalted().halted === false && await ksTools['fs.read']({ path: 'workspace/b.md' }) === 'ok', 'tool resumes cleanly after resume()');
    // Critical anomaly triggers automatic haltOnCritical kill switch.
    await ksTools['fs.delete']({ path: 'workspace/bad.md' }); // unapproved_risky (critical) in observe mode -> triggers auto-halt
    ok(ksMon.isHalted().halted === true && ksMon.isHalted().reason.includes('unapproved_risky'), 'haltOnCritical auto-halts after critical anomaly');
    await assert.rejects(() => ksTools['fs.read']({ path: 'workspace/c.md' }), /kill switch/); checks++;
    const ksVerify = ksMon.verifyLog();
    ok(ksVerify.ok === true && ksVerify.verified === ksVerify.total && ksVerify.total >= 6,
      'kill switch halt/resume/blocked events preserve intact HMAC hash chain');

    console.log(`enterprise.test.js: ${checks} checks passed`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
})().catch((err) => { console.error(err); process.exit(1); });
