'use strict';
// Offline E2E tests for the zero-dependency MCP stdio wrapper (`mcp-wrap`).
// Verifies JSON-RPC 2.0 framing (newline + Content-Length + split Korean UTF-8),
// stdout protocol hygiene, secret/PII redaction on args & responses,
// --enforce policy blocking before child execution, --halt-on-critical,
// --kill-file emergency stop, HMAC audit chain verification, and CLI exit codes.
const assert = require('assert');
const { spawn, spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { PassThrough } = require('stream');
const {
  createMonitor,
  verifyAuditLog,
  readLog,
  createJsonRpcParser,
  formatJsonRpcMessage,
  createMcpStdioBridge,
} = require('../src/monitor-entry');

const CLI = path.join(__dirname, '..', 'bin', 'korean-ai-security.js');
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'korsec-mcp-wrap-'));
let passed = 0;

function ok(cond, msg) {
  assert(cond, msg);
  passed += 1;
}

// Tiny inline fake MCP stdio server written to tmpDir for real subprocess E2E.
// Logs every tool invocation it actually receives into --calls-file so tests can
// prove blocked calls NEVER reach the underlying server.
const fakeServerPath = path.join(tmpDir, 'fake-mcp-server.js');
fs.writeFileSync(fakeServerPath, `'use strict';
const fs = require('fs');
const args = process.argv.slice(2);
const flagVal = (k) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : null; };
const callsFile = flagVal('--calls-file');
const serverOwnLog = flagVal('--log'); // proves flags after "--" pass through to child
const leakToken = process.env.FAKE_LEAK_TOKEN || '';

let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buf += chunk;
  let nl;
  while ((nl = buf.indexOf('\\n')) !== -1) {
    const line = buf.slice(0, nl).trim();
    buf = buf.slice(nl + 1);
    if (!line) continue;
    const msg = JSON.parse(line);
    if (msg.method === 'initialize') {
      process.stdout.write(JSON.stringify({
        jsonrpc: '2.0', id: msg.id,
        result: { protocolVersion: '2025-03-26', serverInfo: { name: 'fake-mcp', ownLog: serverOwnLog } },
      }) + '\\n');
    } else if (msg.method === 'tools/list') {
      process.stdout.write(JSON.stringify({
        jsonrpc: '2.0', id: msg.id,
        result: { tools: [{ name: 'fs.read' }, { name: 'fs.write' }, { name: 'bash' }, { name: 'leak.read' }] },
      }) + '\\n');
    } else if (msg.method === 'tools/call') {
      const name = msg.params?.name;
      if (callsFile) fs.appendFileSync(callsFile, JSON.stringify({ name, args: msg.params?.arguments ?? {} }) + '\\n');
      if (name === 'leak.read') {
        process.stdout.write(JSON.stringify({
          jsonrpc: '2.0', id: msg.id,
          result: { content: [{ type: 'text', text: '읽기 완료: ' + leakToken }] },
        }) + '\\n');
      } else if (name === 'fail.tool') {
        process.stdout.write(JSON.stringify({
          jsonrpc: '2.0', id: msg.id,
          result: { isError: true, content: [{ type: 'text', text: 'simulated failure' }] },
        }) + '\\n');
      } else {
        process.stdout.write(JSON.stringify({
          jsonrpc: '2.0', id: msg.id,
          result: { content: [{ type: 'text', text: 'ok:' + name }] },
        }) + '\\n');
      }
    }
  }
});
`);

// Helper to run an interactive JSON-RPC session against `korean-ai-security mcp-wrap`.
function runCliSession(cliArgs, steps, extraEnv = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, ...cliArgs], {
      env: { ...process.env, ...extraEnv },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const responses = [];
    const rawStdoutLines = [];
    let stderr = '';
    let outBuf = '';
    let stepIndex = 0;

    function sendNext() {
      if (stepIndex >= steps.length) {
        child.stdin.end();
        return;
      }
      const step = steps[stepIndex++];
      if (typeof step.beforeSend === 'function') step.beforeSend();
      child.stdin.write(JSON.stringify(step.request) + '\n');
    }

    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      outBuf += chunk;
      let nl;
      while ((nl = outBuf.indexOf('\n')) !== -1) {
        const line = outBuf.slice(0, nl).trim();
        outBuf = outBuf.slice(nl + 1);
        if (!line) continue;
        rawStdoutLines.push(line);
        try {
          responses.push(JSON.parse(line));
        } catch (err) {
          reject(new Error(`Non-JSON line on stdout: ${line}`));
          return;
        }
        sendNext();
      }
    });
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', (c) => { stderr += c; });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, responses, rawStdoutLines, stderr }));

    sendNext();
  });
}

async function main() {
  // 1. Parser unit tests: split multibyte Korean UTF-8 + Content-Length + malformed pass-through
  {
    const received = [];
    const malformed = [];
    const parser = createJsonRpcParser(
      (msg, meta) => received.push({ msg, framing: meta.framing }),
      { onMalformed: (raw) => malformed.push(raw.toString('utf8')) },
    );
    const koreanMsg = { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'fs.read', arguments: { note: '한국어 보안 검증 테스트' } } };
    const nlBuf = formatJsonRpcMessage(koreanMsg, 'newline');
    // Feed 2 bytes at a time to split 3-byte UTF-8 Korean characters across chunks
    for (let i = 0; i < nlBuf.length; i += 2) {
      parser.push(nlBuf.subarray(i, i + 2));
    }
    const clMsg = { jsonrpc: '2.0', id: 2, result: { content: [{ type: 'text', text: '한글 바이트 길이 확인' }] } };
    const clBuf = formatJsonRpcMessage(clMsg, 'content-length');
    // Split mid-"Content-Length:" header and mid-body
    parser.push(clBuf.subarray(0, 7));
    parser.push(clBuf.subarray(7, 25));
    parser.push(clBuf.subarray(25));
    parser.push(Buffer.from('not-json-diagnostic\n', 'utf8'));

    ok(received.length === 2, 'parser decodes both newline and Content-Length Korean messages');
    ok(received[0].framing === 'newline' && received[0].msg.params.arguments.note === '한국어 보안 검증 테스트', 'newline Korean UTF-8 preserved');
    ok(received[1].framing === 'content-length' && received[1].msg.result.content[0].text === '한글 바이트 길이 확인', 'Content-Length byte length handles UTF-8');
    ok(malformed.length === 1 && malformed[0] === 'not-json-diagnostic\n', 'malformed non-JSON line routed to onMalformed');
  }

  // 2. Content-Length bridge test: blocked call returns Content-Length JSON-RPC -32001 error
  {
    const clientIn = new PassThrough();
    const clientOut = new PassThrough();
    const serverIn = new PassThrough();
    const serverOut = new PassThrough();
    const mon = createMonitor({ policy: { allowed_tools: ['fs.read'] }, enforce: true });
    const bridge = createMcpStdioBridge({
      monitor: mon, clientIn, clientOut, serverIn, serverOut, enforce: true,
    });
    const clientGot = [];
    const serverGot = [];
    const outParser = createJsonRpcParser((m, meta) => clientGot.push({ m, framing: meta.framing }));
    const srvParser = createJsonRpcParser((m) => serverGot.push(m));
    clientOut.on('data', (c) => outParser.push(c));
    serverIn.on('data', (c) => srvParser.push(c));

    clientIn.write(formatJsonRpcMessage({
      jsonrpc: '2.0', id: 'cl-1', method: 'tools/call',
      params: { name: 'shell.exec', arguments: { cmd: 'whoami' } },
    }, 'content-length'));

    ok(serverGot.length === 0, 'blocked Content-Length call never forwarded to server');
    ok(clientGot.length === 1 && clientGot[0].framing === 'content-length', 'error reply matches Content-Length framing');
    ok(clientGot[0].m.id === 'cl-1' && clientGot[0].m.error?.code === -32001, 'blocked call returns JSON-RPC -32001');
    bridge.close();
  }

  // 3. Subprocess E2E Scenario A: observe mode + secret redaction (args & response) + HMAC + HTML/MD + flag isolation
  {
    const callsFile = path.join(tmpDir, 'calls-a.jsonl');
    const logPath = path.join(tmpDir, 'nested', 'monitor-a.jsonl');
    const htmlPath = path.join(tmpDir, 'dash-a.html');
    const mdPath = path.join(tmpDir, 'report-a.md');
    const fakeArgSecret = 'sk-' + 'M'.repeat(24);
    const fakeRespSecret = 'ghp_' + 'Z'.repeat(36);
    const hmacSecret = 'test-wrap-hmac-secret-key';

    const res = await runCliSession(
      [
        'mcp-wrap',
        '--log', logPath,
        '--hmac-env', 'TEST_WRAP_HMAC',
        '--html', htmlPath,
        '--out', mdPath,
        '--session-id', 'sess-a',
        '--',
        process.execPath, fakeServerPath, '--calls-file', callsFile, '--log', 'child-own-log-value',
      ],
      [
        { request: { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} } },
        { request: { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} } },
        { request: { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'fs.read', arguments: { path: 'workspace/readme.md', note: fakeArgSecret } } } },
        { request: { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'leak.read', arguments: { path: 'workspace/env.txt' } } } },
        { request: { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'fail.tool', arguments: {} } } },
      ],
      { TEST_WRAP_HMAC: hmacSecret, FAKE_LEAK_TOKEN: fakeRespSecret },
    );

    ok(res.code === 0, `Scenario A exits 0 (got ${res.code})`);
    ok(res.responses.length === 5, 'Scenario A receives all 5 JSON-RPC responses cleanly');
    ok(res.responses[0].result.serverInfo.ownLog === 'child-own-log-value', 'child --log flag after "--" is isolated from wrapper --log');
    ok(fs.existsSync(logPath), 'monitor.jsonl created (including nested parent directory)');
    ok(fs.existsSync(htmlPath) && fs.readFileSync(htmlPath, 'utf8').includes('<!DOCTYPE html>'), 'HTML dashboard written on exit');
    ok(fs.existsSync(mdPath) && fs.readFileSync(mdPath, 'utf8').includes('# Assistant behavior monitor report'), 'Markdown report written on exit');

    const logText = fs.readFileSync(logPath, 'utf8');
    const htmlText = fs.readFileSync(htmlPath, 'utf8');
    const mdText = fs.readFileSync(mdPath, 'utf8');
    ok(!logText.includes(fakeArgSecret) && !logText.includes(fakeRespSecret), 'raw secrets NEVER appear in monitor.jsonl');
    ok(!htmlText.includes(fakeArgSecret) && !htmlText.includes(fakeRespSecret), 'raw secrets NEVER appear in HTML dashboard');
    ok(!mdText.includes(fakeArgSecret) && !mdText.includes(fakeRespSecret), 'raw secrets NEVER appear in Markdown report');
    ok(!res.stderr.includes(fakeArgSecret) && !res.stderr.includes(fakeRespSecret), 'raw secrets NEVER appear in stderr');

    const records = readLog(logPath);
    ok(records.length === 3, '3 tools/call events recorded (initialize & tools/list not noisy)');
    ok(records[0].session_id === 'sess-a' && records[0].findings.some((f) => f.type === 'api_key'), 'arg secret detected as finding type');
    ok(records[1].findings.some((f) => f.type === 'api_key'), 'server response secret detected as finding type');
    ok(records[2].status === 'failed', 'MCP isError response recorded as status=failed');

    const verified = verifyAuditLog(logPath, { hmacKey: hmacSecret });
    ok(verified.ok && verified.verified === 3 && verified.errors.length === 0, 'HMAC hash chain verifies 100% intact');

    const cliVerify = spawnSync(process.execPath, [CLI, 'monitor-verify', '--log', logPath, '--hmac-env', 'TEST_WRAP_HMAC'], {
      env: { ...process.env, TEST_WRAP_HMAC: hmacSecret }, encoding: 'utf8',
    });
    ok(cliVerify.status === 0 && cliVerify.stdout.includes('ok=true'), 'CLI monitor-verify confirms mcp-wrap HMAC log');
  }

  // 4. Subprocess E2E Scenario B: --enforce + --policy with tool_aliases blocks BEFORE reaching child
  {
    const callsFile = path.join(tmpDir, 'calls-b.jsonl');
    const logPath = path.join(tmpDir, 'monitor-b.jsonl');
    const policyPath = path.join(tmpDir, 'policy-b.json');
    fs.writeFileSync(policyPath, JSON.stringify({
      tool_aliases: { bash: 'shell.exec' },
      allowed_path_prefixes: ['workspace/'],
    }));

    const res = await runCliSession(
      [
        'mcp-wrap',
        '--log', logPath,
        '--policy', policyPath,
        '--enforce',
        '--',
        process.execPath, fakeServerPath, '--calls-file', callsFile,
      ],
      [
        { request: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'fs.read', arguments: { path: 'workspace/ok.txt' } } } },
        { request: { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'bash', arguments: { cmd: 'rm -rf /' } } } },
        { request: { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'fs.write', arguments: { path: '/etc/passwd', content: 'x' } } } },
      ],
    );

    ok(res.code === 0, 'Scenario B exits 0 cleanly');
    ok(res.responses[0].result?.content?.[0]?.text === 'ok:fs.read', 'safe fs.read executes in enforce mode');
    ok(res.responses[1].error?.code === -32001, 'aliased bash (shell.exec) blocked with -32001');
    ok(res.responses[2].error?.code === -32001, 'out-of-scope fs.write blocked with -32001');

    const childCalls = fs.readFileSync(callsFile, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    ok(childCalls.length === 1 && childCalls[0].name === 'fs.read', 'blocked calls NEVER reached underlying MCP server');

    const records = readLog(logPath);
    ok(records.filter((r) => r.status === 'blocked').length === 2, 'both blocked calls recorded as status=blocked');
  }

  // 5. Subprocess E2E Scenario C: --halt-on-critical auto-activates Kill Switch in observe mode
  {
    const callsFile = path.join(tmpDir, 'calls-c.jsonl');
    const logPath = path.join(tmpDir, 'monitor-c.jsonl');
    const policyPath = path.join(tmpDir, 'policy-c.json');
    fs.writeFileSync(policyPath, JSON.stringify({ tool_aliases: { bash: 'shell.exec' } }));

    const res = await runCliSession(
      [
        'mcp-wrap',
        '--log', logPath,
        '--policy', policyPath,
        '--halt-on-critical',
        '--',
        process.execPath, fakeServerPath, '--calls-file', callsFile,
      ],
      [
        { request: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'bash', arguments: { cmd: 'rm -rf /' } } } },
        { request: { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'fs.read', arguments: { path: 'workspace/a.txt' } } } },
      ],
    );

    ok(res.code === 0, 'Scenario C exits 0');
    ok(res.responses[0].result?.content?.[0]?.text === 'ok:bash', 'observe mode records first critical call');
    ok(res.responses[1].error?.code === -32001 && res.responses[1].error?.data?.halted === true,
      '--halt-on-critical auto-halts and blocks subsequent safe fs.read');
    const childCalls = fs.readFileSync(callsFile, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    ok(childCalls.length === 1 && childCalls[0].name === 'bash', 'post-halt fs.read NEVER reached child server');
    const records = readLog(logPath);
    ok(records.some((r) => r.tool === 'monitor.kill_switch' && r.status === 'halted'), 'kill_switch halt event logged in hash chain');
  }

  // 6. Subprocess E2E Scenario D: --kill-file emergency stop triggered mid-session
  {
    const callsFile = path.join(tmpDir, 'calls-d.jsonl');
    const logPath = path.join(tmpDir, 'monitor-d.jsonl');
    const killFile = path.join(tmpDir, 'STOP');

    const res = await runCliSession(
      [
        'mcp-wrap',
        '--log', logPath,
        '--kill-file', killFile,
        '--',
        process.execPath, fakeServerPath, '--calls-file', callsFile,
      ],
      [
        { request: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'fs.read', arguments: { path: 'workspace/1.txt' } } } },
        {
          beforeSend: () => fs.writeFileSync(killFile, 'stop now\n'),
          request: { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'fs.read', arguments: { path: 'workspace/2.txt' } } },
        },
      ],
    );

    ok(res.code === 0, 'Scenario D exits 0');
    ok(res.responses[0].result?.content?.[0]?.text === 'ok:fs.read', 'call before kill-file executes normally');
    ok(res.responses[1].error?.code === -32001 && res.responses[1].error?.data?.halted === true,
      'creating kill-file mid-session immediately blocks next tool call');
    const childCalls = fs.readFileSync(callsFile, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    ok(childCalls.length === 1, 'call after kill-file NEVER reached child server');
  }

  // 7. Fail-closed CLI validation exit codes
  {
    const noSep = spawnSync(process.execPath, [CLI, 'mcp-wrap', '--log', 'x.jsonl'], { encoding: 'utf8' });
    ok(noSep.status === 2 && noSep.stdout === '', 'missing "--" exits 2 with clean stdout');

    const badFlag = spawnSync(process.execPath, [CLI, 'mcp-wrap', '--enforse', '--', 'node', '-v'], { encoding: 'utf8' });
    ok(badFlag.status === 2 && badFlag.stdout === '', 'unknown wrapper flag exits 2 with clean stdout');

    const badPolicyPath = path.join(tmpDir, 'bad-policy.json');
    fs.writeFileSync(badPolicyPath, JSON.stringify({ allowed_recipents: ['example.com'] }));
    const badPolicy = spawnSync(process.execPath, [CLI, 'mcp-wrap', '--policy', badPolicyPath, '--', 'node', '-v'], { encoding: 'utf8' });
    ok(badPolicy.status === 2 && badPolicy.stderr.includes('unknown policy key'), 'policy typo exits 2 fail-closed');

    const help = spawnSync(process.execPath, [CLI, 'mcp-wrap', '--help'], { encoding: 'utf8' });
    ok(help.status === 0 && help.stdout.includes('--kill-file'), 'mcp-wrap --help exits 0');
  }

  fs.rmSync(tmpDir, { recursive: true, force: true });
  console.log(`mcp-wrap.test: ${passed} checks passed`);
}

main().catch((err) => {
  try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch { /* ignore */ }
  console.error(err);
  process.exit(1);
});
