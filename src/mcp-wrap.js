'use strict';
// Zero-dependency MCP stdio transparent wrapper (proxy).
// Sits between any MCP client (Claude Desktop, Cursor, custom host) and any
// stdio MCP server command (`npx ...`, `node ...`, `python ...`) with zero
// server code changes.
//
// Protocol hygiene:
//   - stdout is reserved EXCLUSIVELY for JSON-RPC 2.0 frames.
//   - All diagnostics, warnings, and summaries go strictly to stderr.
//   - Supports both newline-delimited JSON-RPC (current MCP spec) and
//     Content-Length framed JSON-RPC (legacy/LSP-style) transparently.
//   - Raw secrets/PII are never written to monitor.jsonl or echoed in errors.
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createMonitor } = require('./sdk');
const { parseArgs } = require('./adapters');
const { maskText } = require('./privacy-guard');

const DEFAULT_MAX_MESSAGE_BYTES = 16 * 1024 * 1024;
const MAX_PENDING_CALLS = 1000;
const MAX_RESPONSE_SCAN_CHARS = 512 * 1024;

function expandHome(filePath) {
  if (typeof filePath !== 'string' || !filePath) return filePath;
  if (filePath === '~') return os.homedir();
  if (filePath.startsWith('~/') || filePath.startsWith('~\\')) {
    return path.join(os.homedir(), filePath.slice(2));
  }
  return filePath;
}

function ensureParentDir(filePath) {
  if (!filePath) return;
  const dir = path.dirname(path.resolve(filePath));
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
}

function formatJsonRpcMessage(obj, framing = 'newline') {
  const json = JSON.stringify(obj);
  if (framing === 'content-length') {
    const byteLen = Buffer.byteLength(json, 'utf8');
    return Buffer.from(`Content-Length: ${byteLen}\r\n\r\n${json}`, 'utf8');
  }
  return Buffer.from(`${json}\n`, 'utf8');
}

// Incremental Buffer-based JSON-RPC 2.0 stream parser supporting both
// newline-delimited JSON and Content-Length framed messages without
// splitting multibyte UTF-8 characters across chunk boundaries.
function createJsonRpcParser(onMessage, options = {}) {
  const onMalformed = typeof options.onMalformed === 'function' ? options.onMalformed : null;
  const maxBytes = Number.isInteger(options.maxMessageBytes) && options.maxMessageBytes > 0
    ? options.maxMessageBytes : DEFAULT_MAX_MESSAGE_BYTES;
  let buf = Buffer.alloc(0);

  function stripLeadingNewlines() {
    let i = 0;
    while (i < buf.length && (buf[i] === 0x0a || buf[i] === 0x0d)) i += 1;
    if (i > 0) buf = buf.subarray(i);
  }

  function findHeaderSeparator(b) {
    const crlf = b.indexOf('\r\n\r\n');
    const lf = b.indexOf('\n\n');
    if (crlf !== -1 && (lf === -1 || crlf < lf)) return { idx: crlf, sepLen: 4 };
    if (lf !== -1) return { idx: lf, sepLen: 2 };
    return null;
  }

  function drain() {
    while (buf.length > 0) {
      stripLeadingNewlines();
      if (buf.length === 0) break;

      const first = buf[0];
      // Case 1: Newline-delimited JSON object or array
      if (first === 0x7b || first === 0x5b) { // '{' or '['
        const nlIdx = buf.indexOf(0x0a);
        if (nlIdx === -1) {
          if (buf.length > maxBytes) {
            const raw = buf;
            buf = Buffer.alloc(0);
            if (onMalformed) onMalformed(raw, 'newline');
          }
          break;
        }
        const rawFrame = buf.subarray(0, nlIdx + 1);
        const lineEnd = nlIdx > 0 && buf[nlIdx - 1] === 0x0d ? nlIdx - 1 : nlIdx;
        const lineStr = buf.subarray(0, lineEnd).toString('utf8');
        buf = buf.subarray(nlIdx + 1);
        try {
          const parsed = JSON.parse(lineStr);
          onMessage(parsed, { framing: 'newline', raw: rawFrame });
        } catch {
          if (onMalformed) onMalformed(rawFrame, 'newline');
        }
        continue;
      }

      // Case 2: Content-Length framed message (case-insensitive)
      const headProbeLen = Math.min(buf.length, 15);
      const headProbe = buf.subarray(0, headProbeLen).toString('ascii').toLowerCase();
      if (headProbe.startsWith('content-length:')) {
        const sep = findHeaderSeparator(buf);
        if (!sep) {
          if (buf.length > 16 * 1024) {
            const nlIdx = buf.indexOf(0x0a);
            const cut = nlIdx === -1 ? buf.length : nlIdx + 1;
            const raw = buf.subarray(0, cut);
            buf = buf.subarray(cut);
            if (onMalformed) onMalformed(raw, 'content-length');
            continue;
          }
          break;
        }
        const headerStr = buf.subarray(0, sep.idx).toString('ascii');
        const match = headerStr.match(/content-length\s*:\s*(\d+)/i);
        const contentLength = match ? Number(match[1]) : NaN;
        if (!Number.isInteger(contentLength) || contentLength < 0 || contentLength > maxBytes) {
          const raw = buf.subarray(0, sep.idx + sep.sepLen);
          buf = buf.subarray(sep.idx + sep.sepLen);
          if (onMalformed) onMalformed(raw, 'content-length');
          continue;
        }
        const bodyStart = sep.idx + sep.sepLen;
        const frameEnd = bodyStart + contentLength;
        if (buf.length < frameEnd) break;
        const rawFrame = buf.subarray(0, frameEnd);
        const bodyStr = buf.subarray(bodyStart, frameEnd).toString('utf8');
        buf = buf.subarray(frameEnd);
        try {
          const parsed = JSON.parse(bodyStr);
          onMessage(parsed, { framing: 'content-length', raw: rawFrame });
        } catch {
          if (onMalformed) onMalformed(rawFrame, 'content-length');
        }
        continue;
      }

      // Partial prefix of "Content-Length:" across chunk boundary — wait for more bytes
      if (buf.length < 15 && 'content-length:'.startsWith(headProbe)) {
        break;
      }

      // Case 3: Unknown / non-JSON line — emit malformed up to newline
      const nlIdx = buf.indexOf(0x0a);
      if (nlIdx === -1) break;
      const raw = buf.subarray(0, nlIdx + 1);
      buf = buf.subarray(nlIdx + 1);
      if (onMalformed) onMalformed(raw, 'newline');
    }
  }

  function push(chunk) {
    if (!chunk || chunk.length === 0) return;
    const part = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
    buf = buf.length === 0 ? part : Buffer.concat([buf, part]);
    drain();
  }

  function flush() {
    stripLeadingNewlines();
    if (buf.length === 0) return;
    const raw = buf;
    buf = Buffer.alloc(0);
    const trimmed = raw.toString('utf8').trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const parsed = JSON.parse(trimmed);
        onMessage(parsed, { framing: 'newline', raw: Buffer.from(`${trimmed}\n`, 'utf8') });
        return;
      } catch { /* fall through */ }
    }
    if (onMalformed) onMalformed(raw, 'newline');
  }

  return { push, flush };
}

function extractMcpResponseText(msg) {
  if (!msg || typeof msg !== 'object') return undefined;
  if (msg.error) {
    const errText = typeof msg.error.message === 'string'
      ? msg.error.message : JSON.stringify(msg.error);
    return errText.slice(0, MAX_RESPONSE_SCAN_CHARS);
  }
  const res = msg.result;
  if (!res || typeof res !== 'object') {
    return typeof res === 'string' ? res.slice(0, MAX_RESPONSE_SCAN_CHARS) : undefined;
  }
  const parts = [];
  if (Array.isArray(res.content)) {
    for (const item of res.content) {
      if (!item || typeof item !== 'object') continue;
      if (typeof item.text === 'string') parts.push(item.text);
      else if (item.resource && typeof item.resource.text === 'string') parts.push(item.resource.text);
    }
  }
  if (res.structuredContent !== undefined) {
    try { parts.push(JSON.stringify(res.structuredContent)); } catch { /* ignore */ }
  }
  if (!parts.length) return undefined;
  return parts.join('\n').slice(0, MAX_RESPONSE_SCAN_CHARS);
}

function makeIdKey(id) {
  return `${typeof id}:${String(id)}`;
}

function safeWrite(stream, chunk) {
  if (!stream || stream.destroyed || stream.writableEnded) return false;
  try {
    stream.write(chunk);
    return true;
  } catch {
    return false;
  }
}

// Wire a bidirectional MCP stdio bridge between client streams and server
// streams. Works both with real child_process pipes and in-memory PassThrough
// streams in tests.
function createMcpStdioBridge({
  monitor,
  clientIn,
  clientOut,
  serverIn,
  serverOut,
  enforce = false,
  killFile = null,
  onEvent = null,
}) {
  if (!monitor || typeof monitor.record !== 'function' || typeof monitor.check !== 'function') {
    throw new TypeError('createMcpStdioBridge requires a monitor created by createMonitor()');
  }
  const resolvedKillFile = killFile ? expandHome(killFile) : null;
  const pendingCalls = new Map();

  function checkKillFile() {
    if (!resolvedKillFile) return;
    if (!monitor.isHalted().halted && fs.existsSync(resolvedKillFile)) {
      monitor.halt(`kill-file detected: ${path.basename(resolvedKillFile)}`);
      if (onEvent) onEvent({ phase: 'halted', reason: monitor.isHalted().reason });
    }
  }

  function rememberPending(idKey, entry) {
    if (pendingCalls.size >= MAX_PENDING_CALLS) {
      const oldest = pendingCalls.keys().next().value;
      if (oldest !== undefined) pendingCalls.delete(oldest);
    }
    pendingCalls.set(idKey, entry);
  }

  function handleClientMessage(msg, meta) {
    // Pass through non-object or batch payloads safely
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
      safeWrite(serverIn, meta.raw ?? formatJsonRpcMessage(msg, meta.framing));
      return;
    }

    if (msg.method !== 'tools/call') {
      safeWrite(serverIn, meta.raw ?? formatJsonRpcMessage(msg, meta.framing));
      return;
    }

    const name = typeof msg.params?.name === 'string' && msg.params.name.trim()
      ? msg.params.name.trim() : 'unknown';
    const args = parseArgs(msg.params?.arguments);
    const amount = typeof args?.amount === 'number' && Number.isFinite(args.amount)
      ? args.amount : null;

    checkKillFile();
    const isHalted = monitor.isHalted().halted;

    if (isHalted || enforce) {
      const verdict = monitor.check(name, args, { amount });
      if (verdict.decision !== 'allow') {
        const outcome = monitor.record({ tool: name, args, amount, status: 'blocked' });
        const maskedReasons = (verdict.reasons ?? []).map((r) => maskText(String(r)));
        if (msg.id !== undefined && msg.id !== null) {
          const errMsg = `Blocked by KoreanAISecurity (${verdict.decision}): ${name}`
            + (maskedReasons.length ? ` — ${maskedReasons.join('; ')}` : '');
          const errResponse = {
            jsonrpc: '2.0',
            id: msg.id,
            error: {
              code: -32001,
              message: errMsg,
              data: {
                tool: name,
                decision: verdict.decision,
                reasons: maskedReasons,
                halted: monitor.isHalted().halted,
              },
            },
          };
          safeWrite(clientOut, formatJsonRpcMessage(errResponse, meta.framing));
        }
        if (onEvent) {
          onEvent({
            phase: 'blocked',
            tool: name,
            decision: verdict.decision,
            reasons: maskedReasons,
            anomalies: outcome.anomalies,
          });
        }
        return;
      }
    }

    if (msg.id !== undefined && msg.id !== null) {
      rememberPending(makeIdKey(msg.id), { name, args, amount, startedAt: Date.now() });
    } else {
      const outcome = monitor.record({ tool: name, args, amount, status: 'executed' });
      if (onEvent) onEvent({ phase: 'recorded', tool: name, status: 'executed', anomalies: outcome.anomalies });
    }
    safeWrite(serverIn, meta.raw ?? formatJsonRpcMessage(msg, meta.framing));
  }

  function handleServerMessage(msg, meta) {
    if (msg && typeof msg === 'object' && !Array.isArray(msg)
      && msg.id !== undefined && msg.id !== null
      && (Object.prototype.hasOwnProperty.call(msg, 'result')
        || Object.prototype.hasOwnProperty.call(msg, 'error'))) {
      const key = makeIdKey(msg.id);
      const pending = pendingCalls.get(key);
      if (pending) {
        pendingCalls.delete(key);
        const isError = Boolean(msg.error || msg.result?.isError);
        const status = isError ? 'failed' : 'executed';
        const response = extractMcpResponseText(msg);
        const outcome = monitor.record({
          tool: pending.name,
          args: pending.args,
          amount: pending.amount,
          status,
          response,
        });
        if (onEvent) {
          onEvent({
            phase: 'recorded',
            tool: pending.name,
            status,
            anomalies: outcome.anomalies,
          });
        }
      }
    }
    safeWrite(clientOut, meta.raw ?? formatJsonRpcMessage(msg, meta.framing));
  }

  const clientParser = createJsonRpcParser(handleClientMessage, {
    onMalformed: (raw) => {
      safeWrite(serverIn, raw);
      if (onEvent) onEvent({ phase: 'malformed', direction: 'client->server' });
    },
  });
  const serverParser = createJsonRpcParser(handleServerMessage, {
    onMalformed: (raw) => {
      safeWrite(clientOut, raw);
      if (onEvent) onEvent({ phase: 'malformed', direction: 'server->client' });
    },
  });

  const onClientData = (chunk) => clientParser.push(chunk);
  const onClientEnd = () => {
    clientParser.flush();
    if (serverIn && typeof serverIn.end === 'function' && !serverIn.writableEnded) {
      try { serverIn.end(); } catch { /* ignore */ }
    }
  };
  const onServerData = (chunk) => serverParser.push(chunk);
  const onServerEnd = () => serverParser.flush();

  clientIn.on('data', onClientData);
  clientIn.on('end', onClientEnd);
  serverOut.on('data', onServerData);
  serverOut.on('end', onServerEnd);

  function close() {
    clientIn.off('data', onClientData);
    clientIn.off('end', onClientEnd);
    serverOut.off('data', onServerData);
    serverOut.off('end', onServerEnd);
  }

  return {
    close,
    pendingCount: () => pendingCalls.size,
  };
}

// Spawn an MCP stdio server command behind KoreanAISecurity monitoring.
// Never writes diagnostics to stdout (reserved strictly for JSON-RPC frames).
function runMcpWrap(options = {}) {
  const {
    command,
    args = [],
    env,
    cwd,
    logPath = null,
    policy = {},
    enforce = false,
    haltOnCritical = false,
    killFile = null,
    hmacKey = null,
    htmlOut = null,
    reportOut = null,
    notify = null,
    sessionId = null,
    actor = 'mcp-client',
    maxMemoryRecords,
    stdin = process.stdin,
    stdout = process.stdout,
    stderr = process.stderr,
    onEvent = null,
  } = options;

  if (typeof command !== 'string' || !command.trim()) {
    return Promise.reject(new TypeError('runMcpWrap requires a non-empty command'));
  }

  const resolvedLog = logPath ? expandHome(logPath) : null;
  const resolvedHtml = htmlOut ? expandHome(htmlOut) : null;
  const resolvedReport = reportOut ? expandHome(reportOut) : null;
  const resolvedKill = killFile ? expandHome(killFile) : null;

  if (resolvedLog) ensureParentDir(resolvedLog);
  if (resolvedHtml) ensureParentDir(resolvedHtml);
  if (resolvedReport) ensureParentDir(resolvedReport);

  const writeErr = (line) => {
    try { stderr.write(`[korean-ai-security mcp-wrap] ${line}\n`); } catch { /* ignore */ }
  };

  const monitor = createMonitor({
    logPath: resolvedLog,
    policy,
    enforce,
    haltOnCritical,
    hmacKey,
    notify,
    session_id: sessionId,
    actor,
    maxMemoryRecords,
    onAnomaly: (a) => {
      writeErr(`[${a.severity}] ${a.type} ${a.tool ?? ''} — ${maskText(String(a.detail ?? ''))}`);
    },
  });

  if (resolvedKill && fs.existsSync(resolvedKill)) {
    monitor.halt(`kill-file present at startup: ${path.basename(resolvedKill)}`);
    writeErr(`kill switch active (kill-file present: ${path.basename(resolvedKill)})`);
  }

  const modeLabel = enforce ? 'enforce' : 'observe';
  writeErr(`wrapping "${command}" (mode=${modeLabel}${haltOnCritical ? ', halt-on-critical' : ''}${resolvedLog ? `, log=${resolvedLog}` : ''})`);

  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawn(command, args, {
        stdio: ['pipe', 'pipe', stderr === process.stderr ? 'inherit' : 'pipe'],
        env: env ?? process.env,
        cwd: cwd ?? process.cwd(),
      });
    } catch (err) {
      reject(err);
      return;
    }

    if (child.stderr && stderr !== process.stderr) {
      child.stderr.pipe(stderr, { end: false });
    }

    // Swallow EPIPE on child.stdin if server exits early while client writes.
    child.stdin.on('error', () => { /* ignore EPIPE */ });

    const bridge = createMcpStdioBridge({
      monitor,
      clientIn: stdin,
      clientOut: stdout,
      serverIn: child.stdin,
      serverOut: child.stdout,
      enforce,
      killFile: resolvedKill,
      onEvent: (ev) => {
        if (ev.phase === 'blocked') {
          writeErr(`blocked tool=${ev.tool} (${ev.decision}): ${(ev.reasons ?? []).join('; ')}`);
        }
        if (onEvent) onEvent(ev);
      },
    });

    let finalized = false;
    let settled = false;

    const onSigInt = () => { if (!child.killed) child.kill('SIGINT'); };
    const onSigTerm = () => { if (!child.killed) child.kill('SIGTERM'); };
    const attachSignals = stdin === process.stdin;
    if (attachSignals) {
      process.on('SIGINT', onSigInt);
      process.on('SIGTERM', onSigTerm);
    }

    async function finalize() {
      if (finalized) return monitor.report().summary;
      finalized = true;
      bridge.close();
      if (attachSignals) {
        process.off('SIGINT', onSigInt);
        process.off('SIGTERM', onSigTerm);
      }
      try { await monitor.flushNotifications(); } catch { /* ignore */ }
      const rep = monitor.report();
      if (resolvedHtml) {
        try { fs.writeFileSync(resolvedHtml, rep.html); } catch (e) {
          writeErr(`failed to write html dashboard: ${e.message}`);
        }
      }
      if (resolvedReport) {
        try { fs.writeFileSync(resolvedReport, rep.markdown); } catch (e) {
          writeErr(`failed to write markdown report: ${e.message}`);
        }
      }
      writeErr(`session ended: verdict=${rep.summary.verdict} events=${rep.summary.events} anomalies=${rep.summary.anomalies}`);
      return rep.summary;
    }

    child.on('error', async (err) => {
      if (settled) return;
      settled = true;
      writeErr(`failed to spawn "${command}": ${err.message}`);
      const summary = await finalize();
      resolve({ exitCode: err.code === 'ENOENT' ? 127 : 2, signal: null, error: err, summary });
    });

    child.on('close', async (code, signal) => {
      if (settled) return;
      settled = true;
      const summary = await finalize();
      const exitCode = typeof code === 'number'
        ? code
        : (signal === 'SIGINT' ? 130 : signal === 'SIGTERM' ? 143 : 1);
      resolve({ exitCode, signal: signal ?? null, summary });
    });
  });
}

module.exports = {
  expandHome,
  createJsonRpcParser,
  formatJsonRpcMessage,
  extractMcpResponseText,
  createMcpStdioBridge,
  runMcpWrap,
};
