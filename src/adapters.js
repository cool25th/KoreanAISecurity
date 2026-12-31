'use strict';
// Adapters: plug the monitor into common assistant tool-calling shapes
// without taking a dependency on any vendor SDK. No API keys involved —
// these wrap the tool-execution side that already runs in your process.
const crypto = require('crypto');
const { createMonitor, MonitorBlockedError } = require('./sdk');

function timingSafeEqualStr(a, b) {
  const ba = Buffer.from(String(a ?? ''), 'utf8');
  const bb = Buffer.from(String(b ?? ''), 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function parseArgs(raw) {
  if (raw && typeof raw === 'object') return raw;
  if (typeof raw === 'string' && raw.trim()) {
    try { const v = JSON.parse(raw); return v && typeof v === 'object' ? v : { value: v }; }
    catch { return { value: raw }; }
  }
  return {};
}

// OpenAI-style tool calls: [{ id, function: { name, arguments: "<json>" } }]
// Returns tool-result messages ready to append to the conversation.
// Unknown tools and tool errors become error results (and failed events),
// matching how chat APIs expect failures to be reported back to the model.
function createOpenAIToolHandler(tools, monitorOrOptions, optsByTool = {}) {
  const monitor = monitorOrOptions?.wrapTools ? monitorOrOptions
    : createMonitor(monitorOrOptions);
  const wrapped = monitor.wrapTools(tools, optsByTool);
  return async function handleToolCalls(toolCalls) {
    const results = [];
    for (const call of toolCalls ?? []) {
      const name = call?.function?.name ?? call?.name;
      const args = parseArgs(call?.function?.arguments ?? call?.arguments ?? call?.args);
      const id = call?.id ?? null;
      if (!wrapped[name]) {
        monitor.record({ tool: name ?? 'unknown', args, status: 'failed' });
        results.push({ tool_call_id: id, role: 'tool',
          content: JSON.stringify({ error: `unknown tool: ${name}` }) });
        continue;
      }
      try {
        const out = await wrapped[name](args);
        results.push({ tool_call_id: id, role: 'tool',
          content: typeof out === 'string' ? out : JSON.stringify(out ?? null) });
      } catch (err) {
        results.push({ tool_call_id: id, role: 'tool',
          content: JSON.stringify({ error: String(err?.message ?? err),
            blocked: err instanceof MonitorBlockedError }) });
      }
    }
    return results;
  };
}

// MCP-style callTool: wrap a single dispatch function
//   callTool({ name, arguments }) -> result
// (client.callTool, a server handler, or your own router).
function wrapCallTool(callTool, monitorOrOptions, optsByTool = {}) {
  const monitor = monitorOrOptions?.wrapTool ? monitorOrOptions
    : createMonitor(monitorOrOptions);
  return async function monitoredCallTool(request, ...rest) {
    const name = request?.name ?? request?.params?.name ?? 'unknown';
    const args = parseArgs(request?.arguments ?? request?.params?.arguments);
    const opts = optsByTool[name] ?? optsByTool['*'] ?? {};
    const run = monitor.wrapTool(name,
      () => callTool(request, ...rest), { ...opts, argsOf: () => args });
    return run();
  };
}

// Node http ingest endpoint: POST a JSON event (or { events: [...] }) and
// it is recorded + checked. Response: { verdict, anomalies } with types
// only — never echoes raw input. Supports optional constant-time bearer /
// x-api-key authentication (authToken), strict content-type check, and
// immediate stream abort on payload > maxBytes (DoS protection).
function createIngestHandler(monitorOrOptions, { maxBytes = 64 * 1024, authToken = null } = {}) {
  const monitor = monitorOrOptions?.record ? monitorOrOptions
    : createMonitor(monitorOrOptions);
  const secHeaders = {
    'content-type': 'application/json',
    'x-content-type-options': 'nosniff',
    'cache-control': 'no-store',
  };
  return function ingestHandler(req, res) {
    if (req.method !== 'POST') { res.writeHead(405, secHeaders); res.end(JSON.stringify({ error: 'method not allowed' })); return; }
    if (authToken) {
      const authHeader = String(req.headers?.authorization ?? '');
      const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
      const apiKey = String(req.headers?.['x-api-key'] ?? '').trim();
      const provided = bearer || apiKey;
      if (!provided || !timingSafeEqualStr(provided, authToken)) {
        res.writeHead(401, secHeaders);
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
    }
    const ct = req.headers?.['content-type'];
    if (ct && !String(ct).toLowerCase().includes('application/json')) {
      res.writeHead(415, secHeaders);
      res.end(JSON.stringify({ error: 'content-type must be application/json' }));
      return;
    }
    let size = 0; let aborted = false; const chunks = [];
    req.on('error', () => {
      aborted = true;
      if (!res.writableEnded) { res.writeHead(400, secHeaders); res.end(JSON.stringify({ error: 'request error' })); }
    });
    req.on('data', (c) => {
      if (aborted) return;
      size += c.length;
      if (size > maxBytes) {
        aborted = true;
        res.writeHead(413, secHeaders);
        res.end(JSON.stringify({ error: 'payload too large' }));
        if (typeof req.destroy === 'function') req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (aborted || res.writableEnded) return;
      let parsed;
      try { parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
      catch { res.writeHead(400, secHeaders);
        res.end(JSON.stringify({ error: 'invalid json' })); return; }
      const events = Array.isArray(parsed) ? parsed : (parsed.events ?? [parsed]);
      const anomalies = [];
      for (const e of events) anomalies.push(...monitor.record(e).anomalies);
      const { summary } = monitor.report();
      res.writeHead(summary.verdict === 'alert' ? 422 : 200, secHeaders);
      res.end(JSON.stringify({ verdict: summary.verdict,
        events: summary.events,
        anomalies: anomalies.map((a) => ({ type: a.type, severity: a.severity, tool: a.tool })) }));
    });
  };
}

module.exports = { createOpenAIToolHandler, wrapCallTool, createIngestHandler, parseArgs };
