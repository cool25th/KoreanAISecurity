'use strict';
// Adapters: plug the monitor into common assistant tool-calling shapes
// without taking a dependency on any vendor SDK. No API keys involved —
// these wrap the tool-execution side that already runs in your process.
const { createMonitor, MonitorBlockedError } = require('./sdk');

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
// only — never echoes raw input. Put this behind your own auth/gateway;
// it is a local collection point, not a public API.
function createIngestHandler(monitorOrOptions, { maxBytes = 64 * 1024 } = {}) {
  const monitor = monitorOrOptions?.record ? monitorOrOptions
    : createMonitor(monitorOrOptions);
  return function ingestHandler(req, res) {
    if (req.method !== 'POST') { res.writeHead(405); res.end(); return; }
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size <= maxBytes) chunks.push(c); });
    req.on('end', () => {
      if (size > maxBytes) { res.writeHead(413); res.end(); return; }
      let parsed;
      try { parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
      catch { res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid json' })); return; }
      const events = Array.isArray(parsed) ? parsed : (parsed.events ?? [parsed]);
      const anomalies = [];
      for (const e of events) anomalies.push(...monitor.record(e).anomalies);
      const { summary } = monitor.report();
      res.writeHead(summary.verdict === 'alert' ? 422 : 200,
        { 'content-type': 'application/json' });
      res.end(JSON.stringify({ verdict: summary.verdict,
        events: summary.events,
        anomalies: anomalies.map((a) => ({ type: a.type, severity: a.severity, tool: a.tool })) }));
    });
  };
}

module.exports = { createOpenAIToolHandler, wrapCallTool, createIngestHandler, parseArgs };
