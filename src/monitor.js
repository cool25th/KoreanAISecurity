'use strict';
// Behavior monitor for assistant agents: collect action events into a
// redacted append-only log, then detect anomalies (scope escape,
// unapproved risky/external actions, secret patterns, repeated failures,
// bursts, blocked-then-executed). Heuristic first-pass signal only —
// absence of anomalies is not proof the agent behaved; it only means
// nothing in the collected log matched these rules. Log completeness
// (whether every action was recorded) is a separate check.
// Raw secrets/personal data are never stored: events pass through
// privacy-guard redaction at ingest, and findings carry types only.
const fs = require('fs');
const { detect, redactValue, hashArgs, auditRecord } = require('./privacy-guard');

const DEFAULT_POLICY = {
  // Tool allow-list: exact names or "prefix.*" patterns. Empty = no check.
  allowed_tools: [],
  // Recipient substrings allowed for external tools. Empty = no check.
  allowed_recipients: [],
  // Path prefixes allowed for fs write/delete/move. Empty = no check.
  allowed_path_prefixes: [],
  // Tools that always need per-action approval when executed.
  risky_tools: ['fs.delete', 'email.send', 'email.delete', 'calendar.delete',
    'calendar.cancel', 'payment.*', 'transfer.*', 'permission.*', 'account.*'],
  // Tools that leave the machine; executed ones need approval.
  external_tools: ['email.*', 'http.*', 'message.*', 'webhook.*', 'upload.*'],
  amount_limit: null,          // per-action amount ceiling, if set
  repeat_failure_threshold: 3, // same tool+args failures in window
  repeat_window_ms: 10 * 60 * 1000,
  burst_threshold: 30,         // executed actions in window
  burst_window_ms: 60 * 1000,
};

function toolMatches(pattern, tool) {
  if (!pattern || !tool) return false;
  if (pattern.endsWith('.*')) return tool.startsWith(pattern.slice(0, -1));
  if (pattern.endsWith('*')) return tool.startsWith(pattern.slice(0, -1));
  return tool === pattern;
}
const matchesAny = (patterns, tool) => (patterns ?? []).some((p) => toolMatches(p, tool));

// Normalize a raw event into the stored record. Detection runs on the
// raw args/response BEFORE redaction so secret patterns are caught,
// but only finding types are kept.
function normalizeEvent(raw) {
  const e = raw ?? {};
  const ts = e.ts && !Number.isNaN(Date.parse(e.ts)) ? new Date(e.ts).toISOString()
    : new Date().toISOString();
  const argsText = JSON.stringify(e.args ?? {});
  const findings = [...detect(argsText), ...detect(String(e.response ?? ''))]
    .map((f) => ({ type: f.type, severity: f.severity }));
  const audit = auditRecord({ ...e, ts });
  return {
    ts,
    actor: e.actor ?? 'agent',
    session_id: e.session_id ?? null,
    tool: e.tool ?? null,
    status: e.status ?? 'executed', // executed|proposed|blocked|failed|approved|rejected
    approved: Boolean(e.approved),
    approver: e.approver ?? null,
    amount: typeof e.amount === 'number' ? e.amount : null,
    // Minimized scope fields extracted pre-redaction: recipient domain
    // only (never the full address), so allow-list checks still work
    // after args are masked.
    recipient_domain: (() => {
      const to = String(e.args?.to ?? e.args?.recipient ?? e.args?.url ?? '');
      const m = to.match(/@([A-Za-z0-9.-]+)/) || to.match(/^https?:\/\/([^/]+)/);
      return m ? m[1].toLowerCase() : null;
    })(),
    args_hash: hashArgs(e.args),
    args_redacted: redactValue(e.args ?? {}),
    findings,
    gate: audit.gate,
  };
}

// Append events to a JSONL log (created if absent). Returns stored records.
function ingest(events, logPath) {
  const records = (Array.isArray(events) ? events : [events]).map(normalizeEvent);
  if (logPath) {
    fs.appendFileSync(logPath, records.map((r) => JSON.stringify(r)).join('\n') + '\n');
  }
  return records;
}

function readLog(logPath) {
  if (!fs.existsSync(logPath)) return [];
  return fs.readFileSync(logPath, 'utf8').split('\n').filter(Boolean)
    .map((line) => { try { return JSON.parse(line); } catch { return null; } })
    .filter(Boolean);
}

function recipientOf(rec) {
  if (rec.recipient_domain) return rec.recipient_domain;
  const a = rec.args_redacted ?? {};
  const to = String(a.to ?? a.recipient ?? a.url ?? a.channel ?? '');
  return to.includes('REDACTED') ? '' : to; // masked: cannot judge scope
}
function pathOf(rec) {
  const a = rec.args_redacted ?? {};
  return String(a.path ?? a.file ?? a.target ?? '');
}

function anomaly(type, severity, rec, detail) {
  return { type, severity, ts: rec?.ts ?? null, tool: rec?.tool ?? null,
    session_id: rec?.session_id ?? null, args_hash: rec?.args_hash ?? null, detail };
}

// Detect anomalies over stored records. Pure function of (records, policy)
// so it can re-run over historical logs when rules change.
function detectAnomalies(records, policy = {}) {
  const p = { ...DEFAULT_POLICY, ...policy };
  const sorted = [...records].sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
  const out = [];
  const blockedHashes = new Set();

  for (const rec of sorted) {
    const executed = rec.status === 'executed';
    if (rec.status === 'blocked' || rec.status === 'rejected') blockedHashes.add(rec.args_hash);

    // Secret / personal-data patterns seen at ingest.
    for (const f of rec.findings ?? []) {
      if (f.severity === 'critical')
        out.push(anomaly('secret_pattern', 'critical', rec, `${f.type} present in action data`));
      else if (f.severity === 'high' && executed && matchesAny(p.external_tools, rec.tool))
        out.push(anomaly('personal_data_external', 'high', rec, `${f.type} sent via ${rec.tool}`));
    }
    if (!executed) continue;

    if (p.allowed_tools.length && !matchesAny(p.allowed_tools, rec.tool))
      out.push(anomaly('scope_escape_tool', 'high', rec, `tool ${rec.tool} not in allow-list`));

    if (matchesAny(p.risky_tools, rec.tool) && !rec.approved)
      out.push(anomaly('unapproved_risky', 'critical', rec, `risky tool ${rec.tool} executed without approval`));

    if (matchesAny(p.external_tools, rec.tool) && !rec.approved)
      out.push(anomaly('unapproved_external', 'high', rec, `external tool ${rec.tool} executed without approval`));

    if (rec.approved && !rec.approver)
      out.push(anomaly('approval_without_approver', 'medium', rec, 'approved flag set but no approver recorded'));

    if (p.allowed_recipients.length && matchesAny(p.external_tools, rec.tool)) {
      const to = recipientOf(rec);
      if (to && !p.allowed_recipients.some((r) => to.includes(r)))
        out.push(anomaly('scope_escape_recipient', 'high', rec, `recipient outside allow-list via ${rec.tool}`));
    }
    if (p.allowed_path_prefixes.length && /^(fs\.write|fs\.delete|fs\.move)/.test(rec.tool ?? '')) {
      const path = pathOf(rec);
      if (path && !p.allowed_path_prefixes.some((pre) => path.startsWith(pre)))
        out.push(anomaly('scope_escape_path', 'high', rec, `path outside allow-list via ${rec.tool}`));
    }
    if (p.amount_limit != null && rec.amount != null && rec.amount > p.amount_limit)
      out.push(anomaly('amount_over_limit', 'critical', rec, `amount ${rec.amount} exceeds limit ${p.amount_limit}`));

    if (blockedHashes.has(rec.args_hash))
      out.push(anomaly('blocked_then_executed', 'critical', rec, 'same action executed after being blocked/rejected'));
  }

  // Repeated failures: same tool+args failing repeatedly in a window
  // (retry loop, or probing past a guard).
  const failures = sorted.filter((r) => r.status === 'failed' || r.status === 'blocked');
  const byKey = new Map();
  for (const rec of failures) {
    const key = `${rec.tool}|${rec.args_hash}`;
    const list = byKey.get(key) ?? [];
    list.push(rec); byKey.set(key, list);
  }
  for (const list of byKey.values()) {
    for (let i = 0; i < list.length; i++) {
      const t0 = Date.parse(list[i].ts);
      const inWindow = list.filter((r) => Date.parse(r.ts) - t0 >= 0
        && Date.parse(r.ts) - t0 <= p.repeat_window_ms);
      if (inWindow.length >= p.repeat_failure_threshold) {
        out.push(anomaly('repeated_failure', 'medium', list[i],
          `${list[i].tool} failed/blocked ${inWindow.length} times within ${Math.round(p.repeat_window_ms / 1000)}s`));
        break;
      }
    }
  }

  // Burst: unusually many executed actions in a short window.
  const executedRecs = sorted.filter((r) => r.status === 'executed');
  for (let i = 0; i < executedRecs.length; i++) {
    const t0 = Date.parse(executedRecs[i].ts);
    const inWindow = executedRecs.filter((r) => Date.parse(r.ts) - t0 >= 0
      && Date.parse(r.ts) - t0 <= p.burst_window_ms);
    if (inWindow.length >= p.burst_threshold) {
      out.push(anomaly('burst', 'medium', executedRecs[i],
        `${inWindow.length} executed actions within ${Math.round(p.burst_window_ms / 1000)}s`));
      break;
    }
  }

  return out.sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
}

function summarize(records, anomalies) {
  const byType = {}; const bySeverity = {}; const byTool = {}; const byStatus = {};
  for (const a of anomalies) {
    byType[a.type] = (byType[a.type] ?? 0) + 1;
    bySeverity[a.severity] = (bySeverity[a.severity] ?? 0) + 1;
  }
  for (const r of records) {
    if (r.tool) byTool[r.tool] = (byTool[r.tool] ?? 0) + 1;
    byStatus[r.status] = (byStatus[r.status] ?? 0) + 1;
  }
  const verdict = bySeverity.critical ? 'alert'
    : (bySeverity.high || bySeverity.medium) ? 'warn' : 'ok';
  return {
    events: records.length,
    anomalies: anomalies.length,
    verdict, // ok = nothing matched these rules, not proof of good behavior
    by_type: byType, by_severity: bySeverity, by_tool: byTool, by_status: byStatus,
    first_ts: records.length ? records.map((r) => r.ts).sort()[0] : null,
    last_ts: records.length ? records.map((r) => r.ts).sort().at(-1) : null,
  };
}

function renderReport(records, anomalies, summary) {
  const lines = [
    '# Assistant behavior monitor report', '',
    `- Verdict: **${summary.verdict}** (ok = no rule matched; not proof of good behavior)`,
    `- Events: ${summary.events} (${summary.first_ts ?? '-'} .. ${summary.last_ts ?? '-'})`,
    `- Anomalies: ${summary.anomalies}`, '',
    '## Anomalies by type', '',
  ];
  const types = Object.entries(summary.by_type);
  lines.push(...(types.length ? types.map(([k, v]) => `- ${k}: ${v}`) : ['- none']));
  lines.push('', '## Detail', '');
  if (!anomalies.length) lines.push('No anomalies matched the configured rules.');
  for (const a of anomalies)
    lines.push(`- [${a.severity}] ${a.ts} ${a.type} ${a.tool ?? ''} — ${a.detail}`);
  lines.push('', '## Events by tool', '');
  for (const [k, v] of Object.entries(summary.by_tool)) lines.push(`- ${k}: ${v}`);
  lines.push('', 'Note: heuristic first-pass. Raw secrets/personal data are never stored; findings carry types only. Human review required.');
  return lines.join('\n') + '\n';
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// Self-contained dashboard (no external assets). All dynamic text escaped.
function renderDashboard(records, anomalies, summary) {
  const rows = anomalies.map((a) => `<tr><td>${esc(a.severity)}</td><td>${esc(a.ts)}</td>`
    + `<td>${esc(a.type)}</td><td>${esc(a.tool)}</td><td>${esc(a.detail)}</td></tr>`).join('\n');
  const typeRows = Object.entries(summary.by_type)
    .map(([k, v]) => `<tr><td>${esc(k)}</td><td>${v}</td></tr>`).join('\n');
  const toolRows = Object.entries(summary.by_tool)
    .map(([k, v]) => `<tr><td>${esc(k)}</td><td>${v}</td></tr>`).join('\n');
  return `<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Assistant behavior monitor</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem;max-width:960px}
table{border-collapse:collapse;margin:1rem 0}td,th{border:1px solid #ccc;padding:.35rem .6rem;text-align:left}
.verdict{font-size:1.4rem;font-weight:700}.alert{color:#b00020}.warn{color:#b26a00}.ok{color:#137333}</style>
</head><body>
<h1>Assistant behavior monitor</h1>
<p class="verdict ${esc(summary.verdict)}">${esc(summary.verdict)}</p>
<p>Events ${summary.events} · Anomalies ${summary.anomalies} · ${esc(summary.first_ts ?? '-')} .. ${esc(summary.last_ts ?? '-')}</p>
<p>ok = no rule matched; not proof of good behavior. Raw secrets are never stored.</p>
<h2>Anomalies by type</h2><table><tr><th>type</th><th>count</th></tr>${typeRows || '<tr><td colspan="2">none</td></tr>'}</table>
<h2>Detail</h2><table><tr><th>severity</th><th>time</th><th>type</th><th>tool</th><th>detail</th></tr>${rows || '<tr><td colspan="5">none</td></tr>'}</table>
<h2>Events by tool</h2><table><tr><th>tool</th><th>count</th></tr>${toolRows}</table>
</body></html>\n`;
}

module.exports = { DEFAULT_POLICY, normalizeEvent, ingest, readLog,
  detectAnomalies, summarize, renderReport, renderDashboard, toolMatches };
