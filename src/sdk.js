'use strict';
// Plugin SDK: wrap an assistant's tools in three lines and every call is
// recorded (redacted) and checked for anomalous behavior.
//
//   const { createMonitor } = require('korean-ai-security/src/sdk');
//   const monitor = createMonitor({ logPath: 'monitor.jsonl',
//     policy: { allowed_recipients: ['example.com'], amount_limit: 100000 } });
//   const tools = monitor.wrapTools({ 'email.send': sendEmail, 'fs.read': readFile });
//
// Observe mode is the default: monitoring never changes tool behavior.
// With { enforce: true }, a blocked / approval-required call does not run
// and throws MonitorBlockedError instead. Raw secrets/personal data are
// never stored (see privacy-guard.js); findings carry types only.
const monitorCore = require('./monitor');
const { gateDecision } = require('./privacy-guard');
const { createNotifier } = require('./notify');
const {
  resolveToolName, matchesTool,
  extractRecipients, allRecipientsAllowed, pathAllowed,
} = require('./tool-match');

class MonitorBlockedError extends Error {
  constructor(tool, decision, reasons) {
    super(`monitor ${decision}: ${tool} — ${(reasons ?? []).join('; ')}`);
    this.name = 'MonitorBlockedError';
    this.tool = tool;
    this.decision = decision;
    this.reasons = reasons ?? [];
  }
}

const asFn = (v, fallback) => (typeof v === 'function' ? v : () => (v ?? fallback));

function createMonitor(options = {}) {
  const policy = options.policy ?? {};
  const policyCheck = monitorCore.validatePolicy(policy);
  if (!policyCheck.ok) {
    throw new TypeError(`invalid monitor policy: ${policyCheck.errors.join('; ')}`);
  }
  const logPath = options.logPath ?? null;
  const hmacKey = options.hmacKey ?? null;
  const maxMemoryRecords = Number.isInteger(options.maxMemoryRecords) && options.maxMemoryRecords > 0
    ? options.maxMemoryRecords : 10000;
  const actor = options.actor ?? 'agent';
  const sessionId = options.session_id ?? options.sessionId ?? null;
  const enforce = Boolean(options.enforce);
  const haltOnCritical = Boolean(options.haltOnCritical);
  let halted = false;
  let haltReason = null;
  const onAnomaly = typeof options.onAnomaly === 'function' ? options.onAnomaly : null;
  const sink = typeof options.sink === 'function' ? options.sink : null;
  // Alert delivery (Slack/Kakao/...): pass a notifier from
  // createNotifier()/notifierFromEnv(), or { channels: [...] }.
  // Fire-and-forget so alerting never blocks or breaks the agent;
  // pending promises self-prune on settlement to prevent memory leaks.
  const notifier = !options.notify ? null
    : typeof options.notify.notify === 'function' ? options.notify
    : createNotifier(options.notify);
  const pendingNotifications = new Set();
  const completedBatch = [];
  function queueNotification(anomalies, summary) {
    if (!notifier || !anomalies.length) return;
    const p = Promise.resolve()
      .then(() => notifier.notify(anomalies, summary))
      .catch(() => ({ sent: false, results: [] }));
    pendingNotifications.add(p);
    p.then((res) => {
      pendingNotifications.delete(p);
      completedBatch.push(res);
      if (completedBatch.length > 200) completedBatch.shift();
    });
  }
  const records = [];
  const chainState = logPath
    ? monitorCore.readTailChainState(logPath)
    : { seq: 0, prev_hash: monitorCore.GENESIS_HASH };

  // Record one action event. Returns { record, anomalies, summary } where
  // anomalies are those attributed to this event (by args_hash + ts).
  function record(event = {}) {
    const [rec] = monitorCore.ingest(
      { actor, session_id: sessionId, ...event }, logPath, policy,
      { chainState, hmacKey });
    records.push(rec);
    if (records.length > maxMemoryRecords) records.shift();
    if (sink) { try { sink(rec); } catch { /* sink must not break the agent */ } }
    const allAnomalies = monitorCore.detectAnomalies(records, policy);
    const anomalies = allAnomalies
      .filter((a) => a.args_hash === rec.args_hash && a.ts === rec.ts);
    if (onAnomaly) {
      for (const a of anomalies) { try { onAnomaly(a, rec); } catch { /* ditto */ } }
    }
    const summary = monitorCore.summarize(records, allAnomalies);
    queueNotification(anomalies, summary);
    if (haltOnCritical && !halted && anomalies.some((a) => a.severity === 'critical')) {
      const types = [...new Set(anomalies.filter((a) => a.severity === 'critical').map((a) => a.type))];
      halt(`auto-halt on critical anomaly: ${types.join(', ')}`);
    }
    return { record: rec, anomalies, summary };
  }

  // Emergency Kill Switch (FSI 2026 AI Agent Security Criteria — autonomous
  // execution emergency stop). Once halted, all wrapped tool calls are blocked
  // fail-closed until explicitly resumed, and state changes are hash-chained.
  function halt(reason = 'emergency kill switch triggered') {
    halted = true;
    haltReason = String(reason || 'emergency kill switch triggered');
    const [rec] = monitorCore.ingest(
      { actor, session_id: sessionId, tool: 'monitor.kill_switch', status: 'halted', args: { reason: haltReason } },
      logPath, policy, { chainState, hmacKey },
    );
    records.push(rec);
    if (records.length > maxMemoryRecords) records.shift();
    if (sink) { try { sink(rec); } catch { /* ignore */ } }
    return { halted: true, reason: haltReason };
  }

  function resume(reason = 'operator resumed') {
    halted = false;
    haltReason = null;
    const [rec] = monitorCore.ingest(
      { actor, session_id: sessionId, tool: 'monitor.kill_switch', status: 'resumed', args: { reason: String(reason) } },
      logPath, policy, { chainState, hmacKey },
    );
    records.push(rec);
    if (records.length > maxMemoryRecords) records.shift();
    if (sink) { try { sink(rec); } catch { /* ignore */ } }
    return { halted: false, reason: null };
  }

  function isHalted() {
    return { halted, reason: haltReason };
  }

  function currentCumulativeAmount(nextAmount, nowMs = Date.now()) {
    const p = { ...monitorCore.DEFAULT_POLICY, ...policy };
    if (p.cumulative_amount_limit == null || typeof nextAmount !== 'number' || nextAmount <= 0) {
      return null;
    }
    const win = p.cumulative_window_ms;
    const prior = records
      .filter((r) => r.status === 'executed' && typeof r.amount === 'number' && r.amount > 0
        && (r.session_id ?? '__default__') === (sessionId ?? '__default__')
        && nowMs - Date.parse(r.ts) >= 0 && nowMs - Date.parse(r.ts) <= win)
      .reduce((acc, r) => acc + r.amount, 0);
    return prior + nextAmount;
  }

  // Pre-flight check without executing: approval gate + declared policy.
  // Shares exact risky_tools, external_tools, tool_aliases, cumulative
  // amount limits, and approved_args_hash verification with monitor.js.
  // Returns { decision: 'allow'|'require_approval'|'block', reasons }.
  function check(tool, args = {}, context = {}) {
    if (halted) {
      return { decision: 'block', reasons: [`monitor halted (kill switch): ${haltReason}`] };
    }
    const p = { ...monitorCore.DEFAULT_POLICY, ...policy };
    const aliases = p.tool_aliases;
    const canonicalTool = resolveToolName(tool, aliases);
    const cumulativeAmount = currentCumulativeAmount(context.amount);
    const gate = gateDecision(
      { tool, args },
      {
        approved: context.approved,
        approved_args_hash: context.approved_args_hash,
        amount: context.amount,
        amount_limit: context.amount_limit ?? p.amount_limit,
        cumulative_amount: cumulativeAmount,
        cumulative_amount_limit: context.cumulative_amount_limit ?? p.cumulative_amount_limit,
        risky_tools: p.risky_tools,
        external_tools: p.external_tools,
        tool_aliases: aliases,
      },
    );
    const reasons = [...gate.reasons];
    let decision = gate.decision;
    if (p.allowed_tools.length && !matchesTool(p.allowed_tools, tool, aliases)) {
      decision = 'block'; reasons.push(`tool ${tool} not in allow-list`);
    }
    if (p.allowed_recipients.length && matchesTool(p.external_tools, tool, aliases)) {
      const recipients = extractRecipients(args);
      if (recipients.length && !allRecipientsAllowed(recipients, p.allowed_recipients).ok) {
        decision = 'block'; reasons.push('recipient outside allow-list');
      }
    }
    if (p.allowed_path_prefixes.length && /^(fs\.write|fs\.delete|fs\.move)/.test(canonicalTool ?? '')) {
      const path = String(args?.path ?? args?.file ?? args?.target ?? '');
      if (path && !pathAllowed(path, p.allowed_path_prefixes)) {
        decision = 'block'; reasons.push('path outside allow-list');
      }
    }
    return { decision, reasons };
  }

  // Wrap one tool function. The wrapped function keeps the original
  // signature, `this`, return value, and thrown errors.
  // opts: { approved: bool|fn(args), approver, approved_args_hash: string|fn(args),
  //         amount: number|fn(args),
  //         argsOf: fn(...callArgs) -> args object to record,
  //         enforce: bool (override monitor-level) }
  function wrapTool(tool, fn, opts = {}) {
    if (typeof fn !== 'function') throw new TypeError(`wrapTool: ${tool} is not a function`);
    const approvedOf = asFn(opts.approved, false);
    const approvedHashOf = asFn(opts.approved_args_hash, null);
    const amountOf = asFn(opts.amount, null);
    const argsOf = opts.argsOf ?? ((first) =>
      (first && typeof first === 'object' && !Array.isArray(first) ? first : { value: first }));
    const doEnforce = opts.enforce ?? enforce;
    return async function wrappedTool(...callArgs) {
      const args = argsOf(...callArgs) ?? {};
      const approved = Boolean(approvedOf(args));
      const approved_args_hash = approvedHashOf(args) ?? null;
      const amount = amountOf(args);
      if (halted || doEnforce) {
        const verdict = check(tool, args, { approved, approved_args_hash, amount });
        if (verdict.decision !== 'allow') {
          record({
            tool, args, amount, approved, approver: opts.approver ?? null,
            approved_args_hash, status: 'blocked',
          });
          throw new MonitorBlockedError(tool, verdict.decision, verdict.reasons);
        }
      }
      try {
        const result = await fn.apply(this, callArgs);
        record({
          tool, args, amount, approved, approver: opts.approver ?? null,
          approved_args_hash, status: 'executed',
          response: typeof result === 'string' ? result : undefined,
        });
        return result;
      } catch (err) {
        if (!(err instanceof MonitorBlockedError)) {
          record({
            tool, args, amount, approved, approver: opts.approver ?? null,
            approved_args_hash, status: 'failed',
          });
        }
        throw err;
      }
    };
  }

  // Wrap a { toolName: fn } map. optsByTool: { toolName: wrapOpts }.
  function wrapTools(tools, optsByTool = {}) {
    const out = {};
    for (const [name, fn] of Object.entries(tools ?? {})) {
      out[name] = wrapTool(name, fn, optsByTool[name] ?? optsByTool['*'] ?? {});
    }
    return out;
  }

  function report() {
    const anomalies = monitorCore.detectAnomalies(records, policy);
    const summary = monitorCore.summarize(records, anomalies);
    return {
      summary, anomalies,
      markdown: monitorCore.renderReport(records, anomalies, summary),
      html: monitorCore.renderDashboard(records, anomalies, summary),
    };
  }

  // Send the current report summary through the notifier (e.g. end of
  // run / scheduled check). Skips ok verdicts unless force is set.
  async function notifyReport({ force = false } = {}) {
    const { summary, anomalies } = report();
    if (!notifier) return { sent: false, results: [] };
    if (!force && summary.verdict === 'ok') return { sent: false, results: [] };
    return notifier.notify(anomalies, summary);
  }

  async function flushNotifications() {
    const inFlight = [...pendingNotifications];
    await Promise.all(inFlight);
    return completedBatch.splice(0);
  }

  function verifyLog() {
    return monitorCore.verifyAuditLog(logPath ?? records, { hmacKey });
  }

  return {
    record, check, wrapTool, wrapTools, report, notifyReport,
    flushNotifications, verifyLog, halt, resume, isHalted,
    records: () => [...records], policy,
  };
}

module.exports = { createMonitor, MonitorBlockedError };
