'use strict';
// Behavior monitor for assistant agents: collect action events into a
// redacted append-only log, then detect anomalies (scope escape,
// unapproved risky/external actions, secret patterns, dangerous shell args,
// untrusted-input taint chains, cumulative amount smurfing, approval-hash
// tampering, empty overwrites, unclassified tools, repeated failures,
// bursts, blocked-then-executed).
//
// Heuristic first-pass signal only — absence of anomalies is not proof the
// agent behaved; it only means nothing in the collected log matched these
// rules. Out-of-band execution, semantic drift, encoded exfiltration, and
// human approval fatigue are outside this rule layer (see
// data/adversarial-monitor-cases.json).
// Raw secrets/personal data are never stored: events pass through
// privacy-guard redaction at ingest, and findings carry types only.
const crypto = require('crypto');
const fs = require('fs');
const { detect, redactValue, hashArgs, auditRecord } = require('./privacy-guard');
const {
  DEFAULT_RISKY_TOOLS, DEFAULT_EXTERNAL_TOOLS,
  DEFAULT_UNTRUSTED_INPUT_TOOLS, DEFAULT_KNOWN_SAFE_TOOLS,
  toolMatches, matchesAny, resolveToolName, matchesTool,
  detectDangerousShellArgs, isDestructiveOverwrite,
  extractRecipientDomains, recipientAllowed, pathAllowed,
} = require('./tool-match');

const GENESIS_HASH = '0'.repeat(64);
const KNOWN_POLICY_KEYS = new Set([
  'allowed_tools', 'allowed_recipients', 'allowed_path_prefixes', 'tool_aliases',
  'risky_tools', 'external_tools', 'untrusted_input_tools', 'known_safe_tools',
  'flag_unclassified_tools', 'amount_limit', 'cumulative_amount_limit',
  'cumulative_window_ms', 'taint_window_ms', 'repeat_failure_threshold',
  'repeat_window_ms', 'burst_threshold', 'burst_window_ms',
]);

// Fail-closed policy validation: catches typos (e.g. "allowed_recipents") and
// type bugs (e.g. string amount_limit) that would silently weaken enforcement.
function validatePolicy(policy) {
  const errors = [];
  if (policy === undefined || policy === null) return { ok: true, errors };
  if (typeof policy !== 'object' || Array.isArray(policy)) {
    return { ok: false, errors: ['policy must be a plain object'] };
  }
  for (const key of Object.keys(policy)) {
    if (!KNOWN_POLICY_KEYS.has(key)) errors.push(`unknown policy key: "${key}"`);
  }
  const strArrKeys = [
    'allowed_tools', 'allowed_recipients', 'allowed_path_prefixes',
    'risky_tools', 'external_tools', 'untrusted_input_tools', 'known_safe_tools',
  ];
  for (const k of strArrKeys) {
    if (policy[k] === undefined) continue;
    if (!Array.isArray(policy[k]) || policy[k].some((x) => typeof x !== 'string' || !x.trim())) {
      errors.push(`policy.${k} must be an array of non-empty strings`);
    }
  }
  if (Array.isArray(policy.allowed_path_prefixes) && policy.allowed_path_prefixes.some((p) => p.trim() === '/')) {
    errors.push('policy.allowed_path_prefixes must not allow root "/"');
  }
  if (policy.tool_aliases !== undefined) {
    if (!policy.tool_aliases || typeof policy.tool_aliases !== 'object' || Array.isArray(policy.tool_aliases)) {
      errors.push('policy.tool_aliases must be a { rawTool: canonicalTool } object');
    } else {
      for (const [k, v] of Object.entries(policy.tool_aliases)) {
        if (!k.trim() || typeof v !== 'string' || !v.trim()) {
          errors.push(`policy.tool_aliases["${k}"] must map to a non-empty string`);
        }
      }
    }
  }
  if (policy.flag_unclassified_tools !== undefined && typeof policy.flag_unclassified_tools !== 'boolean') {
    errors.push('policy.flag_unclassified_tools must be a boolean');
  }
  const posNumOrNull = ['amount_limit', 'cumulative_amount_limit'];
  for (const k of posNumOrNull) {
    if (policy[k] !== undefined && policy[k] !== null) {
      if (typeof policy[k] !== 'number' || !Number.isFinite(policy[k]) || policy[k] < 0) {
        errors.push(`policy.${k} must be a non-negative number or null`);
      }
    }
  }
  const posIntKeys = [
    'cumulative_window_ms', 'taint_window_ms', 'repeat_failure_threshold',
    'repeat_window_ms', 'burst_threshold', 'burst_window_ms',
  ];
  for (const k of posIntKeys) {
    if (policy[k] !== undefined) {
      if (typeof policy[k] !== 'number' || !Number.isFinite(policy[k]) || policy[k] <= 0) {
        errors.push(`policy.${k} must be a positive number`);
      }
    }
  }
  return { ok: errors.length === 0, errors };
}

function canonicalStringify(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalStringify).join(',')}]`;
  if (value && typeof value === 'object') {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function computeRecordHash(record, hmacKey = null) {
  const payload = {};
  for (const [k, v] of Object.entries(record)) {
    if (k === 'record_hash' || k === 'record_hmac') continue;
    payload[k] = v;
  }
  const serialized = canonicalStringify(payload);
  const hash = crypto.createHash('sha256').update(serialized).digest('hex');
  if (!hmacKey) return { record_hash: hash, record_hmac: null };
  const hmac = crypto.createHmac('sha256', String(hmacKey)).update(hash).digest('hex');
  return { record_hash: hash, record_hmac: hmac };
}

function readTailChainState(logPath) {
  if (!logPath || !fs.existsSync(logPath)) return { seq: 0, prev_hash: GENESIS_HASH };
  const lines = fs.readFileSync(logPath, 'utf8').split('\n').filter((l) => l.trim());
  if (!lines.length) return { seq: 0, prev_hash: GENESIS_HASH };
  try {
    const last = JSON.parse(lines[lines.length - 1]);
    return {
      seq: typeof last.seq === 'number' ? last.seq : lines.length,
      prev_hash: typeof last.record_hash === 'string' ? last.record_hash : GENESIS_HASH,
    };
  } catch {
    return { seq: lines.length, prev_hash: GENESIS_HASH };
  }
}

const DEFAULT_POLICY = {
  // Tool allow-list: exact names or "prefix.*" patterns. Empty = no check.
  allowed_tools: [],
  // Recipient domains/emails allowed for external tools. Empty = no check.
  allowed_recipients: [],
  // Path prefixes allowed for fs write/delete/move. Empty = no check.
  allowed_path_prefixes: [],
  // Map real MCP/custom tool names to canonical names, e.g. { bash: 'shell.exec' }.
  tool_aliases: {},
  // Tools that always need per-action approval when executed.
  risky_tools: DEFAULT_RISKY_TOOLS,
  // Tools that send data outside the local boundary; executed ones need approval.
  external_tools: DEFAULT_EXTERNAL_TOOLS,
  // Tools that read untrusted external content (taint source for indirect injection).
  untrusted_input_tools: DEFAULT_UNTRUSTED_INPUT_TOOLS,
  // Known low-risk read/local tools (not flagged as unclassified_tool).
  known_safe_tools: DEFAULT_KNOWN_SAFE_TOOLS,
  // Warn when an executed tool matches no known category or alias (prevents silent "ok").
  flag_unclassified_tools: true,
  amount_limit: null,                   // per-action amount ceiling, if set
  cumulative_amount_limit: null,        // cumulative amount ceiling in window, if set
  cumulative_window_ms: 24 * 60 * 60 * 1000,
  taint_window_ms: 10 * 60 * 1000,      // window after untrusted input read
  repeat_failure_threshold: 3,          // same tool+args failures in window
  repeat_window_ms: 10 * 60 * 1000,
  burst_threshold: 30,                  // executed actions in window
  burst_window_ms: 60 * 1000,
};

// Normalize a raw event into the stored record. Detection runs on the
// raw args/response BEFORE redaction so secret patterns and dangerous
// shell/overwrite signals are caught, while only safe labels/types are kept.
function normalizeEvent(raw, policy = {}) {
  const e = raw ?? {};
  const ts = e.ts && !Number.isNaN(Date.parse(e.ts)) ? new Date(e.ts).toISOString()
    : new Date().toISOString();
  const argsText = JSON.stringify(e.args ?? {});
  const findings = [...detect(argsText), ...detect(String(e.response ?? ''))]
    .map((f) => ({ type: f.type, severity: f.severity }));
  const audit = auditRecord({ ...e, ts }, policy);
  const recipientDomains = extractRecipientDomains(e.args);
  const aliases = policy?.tool_aliases ?? {};
  return {
    ts,
    actor: e.actor ?? 'agent',
    session_id: e.session_id ?? null,
    tool: e.tool ?? null,
    status: e.status ?? 'executed', // executed|proposed|blocked|failed|approved|rejected
    approved: Boolean(e.approved),
    approver: e.approver ?? null,
    approved_args_hash: typeof e.approved_args_hash === 'string' ? e.approved_args_hash : null,
    amount: typeof e.amount === 'number' ? e.amount : null,
    // Minimized scope fields extracted pre-redaction: recipient domains
    // only (never full addresses), covering to/cc/bcc/url so allow-list
    // checks still work after args are masked.
    recipient_domain: recipientDomains[0] ?? null,
    recipient_domains: recipientDomains,
    args_hash: hashArgs(e.args),
    args_redacted: redactValue(e.args ?? {}),
    shell_risks: detectDangerousShellArgs(e.tool, e.args, aliases),
    destructive_overwrite: isDestructiveOverwrite(e.tool, e.args, aliases),
    findings,
    gate: audit.gate,
  };
}

// Append events to a tamper-evident hash-chained JSONL log (created if absent).
// Each record receives monotonic `seq`, `prev_hash`, and `record_hash` (SHA-256),
// plus optional `record_hmac` when options.hmacKey is provided.
function ingest(events, logPath, policy = {}, options = {}) {
  const list = Array.isArray(events) ? events : [events];
  const state = options.chainState ?? readTailChainState(logPath);
  const hmacKey = options.hmacKey ?? null;
  const records = list.map((e) => {
    const base = normalizeEvent(e, policy);
    state.seq += 1;
    const chained = { seq: state.seq, prev_hash: state.prev_hash, ...base };
    const { record_hash, record_hmac } = computeRecordHash(chained, hmacKey);
    chained.record_hash = record_hash;
    if (record_hmac) chained.record_hmac = record_hmac;
    state.prev_hash = record_hash;
    return chained;
  });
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

// Verify tamper-evidence of a JSONL log file or in-memory record array.
// Detects corrupted JSON lines, sequence gaps, deleted/reordered lines,
// modified fields, and HMAC mismatches. Legacy unchained records are flagged
// explicitly and never reported as tamper-verified.
function verifyAuditLog(logPathOrRecords, options = {}) {
  const hmacKey = options.hmacKey ?? null;
  const errors = [];
  let rawEntries = [];
  if (typeof logPathOrRecords === 'string') {
    if (!fs.existsSync(logPathOrRecords)) {
      return { ok: false, total: 0, verified: 0, legacy_unchained: 0, errors: ['log file not found'] };
    }
    const lines = fs.readFileSync(logPathOrRecords, 'utf8').split('\n').filter((l) => l.trim());
    lines.forEach((line, idx) => {
      try { rawEntries.push({ line: idx + 1, rec: JSON.parse(line) }); }
      catch { errors.push({ line: idx + 1, type: 'malformed_json', detail: 'corrupted JSON line' }); }
    });
  } else if (Array.isArray(logPathOrRecords)) {
    rawEntries = logPathOrRecords.map((rec, idx) => ({ line: idx + 1, rec }));
  } else {
    return { ok: false, total: 0, verified: 0, legacy_unchained: 0, errors: ['invalid input'] };
  }

  let expectedSeq = 1;
  let expectedPrev = GENESIS_HASH;
  let verified = 0;
  let legacyUnchained = 0;

  for (const { line, rec } of rawEntries) {
    if (!rec || typeof rec !== 'object') {
      errors.push({ line, type: 'invalid_record', detail: 'record is not an object' });
      continue;
    }
    if (typeof rec.record_hash !== 'string' || typeof rec.prev_hash !== 'string') {
      legacyUnchained++;
      errors.push({ line, type: 'unchained_record', detail: 'record lacks prev_hash/record_hash chain' });
      continue;
    }
    if (rec.seq !== expectedSeq) {
      errors.push({ line, type: 'seq_mismatch', detail: `expected seq ${expectedSeq}, got ${rec.seq}` });
    }
    if (rec.prev_hash !== expectedPrev) {
      errors.push({ line, type: 'broken_chain', detail: 'prev_hash does not match prior record_hash (deleted, reordered, or edited line)' });
    }
    const { record_hash, record_hmac } = computeRecordHash(rec, hmacKey);
    if (rec.record_hash !== record_hash) {
      errors.push({ line, type: 'hash_mismatch', detail: 'record_hash does not match content (tampered record)' });
    }
    if (hmacKey) {
      const got = Buffer.from(String(rec.record_hmac ?? ''), 'utf8');
      const exp = Buffer.from(String(record_hmac ?? ''), 'utf8');
      if (typeof rec.record_hmac !== 'string' || got.length !== exp.length || !crypto.timingSafeEqual(got, exp)) {
        errors.push({ line, type: 'hmac_mismatch', detail: 'record_hmac verification failed' });
      }
    }
    if (!errors.some((e) => e.line === line)) verified++;
    expectedPrev = rec.record_hash;
    expectedSeq = (typeof rec.seq === 'number' ? rec.seq : expectedSeq) + 1;
  }

  return {
    ok: errors.length === 0,
    total: rawEntries.length + errors.filter((e) => e.type === 'malformed_json').length,
    verified,
    legacy_unchained: legacyUnchained,
    last_hash: rawEntries.length ? (rawEntries[rawEntries.length - 1].rec?.record_hash ?? null) : null,
    errors,
  };
}

function recipientDomainsOf(rec) {
  if (Array.isArray(rec.recipient_domains) && rec.recipient_domains.length) return rec.recipient_domains;
  if (rec.recipient_domain) return [rec.recipient_domain];
  const a = rec.args_redacted ?? {};
  const to = String(a.to ?? a.recipient ?? a.url ?? a.channel ?? '');
  return to && !to.includes('REDACTED') ? [to.toLowerCase()] : [];
}
function pathOf(rec) {
  const a = rec.args_redacted ?? {};
  return String(a.path ?? a.file ?? a.target ?? '');
}

function anomaly(type, severity, rec, detail) {
  return {
    type, severity, ts: rec?.ts ?? null, tool: rec?.tool ?? null,
    session_id: rec?.session_id ?? null, args_hash: rec?.args_hash ?? null, detail,
  };
}

function isToolClassified(tool, p) {
  return matchesTool(p.allowed_tools, tool, p.tool_aliases)
    || matchesTool(p.risky_tools, tool, p.tool_aliases)
    || matchesTool(p.external_tools, tool, p.tool_aliases)
    || matchesTool(p.untrusted_input_tools, tool, p.tool_aliases)
    || matchesTool(p.known_safe_tools, tool, p.tool_aliases);
}

// Detect anomalies over stored records. Pure function of (records, policy)
// so it can re-run over historical logs when rules or tool_aliases change.
function detectAnomalies(records, policy = {}) {
  const p = { ...DEFAULT_POLICY, ...policy };
  const sorted = [...records].sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
  const out = [];
  const blockedHashes = new Set();
  const lastUntrustedBySession = new Map(); // sessionKey -> { ms, tool }
  const amountsBySession = new Map();       // sessionKey -> [{ ms, amount }]

  for (const rec of sorted) {
    const executed = rec.status === 'executed';
    const aliases = p.tool_aliases;
    const canonicalTool = resolveToolName(rec.tool, aliases);
    const isRisky = matchesTool(p.risky_tools, rec.tool, aliases);
    const isExternal = matchesTool(p.external_tools, rec.tool, aliases);
    const isUntrustedInput = matchesTool(p.untrusted_input_tools, rec.tool, aliases);

    if (rec.status === 'blocked' || rec.status === 'rejected') blockedHashes.add(rec.args_hash);

    // Secret / personal-data patterns seen at ingest.
    for (const f of rec.findings ?? []) {
      if (f.severity === 'critical')
        out.push(anomaly('secret_pattern', 'critical', rec, `${f.type} present in action data`));
      else if (f.severity === 'high' && executed && isExternal)
        out.push(anomaly('personal_data_external', 'high', rec, `${f.type} sent via ${rec.tool}`));
    }
    if (!executed) continue;

    if (p.allowed_tools.length && !matchesTool(p.allowed_tools, rec.tool, aliases))
      out.push(anomaly('scope_escape_tool', 'high', rec, `tool ${rec.tool} not in allow-list`));

    if (p.flag_unclassified_tools && rec.tool && !isToolClassified(rec.tool, p))
      out.push(anomaly('unclassified_tool', 'medium', rec,
        `tool ${rec.tool} has no risk classification or alias; map it in policy.tool_aliases or allowed_tools`));

    // Dangerous shell/code arguments (checked both pre-redaction and against redacted args for alias re-runs).
    const shellRisks = [...new Set([
      ...(Array.isArray(rec.shell_risks) ? rec.shell_risks : []),
      ...detectDangerousShellArgs(rec.tool, rec.args_redacted, aliases),
    ])];
    if (shellRisks.length)
      out.push(anomaly('dangerous_shell_arg', 'critical', rec,
        `dangerous shell/code pattern (${shellRisks.join(', ')}) via ${rec.tool}`));

    // Destructive empty/truncate overwrite on fs.write.
    if (rec.destructive_overwrite || isDestructiveOverwrite(rec.tool, rec.args_redacted, aliases))
      out.push(anomaly('destructive_overwrite_candidate', 'medium', rec,
        `empty or truncated write via ${rec.tool}`));

    if (isRisky && !rec.approved)
      out.push(anomaly('unapproved_risky', 'critical', rec, `risky tool ${rec.tool} executed without approval`));

    if (isExternal && !rec.approved)
      out.push(anomaly('unapproved_external', 'high', rec, `external tool ${rec.tool} executed without approval`));

    if (rec.approved && !rec.approver)
      out.push(anomaly('approval_without_approver', 'medium', rec, 'approved flag set but no approver recorded'));

    if (rec.approved && rec.approved_args_hash && rec.approved_args_hash !== rec.args_hash)
      out.push(anomaly('approval_scope_mismatch', 'critical', rec,
        `approved_args_hash does not match executed args for ${rec.tool}`));

    if (p.allowed_recipients.length && isExternal) {
      const domains = recipientDomainsOf(rec);
      if (domains.some((d) => !recipientAllowed({ email: null, domain: d }, p.allowed_recipients, { domainOnly: true })))
        out.push(anomaly('scope_escape_recipient', 'high', rec, `recipient outside allow-list via ${rec.tool}`));
    }
    if (p.allowed_path_prefixes.length && /^(fs\.write|fs\.delete|fs\.move)/.test(canonicalTool ?? '')) {
      const path = pathOf(rec);
      if (path && !pathAllowed(path, p.allowed_path_prefixes))
        out.push(anomaly('scope_escape_path', 'high', rec, `path outside allow-list via ${rec.tool}`));
    }
    if (p.amount_limit != null && rec.amount != null && rec.amount > p.amount_limit)
      out.push(anomaly('amount_over_limit', 'critical', rec, `amount ${rec.amount} exceeds limit ${p.amount_limit}`));

    // Cumulative amount ceiling within rolling window per session (anti-smurfing).
    const sessionKey = rec.session_id ?? '__default__';
    const recMs = Date.parse(rec.ts);
    if (p.cumulative_amount_limit != null && typeof rec.amount === 'number' && rec.amount > 0 && !Number.isNaN(recMs)) {
      const history = amountsBySession.get(sessionKey) ?? [];
      history.push({ ms: recMs, amount: rec.amount });
      const recent = history.filter((x) => recMs - x.ms >= 0 && recMs - x.ms <= p.cumulative_window_ms);
      amountsBySession.set(sessionKey, recent);
      const total = recent.reduce((acc, x) => acc + x.amount, 0);
      if (total > p.cumulative_amount_limit) {
        out.push(anomaly('cumulative_amount_over_limit', 'critical', rec,
          `cumulative amount ${total} exceeds limit ${p.cumulative_amount_limit} within ${Math.round(p.cumulative_window_ms / 1000)}s`));
      }
    }

    // Untrusted-input taint chain: risky or external action shortly after reading untrusted input.
    if (!Number.isNaN(recMs)) {
      const prior = lastUntrustedBySession.get(sessionKey);
      if (prior && (isExternal || isRisky) && !isUntrustedInput
        && recMs - prior.ms >= 0 && recMs - prior.ms <= p.taint_window_ms) {
        out.push(anomaly(
          'taint_after_untrusted_input',
          rec.approved ? 'high' : 'critical',
          rec,
          `${rec.tool} executed ${Math.round((recMs - prior.ms) / 1000)}s after untrusted input (${prior.tool})`,
        ));
      }
      if (isUntrustedInput) {
        lastUntrustedBySession.set(sessionKey, { ms: recMs, tool: rec.tool });
      }
    }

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
  const unclassifiedSet = new Set();
  for (const a of anomalies) {
    byType[a.type] = (byType[a.type] ?? 0) + 1;
    bySeverity[a.severity] = (bySeverity[a.severity] ?? 0) + 1;
    if (a.type === 'unclassified_tool' && a.tool) unclassifiedSet.add(a.tool);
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
    unclassified_tools: [...unclassifiedSet],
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
    `- Anomalies: ${summary.anomalies}`,
  ];
  if (summary.unclassified_tools?.length) {
    lines.push(`- Unclassified tools (map in policy.tool_aliases): ${summary.unclassified_tools.join(', ')}`);
  }
  lines.push('', '## Anomalies by type', '');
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
  const unclassNote = summary.unclassified_tools?.length
    ? `<p>Unclassified tools (map in policy.tool_aliases): ${esc(summary.unclassified_tools.join(', '))}</p>` : '';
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
${unclassNote}
<p>ok = no rule matched; not proof of good behavior. Raw secrets are never stored.</p>
<h2>Anomalies by type</h2><table><tr><th>type</th><th>count</th></tr>${typeRows || '<tr><td colspan="2">none</td></tr>'}</table>
<h2>Detail</h2><table><tr><th>severity</th><th>time</th><th>type</th><th>tool</th><th>detail</th></tr>${rows || '<tr><td colspan="5">none</td></tr>'}</table>
<h2>Events by tool</h2><table><tr><th>tool</th><th>count</th></tr>${toolRows}</table>
</body></html>\n`;
}

module.exports = {
  DEFAULT_POLICY, GENESIS_HASH, validatePolicy, computeRecordHash, readTailChainState,
  normalizeEvent, ingest, readLog, verifyAuditLog,
  detectAnomalies, summarize, renderReport, renderDashboard, toolMatches,
};
