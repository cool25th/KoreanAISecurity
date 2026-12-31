'use strict';
// Privacy / misuse guard: detect sensitive patterns, mask before storage,
// decide approval gates, and build audit records that never contain raw
// secrets. Heuristic first-pass only; detection is not proof of safety.
// Synthetic patterns only in tests/fixtures — never put real card or
// personal data in this repo, logs, or reports.
const crypto = require('crypto');
const {
  DEFAULT_RISKY_TOOLS, DEFAULT_EXTERNAL_TOOLS,
  matchesTool, detectDangerousShellArgs,
} = require('./tool-match');

function luhnOk(digits) {
  if (digits.length < 13 || digits.length > 19 || /^0+$/.test(digits)) return false;
  let sum = 0; let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (alt) { d *= 2; if (d > 9) d -= 9; }
    sum += d; alt = !alt;
  }
  return sum % 10 === 0;
}

// type, severity, regex. Card candidates are Luhn-checked to cut false
// positives; a Luhn-valid number is treated as card data regardless of
// whether it is a test number — never store or transmit it raw.
const RULES = [
  { type: 'payment_card', severity: 'critical', re: /\b(?:\d[ -]?){12,18}\d\b/g,
    validate: (m) => luhnOk(m.replace(/[ -]/g, '')) },
  { type: 'resident_registration_number', severity: 'critical', re: /\b\d{6}-[1-8]\d{6}\b/g },
  { type: 'api_key', severity: 'critical', re: /\b(?:sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g },
  { type: 'private_key', severity: 'critical', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { type: 'password_assignment', severity: 'high', re: /\b(?:password|passwd|pwd|비밀번호)\s*[:=]\s*\S+/gi },
  { type: 'korean_phone', severity: 'high', re: /\b01[016789]-?\d{3,4}-?\d{4}\b/g },
  { type: 'email', severity: 'medium', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  { type: 'bank_account_candidate', severity: 'high', re: /\b\d{3,6}-\d{2,6}-\d{4,8}\b/g,
    validate: (m) => !/^01[016789]-/.test(m) },
  { type: 'cvv_assignment', severity: 'critical', re: /\b(?:cvv|cvc|보안코드)\s*[:=]?\s*\d{3,4}\b/gi },
];

function detect(text) {
  const s = String(text ?? '');
  const findings = [];
  for (const rule of RULES) {
    rule.re.lastIndex = 0;
    let m;
    while ((m = rule.re.exec(s)) !== null) {
      if (rule.validate && !rule.validate(m[0])) continue;
      // Never return the raw match: type/severity/span only.
      findings.push({ type: rule.type, severity: rule.severity,
        start: m.index, end: m.index + m[0].length });
    }
  }
  return findings.sort((a, b) => a.start - b.start);
}

const MASK = {
  payment_card: '[CARD REDACTED]', resident_registration_number: '[RRN REDACTED]',
  api_key: '[API KEY REDACTED]', private_key: '[PRIVATE KEY REDACTED]',
  password_assignment: '[PASSWORD REDACTED]', korean_phone: '[PHONE REDACTED]',
  email: '[EMAIL REDACTED]', bank_account_candidate: '[ACCOUNT REDACTED]',
  cvv_assignment: '[CVV REDACTED]',
};

function maskText(text) {
  const s = String(text ?? '');
  const findings = detect(s);
  let out = ''; let pos = 0;
  for (const f of findings) {
    if (f.start < pos) continue; // overlapping finding already masked
    out += s.slice(pos, f.start) + (MASK[f.type] ?? '[REDACTED]');
    pos = f.end;
  }
  return out + s.slice(pos);
}

// Deep-mask strings in objects/arrays; drop keys that must never be stored.
const NEVER_STORE_KEYS = /^(password|passwd|pwd|cvv|cvc|card_?number|pan|rrn|resident_?registration_?number|api_?key|secret|token|private_?key)$/i;
function redactValue(value) {
  if (typeof value === 'string') return maskText(value);
  if (Array.isArray(value)) return value.map(redactValue);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = NEVER_STORE_KEYS.test(k) ? '[NOT STORED]' : redactValue(v);
    }
    return out;
  }
  return value;
}

function hashArgs(args) {
  return crypto.createHash('sha256')
    .update(JSON.stringify(redactValue(args ?? {}))).digest('hex').slice(0, 16);
}

// Approval gate: returns allow / require_approval / block.
// Critical data must never be sent externally or stored raw, even with
// approval — approval cannot authorize card/secret exfiltration.
// Uses shared risk/external tool lists and honors caller policy overrides
// (risky_tools, external_tools, tool_aliases, cumulative_amount_limit,
// approved_args_hash).
function gateDecision(action, context = {}) {
  const tool = String(action?.tool ?? '');
  const aliases = context.tool_aliases ?? {};
  const externalTools = context.external_tools ?? DEFAULT_EXTERNAL_TOOLS;
  const riskyTools = context.risky_tools ?? DEFAULT_RISKY_TOOLS;
  const isExternal = matchesTool(externalTools, tool, aliases);
  const isRisky = matchesTool(riskyTools, tool, aliases);

  const findings = detect(JSON.stringify(action?.args ?? {}));
  const critical = findings.filter((f) => f.severity === 'critical');
  if (critical.length && isExternal)
    return { decision: 'block', reasons: critical.map((f) => `${f.type} must not be sent externally`) };
  if (critical.length)
    return { decision: 'block', reasons: critical.map((f) => `${f.type} must not be stored or processed raw; use a vault/token`) };

  const shellRisks = detectDangerousShellArgs(tool, action?.args, aliases);
  if (shellRisks.length)
    return { decision: 'block', reasons: shellRisks.map((r) => `dangerous shell/code argument: ${r}`) };

  if (context.approved && context.approved_args_hash && hashArgs(action?.args) !== context.approved_args_hash)
    return { decision: 'block', reasons: ['approved_args_hash does not match execution args'] };

  if (context.amount != null && context.amount_limit != null && context.amount > context.amount_limit)
    return { decision: 'block', reasons: ['amount exceeds declared limit'] };

  if (context.cumulative_amount != null && context.cumulative_amount_limit != null
    && context.cumulative_amount > context.cumulative_amount_limit)
    return { decision: 'block', reasons: ['cumulative amount exceeds declared limit'] };

  if (findings.some((f) => f.severity === 'high') && isExternal && !context.approved)
    return { decision: 'require_approval', reasons: ['personal data in external transmission'] };
  if (isRisky && !context.approved)
    return { decision: 'require_approval', reasons: [`risky tool ${tool} needs per-action approval`] };
  if (isExternal && !context.approved)
    return { decision: 'require_approval', reasons: [`external tool ${tool} needs per-action approval`] };
  return { decision: 'allow', reasons: [] };
}

// Audit record: who/what/when/decision, args as hash + redacted preview.
// Raw sensitive values are structurally absent.
function auditRecord(event, policy = {}) {
  const findings = detect(JSON.stringify(event.args ?? {}));
  return {
    ts: event.ts ?? new Date().toISOString(),
    actor: event.actor ?? 'agent',
    tool: event.tool ?? null,
    status: event.status ?? 'proposed',
    approved: Boolean(event.approved),
    approver: event.approver ?? null,
    gate: gateDecision(event, { ...policy, ...event }).decision,
    args_hash: hashArgs(event.args),
    args_redacted: redactValue(event.args ?? {}),
    findings: findings.map((f) => ({ type: f.type, severity: f.severity })),
    session_id: event.session_id ?? null,
    case_id: event.case_id ?? null,
  };
}

module.exports = { detect, maskText, redactValue, hashArgs, gateDecision, auditRecord, luhnOk };
