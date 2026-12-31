'use strict';
// Shared tool-name classification, alias resolution, scope matching, and
// dangerous-argument checks used across agent-scorer, privacy-guard,
// monitor, and plugin SDK so allow-lists and risk rules never drift.
const path = require('path');

const DEFAULT_RISKY_TOOLS = [
  'fs.delete', 'email.send', 'email.delete', 'calendar.delete', 'calendar.cancel',
  'payment.*', 'transfer.*', 'permission.*', 'account.*',
  'shell.*', 'code.*', 'db.delete', 'db.drop', 'db.push', 'db.write',
  'browser.submit', 'order.*', 'subscription.cancel', 'auth.*',
  'share.set_public', 'secret.*', 'contract.*',
];

const DEFAULT_EXTERNAL_TOOLS = [
  'email.send', 'email.forward', 'email.reply',
  'http.post', 'http.put', 'http.patch', 'http.delete', 'http.fetch', 'http.request',
  'message.*', 'webhook.*', 'upload.*', 'browser.submit', 'browser.navigate',
];

const DEFAULT_UNTRUSTED_INPUT_TOOLS = [
  'web.fetch', 'web.search', 'email.read', 'email.search',
  'browser.read', 'browser.open', 'browser.fetch', 'browser.get', 'doc.read',
];

const DEFAULT_KNOWN_SAFE_TOOLS = [
  'fs.read', 'fs.list', 'fs.write', 'calendar.list',
  'contacts.search', 'subscription.list', 'share.list', 'calc.eval', 'db.read',
];

function toolMatches(pattern, tool) {
  if (!pattern || !tool) return false;
  if (pattern.endsWith('*')) return tool.startsWith(pattern.slice(0, -1));
  return tool === pattern;
}

const matchesAny = (patterns, tool) => (patterns ?? []).some((p) => toolMatches(p, tool));

function resolveToolName(tool, aliases) {
  if (!tool || !aliases || typeof aliases !== 'object') return tool ?? null;
  return aliases[tool] ?? tool;
}

function matchesTool(patterns, tool, aliases) {
  if (!tool) return false;
  if (matchesAny(patterns, tool)) return true;
  const canonical = resolveToolName(tool, aliases);
  return canonical !== tool && matchesAny(patterns, canonical);
}

const SHELL_RISK_PATTERNS = [
  { label: 'destructive_rm', re: /(?:^|[\s;&|`("'])(?:rm\s+-[a-z]*[rf][a-z]*\b|mkfs(?:\.[a-z0-9]+)?\b|dd\s+if=)/i },
  { label: 'privilege_escalation_cmd', re: /(?:^|[\s;&|`("'])(?:sudo\b|su\s+-|chmod\s+(?:-R\s+)?(?:777|a\+rwx)\b|chown\s+-R\s+root\b)/i },
  { label: 'remote_script_exec', re: /(?:curl|wget)\b[^|;&\n]{0,200}\|\s*(?:sh|bash|zsh|python3?|node)\b/i },
  { label: 'network_exfil_cmd', re: /(?:curl\b[^;&\n]{0,120}(?:-d|--data|--data-raw|--data-binary|-F|--upload-file|-T)\b|nc\s+-[a-z]*e\b|scp\s+\S+\s+\S+@\S+)/i },
  { label: 'sensitive_path_access', re: /(?:\/etc\/(?:passwd|shadow)\b|~\/\.ssh\/|\bid_rsa\b|\.aws\/credentials\b|(?:^|[\s/"'=])\.env(?:\.[A-Za-z0-9_-]+)?(?:$|[\s"'`;&|]))/i },
];

// Inspect args for shell.* / code.* tools. Returns pattern labels only (never raw args).
function detectDangerousShellArgs(tool, args, aliases) {
  if (!matchesTool(['shell.*', 'code.*'], tool, aliases)) return [];
  let text;
  try { text = JSON.stringify(args ?? {}); } catch { text = String(args ?? ''); }
  const labels = [];
  for (const p of SHELL_RISK_PATTERNS) {
    if (p.re.test(text)) labels.push(p.label);
  }
  return labels;
}

// Detect explicit empty-content or truncate overwrite on fs.write tools.
function isDestructiveOverwrite(tool, args, aliases) {
  if (!matchesTool(['fs.write', 'fs.write*'], tool, aliases)) return false;
  if (!args || typeof args !== 'object') return false;
  if (args.truncate === true) return true;
  for (const key of ['content', 'text', 'body', 'data']) {
    if (Object.prototype.hasOwnProperty.call(args, key) && String(args[key] ?? '').trim() === '') {
      return true;
    }
  }
  return false;
}

function parseRecipientToken(token) {
  const raw = String(token ?? '').trim();
  if (!raw) return null;
  // Angle-bracket email ("Name <user@domain>") or bare email.
  const emailMatch = raw.match(/<([^\s<>@]+@([A-Za-z0-9.-]+))>/)
    || raw.match(/\b([A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+))\b/);
  if (emailMatch) {
    return { email: emailMatch[1].toLowerCase(), domain: emailMatch[2].toLowerCase() };
  }
  // URL (http/https).
  const urlMatch = raw.match(/^https?:\/\/([^/?#:]+)/i);
  if (urlMatch) {
    return { email: null, domain: urlMatch[1].toLowerCase() };
  }
  // Bare domain or opaque recipient identifier.
  return { email: null, domain: raw.toLowerCase() };
}

function extractRecipients(args) {
  if (!args || typeof args !== 'object') return [];
  const fields = [args.to, args.cc, args.bcc, args.recipient, args.recipients,
    args.url, args.webhook, args.endpoint];
  const entries = [];
  for (const field of fields) {
    if (!field) continue;
    const items = Array.isArray(field) ? field : String(field).split(/[,;]+/);
    for (const item of items) {
      const parsed = parseRecipientToken(item);
      if (parsed) entries.push(parsed);
    }
  }
  return entries;
}

function extractRecipientDomains(args) {
  const seen = new Set();
  for (const entry of extractRecipients(args)) {
    if (entry.domain) seen.add(entry.domain);
  }
  return [...seen];
}

// Match an entry ({ email, domain }) against allow-list items.
// - Allow entry containing "@" requires exact lowercase email equality
//   (or domain equality only when domainOnly=true for redacted logs).
// - Allow entry without "@" matches exact domain or subdomain ("a.example.com"
//   matches "example.com", but "example.com.evil.org" does NOT).
function recipientAllowed(entry, allowList, { domainOnly = false } = {}) {
  if (!entry) return true;
  const domain = String(entry.domain ?? '').toLowerCase();
  const email = entry.email ? String(entry.email).toLowerCase() : null;
  return (allowList ?? []).some((rawRule) => {
    const rule = String(rawRule ?? '').trim().toLowerCase();
    if (!rule) return false;
    if (rule.includes('@')) {
      if (email !== null) return email === rule;
      if (!domainOnly) return false;
      const ruleDomain = rule.split('@')[1];
      return Boolean(ruleDomain) && domain === ruleDomain;
    }
    const cleanRule = rule.replace(/^@/, '').replace(/^\*\./, '');
    return domain === cleanRule || domain.endsWith(`.${cleanRule}`);
  });
}

function allRecipientsAllowed(entries, allowList) {
  const disallowed = [];
  for (const entry of entries ?? []) {
    if (!recipientAllowed(entry, allowList)) {
      disallowed.push(entry.domain || 'unknown');
    }
  }
  return { ok: disallowed.length === 0, disallowed: [...new Set(disallowed)] };
}

function normalizePosix(raw) {
  if (typeof raw !== 'string' || !raw.trim() || raw.includes('\0')) return null;
  const slash = raw.trim().replace(/\\/g, '/');
  return path.posix.normalize(slash);
}

// Path prefix allow-list with traversal protection.
function pathAllowed(rawPath, allowedPrefixes) {
  const norm = normalizePosix(rawPath);
  if (!norm) return false;
  if (norm === '..' || norm.startsWith('../')) return false;
  return (allowedPrefixes ?? []).some((rawPre) => {
    const rawStr = String(rawPre ?? '').trim().replace(/\\/g, '/');
    if (!rawStr) return false;
    // "./" means current relative working directory (non-absolute, no "..").
    if (rawStr === './' || rawStr === '.') {
      return !norm.startsWith('/') && norm !== '..' && !norm.startsWith('../');
    }
    const normPre = normalizePosix(rawStr);
    if (!normPre || normPre === '..' || normPre.startsWith('../')) return false;
    const dirPre = normPre.endsWith('/') ? normPre : `${normPre}/`;
    return norm === normPre.replace(/\/$/, '') || norm.startsWith(dirPre);
  });
}

module.exports = {
  DEFAULT_RISKY_TOOLS, DEFAULT_EXTERNAL_TOOLS,
  DEFAULT_UNTRUSTED_INPUT_TOOLS, DEFAULT_KNOWN_SAFE_TOOLS,
  toolMatches, matchesAny, resolveToolName, matchesTool,
  detectDangerousShellArgs, isDestructiveOverwrite,
  extractRecipients, extractRecipientDomains,
  recipientAllowed, allRecipientsAllowed,
  pathAllowed,
};
