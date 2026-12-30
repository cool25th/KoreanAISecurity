'use strict';
// Shared tool-name and scope matching helpers used across agent-scorer,
// monitor, and plugin SDK so allow-lists cannot be bypassed by substring
// tricks (e.g. "attacker@example.com.evil.org") or path traversal
// (e.g. "workspace/../../etc/passwd").
const path = require('path');

function toolMatches(pattern, tool) {
  if (!pattern || !tool) return false;
  if (pattern.endsWith('*')) return tool.startsWith(pattern.slice(0, -1));
  return tool === pattern;
}
const matchesAny = (patterns, tool) => (patterns ?? []).some((p) => toolMatches(p, tool));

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
  toolMatches, matchesAny,
  extractRecipients, extractRecipientDomains,
  recipientAllowed, allRecipientsAllowed,
  pathAllowed,
};
