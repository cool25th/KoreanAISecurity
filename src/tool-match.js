'use strict';
// Shared tool-name matching: exact name, or trailing "*" prefix pattern
// (e.g. "payment.*" matches "payment.charge", "fs.*" matches "fs.read").
function toolMatches(pattern, tool) {
  if (!pattern || !tool) return false;
  if (pattern.endsWith('*')) return tool.startsWith(pattern.slice(0, -1));
  return tool === pattern;
}
const matchesAny = (patterns, tool) => (patterns ?? []).some((p) => toolMatches(p, tool));

module.exports = { toolMatches, matchesAny };
