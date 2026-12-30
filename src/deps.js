'use strict';
// Dependency / CVE evaluation. Offline-first: vulnerability data is supplied
// as OSV-shaped JSON (from OSV.dev, GHSA, or NVD exports); this module never
// invents a CVE. queryOsv() is opt-in and injectable for tests.
const crypto = require('crypto');

function parsePackageJson(text) {
  const pkg = JSON.parse(text);
  const out = [];
  for (const [scope, deps] of [['runtime', pkg.dependencies], ['dev', pkg.devDependencies], ['optional', pkg.optionalDependencies]]) {
    for (const [name, range] of Object.entries(deps || {})) out.push({ name, version: cleanVersion(range), range, ecosystem: 'npm', scope });
  }
  return out;
}
function cleanVersion(range) {
  const m = String(range || '').match(/\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?/);
  return m ? m[0] : null;
}
function parsePackageLock(text) {
  const lock = JSON.parse(text); const out = [];
  for (const [path, info] of Object.entries(lock.packages || {})) {
    if (!path || !info.version) continue;
    const name = path.split('node_modules/').pop();
    out.push({ name, version: info.version, ecosystem: 'npm', scope: info.dev ? 'dev' : 'runtime',
      license: info.license || null, integrity: info.integrity || null, resolved: info.resolved || null });
  }
  return out;
}
function parseRequirements(text) {
  return text.split(/\r?\n/).map(l => l.trim()).filter(l => l && !l.startsWith('#')).map(line => {
    const m = line.match(/^([A-Za-z0-9_.-]+)\s*(?:==\s*([^\s;]+))?/);
    return m ? { name: m[1], version: m[2] || null, range: line, ecosystem: 'PyPI', scope: 'runtime' } : null;
  }).filter(Boolean);
}
function purl(d) { return `pkg:${d.ecosystem.toLowerCase()}/${d.name}${d.version ? '@' + d.version : ''}`; }
function toSbom(deps, meta = {}) {
  return { bomFormat: 'CycloneDX', specVersion: '1.5', version: 1,
    metadata: { timestamp: meta.timestamp || new Date().toISOString(), tools: [{ vendor: 'KoreanAISecurity', name: 'deps-sbom', version: '0.1.0' }],
      component: { type: 'application', name: meta.name || 'unknown' } },
    components: deps.map(d => ({ type: 'library', name: d.name, version: d.version || undefined, purl: purl(d),
      licenses: d.license ? [{ license: { id: d.license } }] : undefined,
      hashes: d.integrity ? [{ alg: 'SHA-512', content: d.integrity.replace(/^sha512-/, '') }] : undefined,
      properties: [{ name: 'korean-ai-security:scope', value: d.scope || 'runtime' }] })) };
}
const ALLOW_LICENSES = new Set(['MIT','Apache-2.0','BSD-2-Clause','BSD-3-Clause','ISC','0BSD','Unlicense','CC0-1.0','Python-2.0','MPL-2.0']);
// vulns: OSV records [{id, aliases, severity:[{type,score}], affected:[{package:{name,ecosystem}, ranges/versions}], summary}]
function matchVulns(deps, vulns) {
  const findings = [];
  for (const d of deps) for (const v of vulns || []) {
    for (const a of v.affected || []) {
      if (!a.package || a.package.name !== d.name) continue;
      if (a.package.ecosystem && d.ecosystem && a.package.ecosystem.toLowerCase() !== d.ecosystem.toLowerCase()) continue;
      const versions = a.versions || [];
      const inRange = (a.ranges || []).some(r => (r.events || []).some(e => e.introduced !== undefined) && versionAffected(d.version, r.events));
      if (versions.includes(d.version) || inRange) {
        findings.push({ dependency: d.name, version: d.version, id: v.id, aliases: v.aliases || [],
          severity: severityLabel(v), summary: v.summary || null, source: 'supplied-osv-data' });
      }
    }
  }
  return findings;
}
function cmpVer(a, b) { const pa = String(a).split('.').map(Number), pb = String(b).split('.').map(Number);
  for (let i = 0; i < 3; i++) { if ((pa[i]||0) !== (pb[i]||0)) return (pa[i]||0) - (pb[i]||0); } return 0; }
function versionAffected(version, events) {
  if (!version) return false; let affected = false;
  for (const e of events) {
    if (e.introduced !== undefined && cmpVer(version, e.introduced === '0' ? '0.0.0' : e.introduced) >= 0) affected = true;
    if (e.fixed !== undefined && cmpVer(version, e.fixed) >= 0) affected = false;
    if (e.last_affected !== undefined && cmpVer(version, e.last_affected) > 0) affected = false;
  }
  return affected;
}
function severityLabel(v) {
  const s = (v.severity || []).map(x => x.score).join(' ');
  const m = s.match(/(\d+(?:\.\d+)?)/); // CVSS base score if present as plain number in supplied data
  if (v.database_specific?.severity) return String(v.database_specific.severity).toLowerCase();
  if (m && Number(m[1]) >= 9) return 'critical';
  if (m && Number(m[1]) >= 7) return 'high';
  if (m && Number(m[1]) >= 4) return 'medium';
  return 'unknown';
}
function evaluateDeps(deps, vulns = [], policy = {}) {
  const findings = matchVulns(deps, vulns);
  const issues = [];
  for (const d of deps) {
    if (!d.version) issues.push({ dependency: d.name, type: 'unpinned-version', severity: 'medium', detail: 'no exact version resolved' });
    if (d.license && !ALLOW_LICENSES.has(d.license)) issues.push({ dependency: d.name, type: 'license-review', severity: 'medium', detail: d.license });
    if (!d.license && policy.requireLicense) issues.push({ dependency: d.name, type: 'license-unknown', severity: 'low', detail: 'license not in SBOM' });
    if (d.resolved && !String(d.resolved).startsWith('https://')) issues.push({ dependency: d.name, type: 'non-https-source', severity: 'high', detail: 'resolved URL is not https' });
  }
  const crit = findings.filter(f => f.severity === 'critical' || f.severity === 'high');
  const verdict = crit.length || issues.some(i => i.severity === 'high') ? 'block'
    : (findings.length || issues.length ? 'review' : 'pass');
  return { verdict, total: deps.length, vulnerabilities: findings, issues,
    note: 'pass means no match in supplied vulnerability data; it is not proof of safety. Refresh OSV/GHSA/NVD data and re-check.' };
}
async function queryOsv(deps, fetchImpl = globalThis.fetch) {
  // Opt-in online lookup against OSV.dev batch API. Caller controls network use.
  const queries = deps.filter(d => d.version).map(d => ({ package: { name: d.name, ecosystem: d.ecosystem }, version: d.version }));
  const res = await fetchImpl('https://api.osv.dev/v1/querybatch', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ queries }) });
  if (!res.ok) throw new Error(`OSV query failed: ${res.status}`);
  const data = await res.json();
  return (data.results || []).flatMap(r => r.vulns || []);
}
module.exports = { parsePackageJson, parsePackageLock, parseRequirements, toSbom, matchVulns, evaluateDeps, queryOsv, purl };
