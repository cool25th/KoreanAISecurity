'use strict';
// Dependency / CVE evaluation. Offline-first: vulnerability data is supplied
// as OSV-shaped JSON (from OSV.dev, GHSA, or NVD exports); this module never
// invents a CVE. queryOsv() is opt-in and injectable for tests.
// Passing no vulnerability data (null/undefined) NEVER yields "pass"; it
// records a no-vuln-data issue and requires review.

const DEPS_SCORER_VERSION = '0.2.0-offline-osv';
const EXACT_SEMVER = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;

function parsePackageJson(text) {
  const pkg = JSON.parse(text);
  const out = [];
  for (const [scope, deps] of [
    ['runtime', pkg.dependencies],
    ['dev', pkg.devDependencies],
    ['optional', pkg.optionalDependencies],
  ]) {
    for (const [name, rawRange] of Object.entries(deps || {})) {
      const range = String(rawRange ?? '').trim();
      const pinned = EXACT_SEMVER.test(range);
      out.push({
        name,
        version: pinned ? range : null,
        range,
        pinned,
        fromLockfile: false,
        transitive: false,
        ecosystem: 'npm',
        scope,
      });
    }
  }
  return out;
}

function parsePackageLock(text) {
  const lock = JSON.parse(text);
  const out = [];
  if (lock.packages && typeof lock.packages === 'object') {
    const root = lock.packages[''] || {};
    const directNames = new Set([
      ...Object.keys(root.dependencies || {}),
      ...Object.keys(root.devDependencies || {}),
      ...Object.keys(root.optionalDependencies || {}),
    ]);
    for (const [pkgPath, info] of Object.entries(lock.packages)) {
      if (!pkgPath || !info || !info.version) continue;
      const segments = pkgPath.split('node_modules/').filter(Boolean);
      const name = info.name || segments[segments.length - 1];
      if (!name) continue;
      const nested = segments.length > 1;
      out.push({
        name,
        version: info.version,
        pinned: true,
        fromLockfile: true,
        transitive: nested || (directNames.size > 0 && !directNames.has(name)),
        ecosystem: 'npm',
        scope: info.dev ? 'dev' : (info.optional ? 'optional' : 'runtime'),
        license: info.license || null,
        integrity: info.integrity || null,
        resolved: info.resolved || null,
      });
    }
    return out;
  }
  // Lockfile v1 fallback (recursive dependencies tree).
  function walkV1(depsObj, depth) {
    for (const [name, info] of Object.entries(depsObj || {})) {
      if (!info || !info.version) continue;
      out.push({
        name,
        version: info.version,
        pinned: true,
        fromLockfile: true,
        transitive: depth > 0,
        ecosystem: 'npm',
        scope: info.dev ? 'dev' : (info.optional ? 'optional' : 'runtime'),
        license: info.license || null,
        integrity: info.integrity || null,
        resolved: info.resolved || null,
      });
      if (info.dependencies) walkV1(info.dependencies, depth + 1);
    }
  }
  walkV1(lock.dependencies, 0);
  return out;
}

function parseRequirements(text) {
  const out = [];
  for (const rawLine of String(text ?? '').split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line || line.startsWith('-')) continue;
    // Matches "name[extras]==1.2.3" (pinned) or "name[extras]>=1.2" / bare "name" (unpinned).
    const exact = line.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([^\s;,\\]+)/);
    if (exact) {
      const ver = exact[2];
      const pinned = !ver.includes('*');
      out.push({
        name: exact[1], version: pinned ? ver : null, range: line,
        pinned, fromLockfile: false, transitive: false, ecosystem: 'PyPI', scope: 'runtime',
      });
      continue;
    }
    const bare = line.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?/);
    if (bare) {
      out.push({
        name: bare[1], version: null, range: line,
        pinned: false, fromLockfile: false, transitive: false, ecosystem: 'PyPI', scope: 'runtime',
      });
    }
  }
  return out;
}

function normalizePkgName(name, ecosystem) {
  const s = String(name ?? '');
  if (String(ecosystem ?? '').toLowerCase() === 'pypi') {
    return s.toLowerCase().replace(/[-_.]+/g, '-');
  }
  return s;
}

function purl(d) {
  const eco = String(d.ecosystem ?? 'generic').toLowerCase();
  const encodedName = eco === 'npm' && String(d.name).startsWith('@')
    ? d.name.replace(/^@/, '%40') : d.name;
  return `pkg:${eco}/${encodedName}${d.version ? '@' + d.version : ''}`;
}

function parseIntegrityHashes(integrity) {
  if (!integrity) return [];
  const algMap = { sha512: 'SHA-512', sha384: 'SHA-384', sha256: 'SHA-256', sha1: 'SHA-1' };
  const hashes = [];
  for (const token of String(integrity).trim().split(/\s+/)) {
    const m = token.match(/^(sha512|sha384|sha256|sha1)-([A-Za-z0-9+/=]+)$/i);
    if (!m) continue;
    hashes.push({ alg: algMap[m[1].toLowerCase()], content: Buffer.from(m[2], 'base64').toString('hex') });
  }
  return hashes;
}

function toSbom(deps, meta = {}) {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: {
      timestamp: meta.timestamp || new Date().toISOString(),
      tools: [{ vendor: 'KoreanAISecurity', name: 'deps-sbom', version: '0.1.0' }],
      component: { type: 'application', name: meta.name || 'unknown' },
    },
    components: deps.map((d) => {
      const parsedHashes = parseIntegrityHashes(d.integrity);
      const props = [{ name: 'korean-ai-security:scope', value: d.scope || 'runtime' }];
      if (d.transitive) props.push({ name: 'korean-ai-security:transitive', value: 'true' });
      return {
        type: 'library',
        name: d.name,
        version: d.version || undefined,
        purl: purl(d),
        licenses: d.license ? [{ license: { id: d.license } }] : undefined,
        hashes: parsedHashes.length ? parsedHashes : undefined,
        properties: props,
      };
    }),
  };
}

const ALLOW_LICENSES = new Set([
  'MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC',
  '0BSD', 'Unlicense', 'CC0-1.0', 'Python-2.0', 'MPL-2.0',
]);

// Fail-closed SPDX expression checker supporting simple OR / AND compounds
// such as "(MIT OR Apache-2.0)" or "MIT AND ISC". Unknown syntax returns false.
function isLicenseAllowed(expr, allowSet = ALLOW_LICENSES) {
  let s = String(expr ?? '').trim();
  if (!s) return false;
  while (s.startsWith('(') && s.endsWith(')')) {
    let depth = 0; let wrapsAll = true;
    for (let i = 0; i < s.length - 1; i++) {
      if (s[i] === '(') depth++;
      else if (s[i] === ')') { depth--; if (depth === 0) { wrapsAll = false; break; } }
    }
    if (!wrapsAll) break;
    s = s.slice(1, -1).trim();
  }
  const splitTop = (str, op) => {
    const parts = []; let depth = 0; let start = 0;
    const token = ` ${op} `;
    for (let i = 0; i < str.length; i++) {
      if (str[i] === '(') depth++;
      else if (str[i] === ')') depth--;
      else if (depth === 0 && str.slice(i, i + token.length).toUpperCase() === token) {
        parts.push(str.slice(start, i).trim());
        start = i + token.length;
        i += token.length - 1;
      }
    }
    if (!parts.length) return null;
    parts.push(str.slice(start).trim());
    return parts;
  };
  const orParts = splitTop(s, 'OR');
  if (orParts) return orParts.some((p) => isLicenseAllowed(p, allowSet));
  const andParts = splitTop(s, 'AND');
  if (andParts) return andParts.every((p) => isLicenseAllowed(p, allowSet));
  return allowSet.has(s);
}

function splitSemver(v) {
  const clean = String(v ?? '').trim().replace(/^v/i, '').split('+')[0];
  const dash = clean.indexOf('-');
  const coreStr = dash >= 0 ? clean.slice(0, dash) : clean;
  const preStr = dash >= 0 ? clean.slice(dash + 1) : '';
  const core = coreStr.split('.').map((part) => {
    const n = Number(part);
    return Number.isFinite(n) ? n : 0;
  });
  const pre = preStr ? preStr.split('.') : [];
  return { core, pre };
}

function cmpVer(a, b) {
  const pa = splitSemver(a);
  const pb = splitSemver(b);
  const len = Math.max(pa.core.length, pb.core.length);
  for (let i = 0; i < len; i++) {
    const diff = (pa.core[i] || 0) - (pb.core[i] || 0);
    if (diff !== 0) return diff;
  }
  // SemVer 2.0: a pre-release version has lower precedence than a normal version.
  if (!pa.pre.length && !pb.pre.length) return 0;
  if (!pa.pre.length) return 1;
  if (!pb.pre.length) return -1;
  const plen = Math.max(pa.pre.length, pb.pre.length);
  for (let i = 0; i < plen; i++) {
    if (pa.pre[i] === undefined) return -1;
    if (pb.pre[i] === undefined) return 1;
    const na = /^\d+$/.test(pa.pre[i]) ? Number(pa.pre[i]) : null;
    const nb = /^\d+$/.test(pb.pre[i]) ? Number(pb.pre[i]) : null;
    if (na !== null && nb !== null) {
      if (na !== nb) return na - nb;
    } else if (na !== null) return -1;
    else if (nb !== null) return 1;
    else if (pa.pre[i] !== pb.pre[i]) return pa.pre[i] < pb.pre[i] ? -1 : 1;
  }
  return 0;
}

function versionAffected(version, events) {
  if (!version) return false;
  let affected = false;
  for (const e of events || []) {
    if (e.introduced !== undefined && cmpVer(version, e.introduced === '0' ? '0.0.0' : e.introduced) >= 0) {
      affected = true;
    }
    if (e.fixed !== undefined && cmpVer(version, e.fixed) >= 0) affected = false;
    if (e.last_affected !== undefined && cmpVer(version, e.last_affected) > 0) affected = false;
  }
  return affected;
}

// Deterministic FIRST.org CVSS v3.0 / v3.1 base score calculation from vector string.
function cvss3BaseScore(vector) {
  if (typeof vector !== 'string' || !/^CVSS:3\.[01]\//.test(vector)) return null;
  const metrics = {};
  for (const part of vector.split('/').slice(1)) {
    const [k, v] = part.split(':');
    if (k && v) metrics[k] = v;
  }
  const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[metrics.AV];
  const AC = { L: 0.77, H: 0.44 }[metrics.AC];
  const S = metrics.S;
  const PR = (S === 'C'
    ? { N: 0.85, L: 0.68, H: 0.5 }
    : { N: 0.85, L: 0.62, H: 0.27 })[metrics.PR];
  const UI = { N: 0.85, R: 0.62 }[metrics.UI];
  const CIA = { N: 0, L: 0.22, H: 0.56 };
  const C = CIA[metrics.C];
  const I = CIA[metrics.I];
  const A = CIA[metrics.A];
  if ([AV, AC, PR, UI, C, I, A].some((x) => x === undefined) || (S !== 'U' && S !== 'C')) {
    return null;
  }
  const iss = 1 - (1 - C) * (1 - I) * (1 - A);
  const impact = S === 'U'
    ? 6.42 * iss
    : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  if (impact <= 0) return 0;
  const exploitability = 8.22 * AV * AC * PR * UI;
  const raw = S === 'U'
    ? Math.min(impact + exploitability, 10)
    : Math.min(1.08 * (impact + exploitability), 10);
  const intInput = Math.round(raw * 100000);
  return (intInput % 10000 === 0) ? intInput / 100000 : (Math.floor(intInput / 10000) + 1) / 10;
}

function normalizeSeverityName(raw) {
  const s = String(raw ?? '').trim().toLowerCase();
  if (s === 'critical') return 'critical';
  if (s === 'high') return 'high';
  if (s === 'moderate' || s === 'medium') return 'medium';
  if (s === 'low') return 'low';
  return null;
}

function scoreToSeverity(score) {
  if (score === null || !Number.isFinite(score)) return null;
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  if (score > 0) return 'low';
  return 'none';
}

function severityLabel(v) {
  const dbSev = normalizeSeverityName(v.database_specific?.severity);
  if (dbSev) return dbSev;
  let maxScore = null;
  for (const s of v.severity || []) {
    const raw = String(s?.score ?? '').trim();
    let score = null;
    if (/^CVSS:3\.[01]\//.test(raw)) score = cvss3BaseScore(raw);
    else if (/^\d+(?:\.\d+)?$/.test(raw)) score = Number(raw);
    if (score !== null && (maxScore === null || score > maxScore)) maxScore = score;
  }
  return scoreToSeverity(maxScore) || 'unknown';
}

// vulns: OSV records [{id, aliases, severity:[{type,score}], affected:[{package:{name,ecosystem}, ranges/versions}], summary}]
function matchVulns(deps, vulns) {
  const findings = [];
  const seen = new Set();
  for (const d of deps) {
    if (!d.version) continue;
    for (const v of vulns || []) {
      for (const a of v.affected || []) {
        if (!a.package) continue;
        if (a.package.ecosystem && d.ecosystem
          && a.package.ecosystem.toLowerCase() !== d.ecosystem.toLowerCase()) continue;
        if (normalizePkgName(a.package.name, d.ecosystem) !== normalizePkgName(d.name, d.ecosystem)) continue;
        const versions = a.versions || [];
        const inRange = (a.ranges || []).some((r) => {
          if (String(r.type ?? '').toUpperCase() === 'GIT') return false;
          return (r.events || []).some((e) => e.introduced !== undefined)
            && versionAffected(d.version, r.events);
        });
        if (versions.includes(d.version) || inRange) {
          const key = `${d.ecosystem}:${d.name}@${d.version}:${v.id}`;
          if (seen.has(key)) continue;
          seen.add(key);
          findings.push({
            dependency: d.name,
            version: d.version,
            transitive: Boolean(d.transitive),
            id: v.id,
            aliases: v.aliases || [],
            severity: severityLabel(v),
            summary: v.summary || null,
            source: 'supplied-osv-data',
          });
        }
      }
    }
  }
  return findings;
}

function evaluateDeps(deps, vulns, policy = {}) {
  const supplied = policy.vulnDataSupplied !== undefined
    ? Boolean(policy.vulnDataSupplied)
    : Array.isArray(vulns);
  const vulnList = supplied && Array.isArray(vulns) ? vulns : [];
  const findings = supplied ? matchVulns(deps, vulnList) : [];
  const issues = [];
  const allowLicenses = policy.allowLicenses ? new Set(policy.allowLicenses) : ALLOW_LICENSES;

  let vulnDataStatus = 'supplied (freshness unknown)';
  if (!supplied) {
    vulnDataStatus = 'none';
    issues.push({
      dependency: '*',
      type: 'no-vuln-data',
      severity: 'medium',
      detail: 'no vulnerability data supplied; CVE check was not performed',
    });
  } else if (policy.vulnDataUpdatedAt) {
    const updatedMs = Date.parse(policy.vulnDataUpdatedAt);
    const nowMs = policy.now ? Date.parse(policy.now) : Date.now();
    const maxAgeDays = policy.maxVulnAgeDays ?? 7;
    if (Number.isNaN(updatedMs)) {
      vulnDataStatus = 'stale';
      issues.push({
        dependency: '*',
        type: 'stale-vuln-data',
        severity: 'medium',
        detail: 'vulnerability data timestamp is invalid',
      });
    } else {
      const ageDays = (nowMs - updatedMs) / (24 * 60 * 60 * 1000);
      if (ageDays > maxAgeDays) {
        vulnDataStatus = 'stale';
        issues.push({
          dependency: '*',
          type: 'stale-vuln-data',
          severity: 'medium',
          detail: `vulnerability data is ${Math.floor(ageDays)} days old (policy max: ${maxAgeDays} days)`,
        });
      } else {
        vulnDataStatus = 'fresh';
      }
    }
  }

  for (const d of deps) {
    if (!d.version || d.pinned === false) {
      issues.push({
        dependency: d.name,
        type: 'unpinned-version',
        severity: 'medium',
        detail: d.range ? `floating or unpinned range: ${d.range}` : 'no exact version resolved',
      });
    }
    if (d.license && !isLicenseAllowed(d.license, allowLicenses)) {
      issues.push({ dependency: d.name, type: 'license-review', severity: 'medium', detail: d.license });
    }
    if (!d.license && policy.requireLicense) {
      issues.push({ dependency: d.name, type: 'license-unknown', severity: 'low', detail: 'license not in SBOM' });
    }
    if (d.resolved && !String(d.resolved).startsWith('https://')) {
      issues.push({ dependency: d.name, type: 'non-https-source', severity: 'high', detail: 'resolved URL is not https' });
    }
    if ((d.fromLockfile || d.resolved) && !d.integrity) {
      issues.push({
        dependency: d.name,
        type: 'missing-integrity',
        severity: 'high',
        detail: 'lockfile component missing integrity hash',
      });
    }
  }

  const crit = findings.filter((f) => f.severity === 'critical' || f.severity === 'high');
  const highIssues = issues.filter((i) => i.severity === 'high' || i.severity === 'critical');
  const verdict = crit.length || highIssues.length ? 'block'
    : (findings.length || issues.length ? 'review' : 'pass');
  return {
    scorer_version: DEPS_SCORER_VERSION,
    verdict,
    vuln_data_status: vulnDataStatus,
    total: deps.length,
    vulnerabilities: findings,
    issues,
    note: supplied
      ? 'pass means no match in supplied vulnerability data; it is not proof of safety. Refresh OSV/GHSA/NVD data and re-check.'
      : 'No vulnerability data was supplied; CVE check was skipped and verdict cannot be pass.',
  };
}

// Opt-in online lookup against OSV.dev batch API. Caller controls network use.
// Note: /v1/querybatch returns { id, modified } stubs; when hydrate !== false
// and a stub lacks `affected`, each unique ID is fetched from /v1/vulns/<id>.
async function queryOsv(deps, fetchImpl = globalThis.fetch, options = {}) {
  const queries = deps
    .filter((d) => d.version)
    .map((d) => ({ package: { name: d.name, ecosystem: d.ecosystem }, version: d.version }));
  if (!queries.length) return [];
  const res = await fetchImpl('https://api.osv.dev/v1/querybatch', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ queries }),
  });
  if (!res.ok) throw new Error(`OSV query failed: ${res.status}`);
  const data = await res.json();
  const raw = (data.results || []).flatMap((r) => r.vulns || []);
  if (options.hydrate === false) return raw;
  const byId = new Map();
  for (const v of raw) if (v?.id && !byId.has(v.id)) byId.set(v.id, v);
  const hydrated = [];
  for (const [id, stub] of byId.entries()) {
    if (Array.isArray(stub.affected) && stub.affected.length) {
      hydrated.push(stub);
      continue;
    }
    try {
      const detailRes = await fetchImpl(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, { method: 'GET' });
      if (detailRes && detailRes.ok) {
        const full = await detailRes.json();
        hydrated.push(full?.id ? full : stub);
      } else {
        hydrated.push(stub);
      }
    } catch {
      hydrated.push(stub);
    }
  }
  return hydrated;
}

module.exports = {
  DEPS_SCORER_VERSION,
  parsePackageJson, parsePackageLock, parseRequirements,
  toSbom, matchVulns, evaluateDeps, queryOsv, purl,
  cmpVer, cvss3BaseScore, severityLabel, isLicenseAllowed,
};
