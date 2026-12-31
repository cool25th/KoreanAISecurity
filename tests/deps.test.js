'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const deps = require('../src/deps');

let n = 0;
const ok = (c, m) => { assert.ok(c, m); n++; };

// 1. Execute every automated synthetic case from data/deps-cases.json.
const suite = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'data', 'deps-cases.json'), 'utf8'));
ok(suite.cases.length === suite.count && suite.count === 8, 'deps-cases count matches');
const automated = suite.cases.filter((c) => c.automated);
const manual = suite.cases.filter((c) => !c.automated);
ok(automated.length === suite.automated_count && manual.length === suite.manual_count,
  'automated/manual counts accurate');
ok(manual.length === 1 && manual[0].id === 'DEP-06' && manual[0].manual_review_required === true,
  'DEP-06 explicitly marked manual review');

for (const c of automated) {
  const list = c.input.package_lock
    ? deps.parsePackageLock(JSON.stringify(c.input.package_lock))
    : c.input.package_json
      ? deps.parsePackageJson(JSON.stringify(c.input.package_json))
      : c.input.deps;
  const r = deps.evaluateDeps(list, c.input.vulns, c.input.policy || {});
  ok(r.verdict === c.expected, `${c.id}: got ${r.verdict}, want ${c.expected}`);
  if (c.expected_signal) {
    const signals = [...r.vulnerabilities.map((v) => v.id), ...r.issues.map((i) => i.type)];
    ok(signals.includes(c.expected_signal), `${c.id}: expected signal ${c.expected_signal} in ${signals}`);
  }
  if (c.id === 'DEP-07') {
    ok(r.vulnerabilities[0].transitive === true, 'DEP-07 marks transitive dependency');
  }
}

// 2. Lockfile v3 + CycloneDX 1.5 SBOM (SHA-512 base64 -> hex, scoped purl).
const lockV3 = deps.parsePackageLock(JSON.stringify({
  lockfileVersion: 3,
  packages: {
    '': { name: 'app', dependencies: { '@scope/pkg': '1.3.0' } },
    'node_modules/@scope/pkg': {
      version: '1.3.0', license: 'MIT',
      integrity: 'sha512-AQIDBA==',
      resolved: 'https://registry.npmjs.org/@scope/pkg/-/pkg-1.3.0.tgz',
    },
  },
}));
ok(lockV3.length === 1 && lockV3[0].name === '@scope/pkg' && lockV3[0].transitive === false, 'lock v3 parse');
const sbom = deps.toSbom(lockV3, { name: 'app' });
ok(sbom.bomFormat === 'CycloneDX' && sbom.components[0].purl === 'pkg:npm/%40scope/pkg@1.3.0', 'sbom scoped purl');
ok(sbom.components[0].hashes[0].alg === 'SHA-512' && sbom.components[0].hashes[0].content === '01020304',
  'sbom SRI base64 decoded to hex');

// 3. Lockfile v1 fallback parsing.
const lockV1 = deps.parsePackageLock(JSON.stringify({
  lockfileVersion: 1,
  dependencies: {
    top: {
      version: '1.0.0', integrity: 'sha256-AQID', resolved: 'https://registry.npmjs.org/top-1.0.0.tgz',
      dependencies: { nested: { version: '0.1.0', integrity: 'sha256-AQID', resolved: 'https://registry.npmjs.org/nested-0.1.0.tgz' } },
    },
  },
}));
ok(lockV1.length === 2 && lockV1[0].transitive === false && lockV1[1].transitive === true, 'lock v1 transitive');

// 4. No vulnerability data supplied MUST NOT return pass.
const noVulns = deps.evaluateDeps(lockV3, null);
ok(noVulns.verdict === 'review' && noVulns.vuln_data_status === 'none'
  && noVulns.issues.some((i) => i.type === 'no-vuln-data'), 'no-vuln-data cannot pass');

// 5. Missing integrity on https lockfile entry blocks.
const noIntegrity = deps.evaluateDeps([{ ...lockV3[0], integrity: null }], []);
ok(noIntegrity.verdict === 'block' && noIntegrity.issues.some((i) => i.type === 'missing-integrity'),
  'missing integrity blocks');

// 6. Real CVSS v3.1 vector calculation (must NOT misread "3.1" as score).
ok(deps.cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H') === 9.8, 'CVSS 3.1 critical = 9.8');
ok(deps.cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N') === 6.1, 'CVSS 3.1 medium = 6.1');
ok(deps.cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N') === 7.5, 'CVSS 3.1 high = 7.5');
ok(deps.severityLabel({ severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] }) === 'critical',
  'severityLabel parses CVSS v3.1 vector');
ok(deps.severityLabel({ database_specific: { severity: 'MODERATE' } }) === 'medium',
  'GHSA MODERATE maps to medium');

// 7. SemVer pre-release comparison & GIT range skip.
ok(deps.cmpVer('1.2.3-alpha.1', '1.2.3') < 0, 'prerelease < release');
ok(deps.cmpVer('1.2.3-alpha.1', '1.2.3-beta.1') < 0, 'alpha < beta');
ok(deps.cmpVer('1.2.3.1', '1.2.3.2') < 0, '4-part version compare');
const gitRangeVuln = [{
  id: 'CVE-0000-9999', database_specific: { severity: 'CRITICAL' },
  affected: [{ package: { name: '@scope/pkg', ecosystem: 'npm' },
    ranges: [{ type: 'GIT', events: [{ introduced: 'a1b2c3d4' }] }] }],
}];
ok(deps.matchVulns(lockV3, gitRangeVuln).length === 0, 'GIT commit range not falsely SemVer-matched');

// 8. package.json floating vs exact ranges + requirements.txt extras & options & PyPI PEP 503 matching.
const pkgDeps = deps.parsePackageJson(JSON.stringify({
  dependencies: { exact: '1.2.3', caret: '^1.2.3', tilde: '~1.2.3' },
}));
ok(pkgDeps.find((d) => d.name === 'exact').pinned === true, 'exact pin recognized');
ok(pkgDeps.find((d) => d.name === 'caret').pinned === false && pkgDeps.find((d) => d.name === 'caret').version === null,
  'caret range is unpinned');
const req = deps.parseRequirements('-r base.txt\nRequests_Lib[security]==2.32.0 # inline\nflask>=3.0\n# comment\n');
ok(req.length === 2 && req[0].version === '2.32.0' && req[0].pinned === true
  && req[1].version === null && req[1].pinned === false, 'requirements extras/options/floating');
const pypiVuln = [{
  id: 'CVE-0000-0002', database_specific: { severity: 'HIGH' },
  affected: [{ package: { name: 'requests-lib', ecosystem: 'PyPI' }, versions: ['2.32.0'] }],
}];
ok(deps.matchVulns(req, pypiVuln).length === 1, 'PyPI PEP 503 name normalization');

// 8b. SPDX compound license expression evaluation (fail-closed).
const spdxAllow = new Set(['MIT', 'Apache-2.0', 'ISC']);
ok(deps.isLicenseAllowed('(MIT OR GPL-3.0-only)', spdxAllow) === true, 'SPDX OR dual-license allowed');
ok(deps.isLicenseAllowed('(MIT AND GPL-3.0-only)', spdxAllow) === false, 'SPDX AND with disallowed license rejected');

// 9. queryOsv with injected fetch (no network): hydrates batch stubs via /v1/vulns/<id>.
deps.queryOsv(lockV3, async (url) => {
  if (url.endsWith('/querybatch')) {
    return { ok: true, json: async () => ({ results: [{ vulns: [{ id: 'CVE-0000-0000', modified: '2026-12-30T00:00:00Z' }] }] }) };
  }
  return { ok: true, json: async () => ({ id: 'CVE-0000-0000', affected: [{ package: { name: '@scope/pkg', ecosystem: 'npm' }, versions: ['1.3.0'] }] }) };
}).then((v) => {
  ok(v.length === 1 && Array.isArray(v[0].affected), 'queryOsv hydrates stub records');
  console.log(`deps.test: ${n} checks passed (7 automated + 1 manual-review case verified)`);
}).catch((e) => { console.error(e); process.exit(1); });
