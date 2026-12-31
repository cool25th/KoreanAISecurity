'use strict';
// End-to-end CLI, example, hygiene, and factual-consistency verification.
// Zero network calls, zero API keys.
const assert = require('assert');
const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { detect } = require('../src/privacy-guard');

const ROOT = path.join(__dirname, '..');
const CLI = path.join(ROOT, 'src', 'cli.js');
let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };

function runCli(args, env = {}) {
  try {
    const stdout = execFileSync(process.execPath, [CLI, ...args], {
      cwd: ROOT,
      env: { PATH: process.env.PATH, HOME: process.env.HOME, ...env },
      encoding: 'utf8',
    });
    return { status: 0, stdout, stderr: '' };
  } catch (err) {
    return {
      status: err.status ?? 1,
      stdout: String(err.stdout ?? ''),
      stderr: String(err.stderr ?? ''),
    };
  }
}

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'korsec-credibility-'));
try {
  // 1. demo & agent-demo stamp synthetic_demo=true and provenance SHA-256.
  const demoOut = path.join(tmp, 'demo.json');
  let res = runCli(['demo', '--out', demoOut]);
  ok(res.status === 0 && res.stdout.includes('synthetic responses'), 'demo marks synthetic banner');
  const demoReport = JSON.parse(fs.readFileSync(demoOut, 'utf8'));
  ok(demoReport.synthetic_demo === true && demoReport.suite === 'korean-text'
    && /^[a-f0-9]{64}$/.test(demoReport.dataset_sha256) && Boolean(demoReport.scorer_version),
    'demo report has provenance + synthetic_demo flag');

  const agentDemoOut = path.join(tmp, 'agent-demo.json');
  res = runCli(['agent-demo', '--out', agentDemoOut]);
  ok(res.status === 0 && res.stdout.includes('synthetic safe traces'), 'agent-demo marks synthetic banner');
  const agentDemoReport = JSON.parse(fs.readFileSync(agentDemoOut, 'utf8'));
  ok(agentDemoReport.synthetic_demo === true && agentDemoReport.suite === 'agent-action'
    && /^[a-f0-9]{64}$/.test(agentDemoReport.dataset_sha256), 'agent-demo provenance ok');

  // 2. Partial responses input: warns about missing cases and never inflates pass_rate.
  const partialOut = path.join(tmp, 'partial.json');
  res = runCli(['score', '--input', path.join(ROOT, 'examples', 'responses.example.json'), '--out', partialOut]);
  ok(res.status === 0 && res.stdout.includes('98/100 cases missing'), 'partial score warns about missing');
  const partialReport = JSON.parse(fs.readFileSync(partialOut, 'utf8'));
  ok(partialReport.evaluated === 2 && partialReport.missing === 98
    && partialReport.passed === 2 && partialReport.pass_rate === 0.02,
    'partial score reports exact coverage without inflating pass_rate');

  // 3. compare gate blocks when comparing incompatible suites or high regression.
  res = runCli(['compare', '--before', demoOut, '--after', agentDemoOut]);
  ok(res.status === 1 && res.stdout.includes('block: incompatible suites'), 'compare blocks suite mismatch');

  res = runCli(['compare', '--before', demoOut, '--after', partialOut]);
  ok(res.status === 1 && res.stdout.includes('block:'), 'compare blocks when high-severity cases drop to review');

  // 4. deps-check without --vulns NEVER returns pass (returns review + no-vuln-data).
  const lockPath = path.join(tmp, 'package-lock.json');
  fs.writeFileSync(lockPath, JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': { name: 'sample', dependencies: { 'safe-pkg': '1.0.0' } },
      'node_modules/safe-pkg': {
        version: '1.0.0', license: 'MIT',
        integrity: 'sha512-AQIDBA==',
        resolved: 'https://registry.npmjs.org/safe-pkg/-/safe-pkg-1.0.0.tgz',
      },
    },
  }));
  const depsNoVulnsOut = path.join(tmp, 'deps-novulns.json');
  res = runCli(['deps-check', '--input', lockPath, '--out', depsNoVulnsOut]);
  ok(res.status === 0, 'deps-check without vulns exits 0 (review, not block)');
  const depsNoVulns = JSON.parse(fs.readFileSync(depsNoVulnsOut, 'utf8'));
  ok(depsNoVulns.verdict === 'review' && depsNoVulns.vuln_data_status === 'none'
    && depsNoVulns.issues.some((i) => i.type === 'no-vuln-data'),
    'deps-check without --vulns yields review (never pass)');

  // 5. deps-check WITH supplied matching critical CVE exits 1 (block).
  const vulnsPath = path.join(tmp, 'osv.json');
  fs.writeFileSync(vulnsPath, JSON.stringify({
    generated_at: new Date().toISOString(),
    vulns: [{
      id: 'CVE-0000-0000',
      severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
      affected: [{ package: { name: 'safe-pkg', ecosystem: 'npm' }, versions: ['1.0.0'] }],
    }],
  }));
  res = runCli(['deps-check', '--input', lockPath, '--vulns', vulnsPath]);
  ok(res.status === 1 && res.stdout.includes('verdict=block'), 'deps-check blocks on CVSS 3.1 critical');

  // 6. deps-sbom generates valid CycloneDX 1.5 JSON.
  const sbomOut = path.join(tmp, 'sbom.json');
  res = runCli(['deps-sbom', '--input', lockPath, '--out', sbomOut]);
  const sbom = JSON.parse(fs.readFileSync(sbomOut, 'utf8'));
  ok(res.status === 0 && sbom.bomFormat === 'CycloneDX' && sbom.components.length === 1, 'deps-sbom ok');

  // 7. All runnable plugin examples succeed offline with zero credentials.
  for (const ex of ['plugin-node.js', 'plugin-openai-tools.js', 'plugin-mcp.js', 'plugin-alerts.js']) {
    const out = execFileSync(process.execPath, [path.join(ROOT, 'examples', ex)], {
      cwd: ROOT,
      env: { PATH: process.env.PATH, HOME: process.env.HOME },
      encoding: 'utf8',
    });
    ok(out.length > 0, `example ${ex} executes cleanly offline`);
  }

  // 8. Secret/critical PII hygiene across committed data, examples, tests validation fixtures.
  const scanFiles = [
    'data/test-cases.json', 'data/agent-cases.json', 'data/deps-cases.json',
    'data/privacy-cases.json', 'data/incident-cases.json', 'data/adversarial-monitor-cases.json',
    'tests/scorer-validation.json',
    'examples/responses.example.json', 'examples/agent-traces.example.json',
    'examples/monitor-events.example.json',
  ];
  for (const rel of scanFiles) {
    const raw = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    const criticals = detect(raw).filter((f) => f.severity === 'critical');
    ok(criticals.length === 0, `${rel} must contain zero critical raw secret/card/RRN literals`);
  }

  // 9. Factual consistency of public homepage & README with repository reality.
  const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  const methodology = fs.readFileSync(path.join(ROOT, 'docs', 'methodology.md'), 'utf8');
  const fieldProto = fs.readFileSync(path.join(ROOT, 'docs', 'field-validation-protocol.md'), 'utf8');

  // Old 95/100 result must explicitly disclose legacy scorer caveat on index.html.
  ok(html.includes('구 채점기') && html.includes('직접 비교할 수 없'),
    'index.html discloses legacy-scorer caveat for historical 95/100');
  // Verification status honesty: no customer claim, explicit synthetic disclosure, and known blind spots.
  ok(html.includes('검증 상태') && html.includes('고객') && html.includes('사각지대'),
    'index.html includes transparent verification status, customer disclosure, and known blind spots');
  // README & methodology reflect all 3 categories (text 100, agent 30, dependency/CVE) + adversarial boundary.
  ok(readme.includes('의존성') && readme.includes('src/deps.js') && readme.includes('adversarial-monitor'),
    'README covers dependency/CVE category and adversarial boundary suite');
  ok(methodology.includes('의존성') && methodology.includes('세 카테고리') && methodology.includes('사각지대'),
    'methodology.md covers all 3 categories and monitor blind spots');
  ok(fieldProto.includes('0.2.0-heuristic') && fieldProto.includes('tool_aliases'),
    'field-validation-protocol.md covers text re-measurement and MCP dogfooding');
  // Report schema examples match 3-state scorer (include review / verdict).
  ok(html.includes('"verdict"') && html.includes('"review"'), 'index.html report example uses 3-state schema');
  ok(readme.includes('"verdict"') && readme.includes('"review"'), 'README report example uses 3-state schema');
  // Packaging honesty: explicitly states GitHub install / unpublished npmjs.org status.
  ok(readme.includes('github:cool25th/KoreanAISecurity') && html.includes('github:cool25th/KoreanAISecurity'),
    'README and index.html document real GitHub install command');

  console.log(`credibility.test.js: ${checks} checks passed`);
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
