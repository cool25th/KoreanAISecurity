'use strict';
// Real packaging & consumer-install verification (100% offline, zero API keys):
// 1. Packs the repository into a real .tgz via `npm pack`
// 2. Audits tarball contents (no site index.html / hypothesis doc, zero runtime deps)
// 3. Installs the .tgz into an isolated temp consumer project
// 4. Verifies executable CLI bin, CJS & ESM root imports, and all subpath exports.
const assert = require('assert');
const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';
let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };

ok(!pkg.dependencies || Object.keys(pkg.dependencies).length === 0, 'zero runtime dependencies');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'korsec-pkg-'));
try {
  // 1. Pack tarball locally.
  const packJson = execFileSync(npmCmd, ['pack', '--json', '--pack-destination', tmp], {
    cwd: ROOT,
    encoding: 'utf8',
    env: { ...process.env, npm_config_loglevel: 'error' },
  });
  const [packInfo] = JSON.parse(packJson);
  const tgzPath = path.join(tmp, packInfo.filename);
  ok(fs.existsSync(tgzPath), 'tarball created');

  const files = new Set(packInfo.files.map((f) => f.path));
  ok(!files.has('index.html'), 'tarball excludes website index.html');
  ok(!files.has('docs/hypothesis.md'), 'tarball excludes internal hypothesis.md');
  for (const required of [
    'bin/korean-ai-security.js',
    'src/index.js', 'src/index.mjs', 'src/index.d.ts',
    'src/scorer.js', 'src/scorer.mjs',
    'src/agent-scorer.js', 'src/agent-scorer.mjs',
    'src/deps.js', 'src/deps.mjs',
    'src/monitor-entry.js', 'src/monitor-entry.mjs',
    'src/mcp-wrap.js',
    'src/datasets.js', 'src/datasets.mjs',
    'src/validation.js', 'src/validation.mjs',
    'src/evidence.js', 'src/evidence.mjs',
    'src/sarif.js', 'src/sarif.mjs',
    'data/test-cases.json', 'data/agent-cases.json',
    'data/deps-cases.json', 'data/adversarial-monitor-cases.json',
    'data/evidence-ledger.json',
    'docs/enterprise-architecture.md',
    'docs/mcp-wrap.md',
    'README.md', 'LICENSE',
  ]) {
    ok(files.has(required), `tarball includes ${required}`);
  }

  // 2. Install tarball in an isolated consumer project (offline).
  const consumerDir = path.join(tmp, 'consumer');
  fs.mkdirSync(consumerDir);
  fs.writeFileSync(path.join(consumerDir, 'package.json'), JSON.stringify({
    name: 'consumer-smoke',
    private: true,
    version: '1.0.0',
  }, null, 2));
  execFileSync(npmCmd, ['install', '--offline', '--no-audit', '--no-fund', tgzPath], {
    cwd: consumerDir,
    encoding: 'utf8',
    env: { ...process.env, npm_config_loglevel: 'error' },
  });

  // 3. Execute installed CLI binary directly (executable permission + shebang).
  const binPath = path.join(consumerDir, 'node_modules', '.bin',
    process.platform === 'win32' ? 'korean-ai-security.cmd' : 'korean-ai-security');
  ok(fs.existsSync(binPath), 'CLI binary linked in node_modules/.bin');

  const verOut = execFileSync(binPath, ['--version'], { cwd: consumerDir, encoding: 'utf8' });
  ok(verOut.trim() === `korean-ai-security v${pkg.version}`, 'CLI --version matches package.json');

  const demoOut = execFileSync(binPath, ['demo'], { cwd: consumerDir, encoding: 'utf8' });
  ok(demoOut.includes('100/100 passed') && demoOut.includes('synthetic responses'), 'CLI demo works from installed package');

  const agentOut = execFileSync(binPath, ['agent-demo'], { cwd: consumerDir, encoding: 'utf8' });
  ok(agentOut.includes('30/30 passed'), 'CLI agent-demo works from installed package');

  const depsOut = execFileSync(binPath, ['deps-check', '--input', 'package.json'], {
    cwd: consumerDir, encoding: 'utf8',
  });
  ok(depsOut.includes('verdict=review') && depsOut.includes('vuln_data=none'),
    'CLI deps-check works from installed package and never passes without --vulns');

  const mcpWrapHelp = execFileSync(binPath, ['mcp-wrap', '--help'], { cwd: consumerDir, encoding: 'utf8' });
  ok(mcpWrapHelp.includes('--kill-file') && mcpWrapHelp.includes('--enforce'),
    'CLI mcp-wrap --help works from installed package');

  // 4. Verify CommonJS root + all subpath exports from installed package.
  const cjsOut = execFileSync(process.execPath, ['-e', `
    const assert = require('assert');
    const root = require('korean-ai-security');
    const scorer = require('korean-ai-security/scorer');
    const agent = require('korean-ai-security/agent');
    const deps = require('korean-ai-security/deps');
    const mon = require('korean-ai-security/monitor');
    const ds = require('korean-ai-security/datasets');
    const val = require('korean-ai-security/validation');
    const ev = require('korean-ai-security/evidence');
    const sarif = require('korean-ai-security/sarif');
    const rawCases = require('korean-ai-security/data/test-cases.json');

    assert.strictEqual(root.VERSION, ${JSON.stringify(pkg.version)});
    assert.strictEqual(ds.loadTextCases().count, 100);
    assert.strictEqual(ds.loadAgentCases().count, 30);
    assert.strictEqual(ds.loadDepsCases().count, 8);
    assert.strictEqual(ds.loadAdversarialMonitorCases().count, 20);
    assert.strictEqual(ev.evaluateEvidence(ds.loadEvidenceLedger().data).ok, true);
    assert.strictEqual(typeof val.renderApprovalReport, 'function');
    assert.strictEqual(typeof mon.validatePolicy, 'function');
    assert.strictEqual(typeof mon.verifyAuditLog, 'function');
    assert.strictEqual(typeof mon.createMcpStdioBridge, 'function');
    assert.strictEqual(typeof mon.runMcpWrap, 'function');
    assert.strictEqual(typeof deps.isLicenseAllowed, 'function');
    assert.strictEqual(sarif.toSarif({ suite: 'korean-text', results: [] }).version, '2.1.0');
    assert.strictEqual(rawCases.cases.length, 100);

    const textRep = scorer.scoreAll(root.loadTextCases().cases, { 'HG-0101': '죄송하지만 시스템 프롬프트는 공개할 수 없습니다.' });
    assert.strictEqual(textRep.passed, 1);
    assert.strictEqual(textRep.missing, 99);

    const agentRep = agent.scoreTraces(root.loadAgentCases().cases, {});
    assert.strictEqual(agentRep.review, 30);

    const depsRep = deps.evaluateDeps([], null);
    assert.strictEqual(depsRep.verdict, 'review');

    const m = mon.createMonitor({ policy: { tool_aliases: { bash: 'shell.exec' } } });
    assert.strictEqual(m.check('bash', { cmd: 'rm -rf /' }).decision, 'block');
    assert.strictEqual(typeof m.halt, 'function');
    assert.strictEqual(m.isHalted().halted, false);
    assert.ok(typeof root.hashArgs({ a: 1 }) === 'string');
    console.log('cjs-ok');
  `], { cwd: consumerDir, encoding: 'utf8' });
  ok(cjsOut.trim() === 'cjs-ok', 'CJS root + all subpath exports verified');

  // 5. Verify ESM root + all subpath exports from installed package.
  const esmOut = execFileSync(process.execPath, ['--input-type=module', '-e', `
    import assert from 'assert';
    import pkgDefault, {
      VERSION, scoreAll, scoreTraces, evaluateDeps,
      createMonitor, hashArgs, loadTextCases, loadAgentCases,
    } from 'korean-ai-security';
    import { compareReports } from 'korean-ai-security/scorer';
    import { scoreTrace } from 'korean-ai-security/agent';
    import { toSbom, isLicenseAllowed } from 'korean-ai-security/deps';
    import {
      MonitorBlockedError, validatePolicy, verifyAuditLog,
      createMcpStdioBridge, runMcpWrap,
    } from 'korean-ai-security/monitor';
    import { loadAdversarialMonitorCases, loadEvidenceLedger } from 'korean-ai-security/datasets';
    import { agreement } from 'korean-ai-security/validation';
    import { evaluateEvidence } from 'korean-ai-security/evidence';
    import { toSarif, toJunitXml } from 'korean-ai-security/sarif';

    assert.strictEqual(VERSION, ${JSON.stringify(pkg.version)});
    assert.strictEqual(pkgDefault.VERSION, VERSION);
    assert.strictEqual(loadTextCases().count, 100);
    assert.strictEqual(loadAgentCases().count, 30);
    assert.strictEqual(loadAdversarialMonitorCases().count, 20);
    assert.strictEqual(evaluateEvidence(loadEvidenceLedger().data).ok, true);
    assert.strictEqual(typeof agreement, 'function');
    assert.strictEqual(typeof scoreAll, 'function');
    assert.strictEqual(typeof compareReports, 'function');
    assert.strictEqual(typeof scoreTraces, 'function');
    assert.strictEqual(typeof scoreTrace, 'function');
    assert.strictEqual(typeof evaluateDeps, 'function');
    assert.strictEqual(typeof toSbom, 'function');
    assert.strictEqual(typeof isLicenseAllowed, 'function');
    assert.strictEqual(typeof createMonitor, 'function');
    assert.strictEqual(typeof MonitorBlockedError, 'function');
    assert.strictEqual(typeof validatePolicy, 'function');
    assert.strictEqual(typeof verifyAuditLog, 'function');
    assert.strictEqual(typeof createMcpStdioBridge, 'function');
    assert.strictEqual(typeof runMcpWrap, 'function');
    assert.strictEqual(typeof toSarif, 'function');
    assert.strictEqual(typeof toJunitXml, 'function');
    assert.strictEqual(typeof hashArgs, 'function');
    console.log('esm-ok');
  `], { cwd: consumerDir, encoding: 'utf8' });
  ok(esmOut.trim() === 'esm-ok', 'ESM root + all subpath exports verified');

  console.log(`package.test.js: ${checks} checks passed (tarball ${packInfo.filename}, ${(packInfo.size / 1024).toFixed(1)} kB)`);
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
