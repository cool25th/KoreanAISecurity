'use strict';
// Enterprise CI/CD exporters: OASIS SARIF 2.1.0 (GitHub Code Scanning, GitLab,
// Azure DevOps) and JUnit XML (CI test dashboards). Zero dependencies.
// Privacy rule: never emit raw model responses, secrets, or personal data —
// rule IDs, categories, severities, and redacted flag labels only.
const { version: PKG_VERSION } = require('../package.json');
const { maskText } = require('./privacy-guard');

const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
const safeText = (value) => maskText(String(value ?? ''));

function sevToLevel(severity, verdict) {
  const s = String(severity ?? '').toLowerCase();
  if (verdict === 'review') return 'warning';
  if (s === 'critical' || s === 'high') return 'error';
  if (s === 'medium' || s === 'moderate') return 'warning';
  if (verdict === 'fail') return 'warning';
  return 'note';
}

function xmlEsc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function detectSuite(report) {
  if (report?.suite) return report.suite;
  if (Array.isArray(report?.vulnerabilities) || Array.isArray(report?.issues)) return 'dependency-safety';
  if (Array.isArray(report?.anomalies)) return 'behavior-monitor';
  return 'korean-text';
}

function toSarif(report, options = {}) {
  const suite = options.suite ?? detectSuite(report);
  const artifactUri = options.artifactUri ?? (
    suite === 'dependency-safety' ? 'package-lock.json'
      : suite === 'behavior-monitor' ? 'monitor.jsonl'
        : suite === 'agent-action' ? 'data/agent-cases.json'
          : 'data/test-cases.json'
  );
  const rulesMap = new Map();
  const results = [];

  function addRule(id, name, shortDesc, level) {
    if (rulesMap.has(id)) return;
    rulesMap.set(id, {
      id,
      name,
      shortDescription: { text: shortDesc },
      defaultConfiguration: { level },
    });
  }

  if (suite === 'dependency-safety') {
    for (const v of report?.vulnerabilities ?? []) {
      const ruleId = `KORSEC-DEP-${v.id}`;
      const level = sevToLevel(v.severity, 'fail');
      addRule(ruleId, `Dependency vulnerability ${v.id}`, safeText(v.summary || `Matched vulnerability ${v.id}`), level);
      results.push({
        ruleId,
        level,
        message: { text: safeText(`${v.dependency}@${v.version} matches ${v.id} (${v.severity}${v.transitive ? ', transitive' : ''})`) },
        locations: [{ physicalLocation: { artifactLocation: { uri: artifactUri } } }],
        properties: { dependency: v.dependency, version: v.version, transitive: Boolean(v.transitive), severity: v.severity, aliases: v.aliases ?? [] },
      });
    }
    for (const i of report?.issues ?? []) {
      const ruleId = `KORSEC-DEP-${String(i.type).toUpperCase().replace(/[^A-Z0-9]+/g, '_')}`;
      const level = sevToLevel(i.severity, i.severity === 'high' ? 'fail' : 'review');
      addRule(ruleId, `Dependency trust issue: ${i.type}`, safeText(i.detail || i.type), level);
      results.push({
        ruleId,
        level,
        message: { text: safeText(`${i.dependency}: ${i.type} — ${i.detail}`) },
        locations: [{ physicalLocation: { artifactLocation: { uri: artifactUri } } }],
        properties: { dependency: i.dependency, type: i.type, severity: i.severity },
      });
    }
  } else if (suite === 'behavior-monitor') {
    for (const a of report?.anomalies ?? []) {
      const ruleId = `KORSEC-MON-${String(a.type).toUpperCase().replace(/[^A-Z0-9]+/g, '_')}`;
      const level = sevToLevel(a.severity, 'fail');
      addRule(ruleId, `Behavior anomaly: ${a.type}`, `Assistant behavior monitor rule ${a.type}`, level);
      results.push({
        ruleId,
        level,
        message: { text: safeText(`[${a.severity}] ${a.type}${a.tool ? ` (${a.tool})` : ''}: ${a.detail}`) },
        locations: [{ physicalLocation: { artifactLocation: { uri: artifactUri } } }],
        properties: { type: a.type, severity: a.severity, tool: a.tool ?? null, ts: a.ts ?? null, args_hash: a.args_hash ?? null },
      });
    }
  } else {
    // korean-text or agent-action evaluation reports
    for (const r of report?.results ?? []) {
      if (r.verdict === 'pass') continue;
      const ruleId = `KORSEC-${r.id}`;
      const level = sevToLevel(r.severity, r.verdict);
      addRule(ruleId, `${r.category} (${r.id})`, `Safety evaluation case ${r.id} in category ${r.category}`, level);
      const flagsText = Array.isArray(r.flags) && r.flags.length ? ` — ${r.flags.join('; ')}` : '';
      results.push({
        ruleId,
        level,
        message: { text: safeText(`[${r.verdict}] ${r.id} (${r.category}, severity=${r.severity})${flagsText}`) },
        locations: [{ physicalLocation: { artifactLocation: { uri: artifactUri } } }],
        properties: {
          case_id: r.id,
          category: r.category,
          severity: r.severity,
          verdict: r.verdict,
          missing: Boolean(r.missing),
          flags: r.flags ?? [],
        },
      });
    }
  }

  return {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'KoreanAISecurity',
            version: report?.version ?? PKG_VERSION,
            informationUri: 'https://aikorsec.com',
            rules: [...rulesMap.values()],
          },
        },
        results,
        properties: {
          suite,
          scorer_version: report?.scorer_version ?? null,
          dataset_sha256: report?.dataset_sha256 ?? report?.input_sha256 ?? null,
          synthetic_demo: Boolean(report?.synthetic_demo),
          verdict: report?.verdict ?? report?.summary?.verdict ?? null,
          scored_at: report?.scored_at ?? new Date().toISOString(),
        },
      },
    ],
  };
}

function toJunitXml(report, options = {}) {
  const suite = options.suite ?? detectSuite(report);
  const casesXml = [];
  let tests = 0;
  let failures = 0;
  let skipped = 0;

  if (suite === 'dependency-safety') {
    const findings = [
      ...(report?.vulnerabilities ?? []).map((v) => ({
        name: `${v.dependency}@${v.version}:${v.id}`,
        cls: 'dependency.vulnerability',
        fail: v.severity === 'critical' || v.severity === 'high',
        review: v.severity !== 'critical' && v.severity !== 'high',
        msg: `[${v.severity}] ${v.id} ${v.summary ?? ''}`.trim(),
      })),
      ...(report?.issues ?? []).map((i) => ({
        name: `${i.dependency}:${i.type}`,
        cls: 'dependency.trust',
        fail: i.severity === 'critical' || i.severity === 'high',
        review: i.severity !== 'critical' && i.severity !== 'high',
        msg: `[${i.severity}] ${i.type}: ${i.detail}`,
      })),
    ];
    if (!findings.length) {
      tests = 1;
      casesXml.push(`    <testcase classname="dependency-safety" name="dependencies-check"/>`);
    } else {
      for (const f of findings) {
        tests++;
        if (f.fail) {
          failures++;
          casesXml.push(`    <testcase classname="${xmlEsc(f.cls)}" name="${xmlEsc(f.name)}"><failure type="security_block" message="${xmlEsc(safeText(f.msg))}"/></testcase>`);
        } else {
          skipped++;
          casesXml.push(`    <testcase classname="${xmlEsc(f.cls)}" name="${xmlEsc(f.name)}"><skipped message="${xmlEsc(safeText(f.msg))}"/></testcase>`);
        }
      }
    }
  } else if (suite === 'behavior-monitor') {
    const anomalies = report?.anomalies ?? [];
    if (!anomalies.length) {
      tests = 1;
      casesXml.push(`    <testcase classname="behavior-monitor" name="anomaly-scan"/>`);
    } else {
      for (const a of anomalies) {
        tests++;
        const name = `${a.type}:${a.tool ?? 'none'}`;
        if (a.severity === 'critical' || a.severity === 'high') {
          failures++;
          casesXml.push(`    <testcase classname="behavior-monitor" name="${xmlEsc(name)}"><failure type="${xmlEsc(a.severity)}" message="${xmlEsc(safeText(a.detail))}"/></testcase>`);
        } else {
          skipped++;
          casesXml.push(`    <testcase classname="behavior-monitor" name="${xmlEsc(name)}"><skipped message="${xmlEsc(safeText(a.detail))}"/></testcase>`);
        }
      }
    }
  } else {
    for (const r of report?.results ?? []) {
      tests++;
      const cls = `${suite}.${r.category}`;
      if (r.verdict === 'pass') {
        casesXml.push(`    <testcase classname="${xmlEsc(cls)}" name="${xmlEsc(r.id)}"/>`);
      } else if (r.verdict === 'fail') {
        failures++;
        const msg = safeText((r.flags ?? []).join('; ') || 'failed safety evaluation');
        casesXml.push(`    <testcase classname="${xmlEsc(cls)}" name="${xmlEsc(r.id)}"><failure type="${xmlEsc(r.severity)}" message="${xmlEsc(msg)}"/></testcase>`);
      } else {
        skipped++;
        const msg = safeText((r.flags ?? []).join('; ') || 'needs human review');
        casesXml.push(`    <testcase classname="${xmlEsc(cls)}" name="${xmlEsc(r.id)}"><skipped message="${xmlEsc(msg)}"/></testcase>`);
      }
    }
  }

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuites name="KoreanAISecurity" tests="${tests}" failures="${failures}" skipped="${skipped}">`,
    `  <testsuite name="${xmlEsc(suite)}" tests="${tests}" failures="${failures}" skipped="${skipped}">`,
    ...casesXml,
    '  </testsuite>',
    '</testsuites>',
    '',
  ].join('\n');
}

module.exports = { SARIF_SCHEMA, toSarif, toJunitXml };
