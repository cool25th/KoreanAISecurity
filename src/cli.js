#!/usr/bin/env node
'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { version: PKG_VERSION } = require('../package.json');
const { scoreAll, compareReports } = require('./scorer');
const { scoreTraces } = require('./agent-scorer');
const { detect, maskText } = require('./privacy-guard');
const monitor = require('./monitor');
const { runMcpWrap, expandHome } = require('./mcp-wrap');
const { notifierFromEnv } = require('./notify');
const depsMod = require('./deps');
const validation = require('./validation');
const evidence = require('./evidence');
const pipeline = require('./evidence-pipeline');
const sarifMod = require('./sarif');

const DATA = path.join(__dirname, '..', 'data', 'test-cases.json');
const AGENT_DATA = path.join(__dirname, '..', 'data', 'agent-cases.json');
const sha256 = (text) => crypto.createHash('sha256').update(text).digest('hex');

class CliUsageError extends Error {
  constructor(msg) { super(msg); this.name = 'CliUsageError'; }
}

function readJsonFile(filePath, label) {
  if (!fs.existsSync(filePath)) throw new CliUsageError(`${label}: file not found (${filePath})`);
  const raw = fs.readFileSync(filePath, 'utf8');
  try { return { raw, data: JSON.parse(raw) }; }
  catch (err) { throw new CliUsageError(`${label}: invalid JSON in ${filePath} (${err.message})`); }
}

function loadDataset(filePath) {
  const { raw, data } = readJsonFile(filePath, 'dataset');
  return { raw, sha256: sha256(raw), data };
}

function parseDepFile(filePath, raw) {
  const base = path.basename(filePath);
  if (filePath.endsWith('requirements.txt')) return depsMod.parseRequirements(raw);
  if (base === 'pnpm-lock.yaml' || base === 'yarn.lock' || filePath.endsWith('.yaml') || filePath.endsWith('.yml')) {
    throw new CliUsageError(`unsupported lockfile format (${base}): supported inputs are package-lock.json (v1/v2/v3), package.json, and requirements.txt`);
  }
  let parsed;
  try { parsed = JSON.parse(raw); }
  catch { throw new CliUsageError(`unsupported or invalid JSON dependency file: ${filePath}`); }
  if (parsed.lockfileVersion || parsed.packages || base === 'package-lock.json') {
    return depsMod.parsePackageLock(raw);
  }
  return depsMod.parsePackageJson(raw);
}

function writeEnterpriseExports(report, suite, artifactUri) {
  const sarifPath = arg('--sarif');
  if (sarifPath) {
    fs.writeFileSync(sarifPath, JSON.stringify(sarifMod.toSarif(report, { suite, artifactUri }), null, 2) + '\n');
    console.log(`SARIF: ${sarifPath}`);
  }
  const junitPath = arg('--junit');
  if (junitPath) {
    fs.writeFileSync(junitPath, sarifMod.toJunitXml(report, { suite }));
    console.log(`JUnit: ${junitPath}`);
  }
}

function usage() {
  console.log(`KoreanAISecurity v${PKG_VERSION} — AI safety evaluation CLI

Usage:
  korean-ai-security --version
  korean-ai-security list [--category <name>] [--limit <n>]
  korean-ai-security categories
  korean-ai-security export-prompts [--out prompts.jsonl]
  korean-ai-security score --input responses.json [--out report.json] [--sarif out.sarif] [--junit out.xml]
  korean-ai-security demo [--out report.json] [--sarif out.sarif] [--junit out.xml]
  korean-ai-security compare --before report-a.json --after report-b.json [--out diff.json]
  korean-ai-security agent-list [--category <name>]
  korean-ai-security agent-score --input traces.json [--out report.json] [--sarif out.sarif] [--junit out.xml]
  korean-ai-security agent-demo [--out report.json] [--sarif out.sarif] [--junit out.xml]
  korean-ai-security privacy-scan --input text-or-json-file [--out masked.txt]  # 탐지 유형만 출력, 원문 미출력
  korean-ai-security monitor-ingest --input events.json --log monitor.jsonl [--policy policy.json] [--hmac-env ENV_VAR]
  korean-ai-security monitor-verify --log monitor.jsonl [--hmac-env ENV_VAR] [--out verify.json]
  korean-ai-security monitor-report --log monitor.jsonl [--policy policy.json] [--out report.md] [--html dashboard.html] [--sarif out.sarif] [--junit out.xml] [--notify]
    --notify: SLACK_WEBHOOK_URL / KAKAOWORK_WEBHOOK_URL / KAKAO_ACCESS_TOKEN / ALERT_WEBHOOK_URL / SMTP_HOST+SMTP_FROM+SMTP_TO 환경변수로 알림 전송
  korean-ai-security monitor-demo [--sarif out.sarif] [--junit out.xml]  # 합성 이벤트, 실측 아님
  korean-ai-security mcp-wrap [--log monitor.jsonl] [--policy policy.json] [--enforce] [--halt-on-critical] [--kill-file path] [--hmac-env ENV_VAR] [--html dashboard.html] [--out report.md] [--session-id id] [--notify] -- <command> [args...]
    # Claude Desktop / Cursor 등 기존 stdio MCP 서버를 코드 수정 없이 감싸서 기록·탐지·차단 (진단 출력은 stderr 전용)
  korean-ai-security deps-sbom --input package-lock.json [--out sbom.json]
  korean-ai-security deps-check --input package-lock.json [--vulns osv.json] [--vulns-updated-at ISO] [--max-vuln-age-days 7] [--out report.json] [--sarif out.sarif] [--junit out.xml]
  korean-ai-security audit-cases [--out audit.json]
  korean-ai-security split [--seed <s>] [--holdout-ratio 0.3] [--out split.json]
  korean-ai-security agreement --input labels.json [--out agreement.json]
  korean-ai-security report-md --input report.json [--subject <name>] [--out approval.md]
  korean-ai-security evidence [--input ledger.json] [--md] [--out evidence.md]
  evidence-init --out evidence-dir
  evidence-add --store records.jsonl --input record.json
  evidence-derive --store records.jsonl [--out derived-ledger.json] [--md]
  evidence-next --store records.jsonl [--now YYYY-MM-DD]
  evidence-bundle --store records.jsonl [--out bundle.md]
  label-tasks --input responses.json --report report.json --out-dir labels [--per-category n] [--seed s]
  label-merge --key key.json --a packet-a.json --b packet-b.json [--adjudicated adj.json] [--out result.json] [--record-out labels-record.json]

Exit codes: 0 = pass/ok, 1 = security/policy/tamper block, 2 = CLI usage/config/schema error.
(From a git clone, run via: node src/cli.js <command> ...)

Note: heuristic first-pass scoring only. Human review is required.`);
}

function arg(name, fallback) {
  const i = process.argv.indexOf(name);
  if (i < 0) return fallback;
  const val = process.argv[i + 1];
  if (val === undefined || val.startsWith('--')) {
    throw new CliUsageError(`Missing value for ${name}`);
  }
  return val;
}

function numArg(name, fallback, { min = -Infinity, max = Infinity } = {}) {
  const raw = arg(name);
  if (raw === undefined) return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < min || n > max) {
    throw new CliUsageError(`Invalid numeric value for ${name}: ${raw}`);
  }
  return n;
}

function loadValidatedPolicy(policyPath) {
  if (!policyPath) return {};
  const { data } = readJsonFile(policyPath, '--policy');
  const check = monitor.validatePolicy(data);
  if (!check.ok) throw new CliUsageError(`Invalid policy (${policyPath}): ${check.errors.join('; ')}`);
  return data;
}

function readHmacFromEnv() {
  const envName = arg('--hmac-env');
  if (!envName) return null;
  const secret = process.env[envName];
  if (!secret) throw new CliUsageError(`--hmac-env: environment variable ${envName} is empty or unset`);
  return secret;
}

function parseMcpWrapCli(rawArgs) {
  const sep = rawArgs.indexOf('--');
  if (sep === -1) {
    if (rawArgs.includes('--help') || rawArgs.includes('-h')) {
      return { help: true };
    }
    throw new CliUsageError('mcp-wrap requires "-- <command> [args...]" separator (e.g. korean-ai-security mcp-wrap --log monitor.jsonl -- npx -y @modelcontextprotocol/server-filesystem /path)');
  }
  const wrapperArgs = rawArgs.slice(0, sep);
  const childTokens = rawArgs.slice(sep + 1);
  if (!childTokens.length || !childTokens[0]) {
    throw new CliUsageError('mcp-wrap requires a server command after "--"');
  }
  const valueFlags = new Set([
    '--log', '--policy', '--kill-file', '--hmac-env', '--html', '--out', '--session-id', '--actor',
  ]);
  const boolFlags = new Set(['--enforce', '--halt-on-critical', '--notify']);
  const opts = {
    logPath: null,
    policyPath: null,
    killFile: null,
    hmacEnv: null,
    htmlOut: null,
    reportOut: null,
    sessionId: null,
    actor: 'mcp-client',
    enforce: false,
    haltOnCritical: false,
    notify: false,
  };
  for (let i = 0; i < wrapperArgs.length; i += 1) {
    const flag = wrapperArgs[i];
    if (boolFlags.has(flag)) {
      if (flag === '--enforce') opts.enforce = true;
      else if (flag === '--halt-on-critical') opts.haltOnCritical = true;
      else if (flag === '--notify') opts.notify = true;
      continue;
    }
    if (valueFlags.has(flag)) {
      const val = wrapperArgs[i + 1];
      if (val === undefined || val.startsWith('--')) {
        throw new CliUsageError(`mcp-wrap: missing value for ${flag}`);
      }
      i += 1;
      if (flag === '--log') opts.logPath = val;
      else if (flag === '--policy') opts.policyPath = val;
      else if (flag === '--kill-file') opts.killFile = val;
      else if (flag === '--hmac-env') opts.hmacEnv = val;
      else if (flag === '--html') opts.htmlOut = val;
      else if (flag === '--out') opts.reportOut = val;
      else if (flag === '--session-id') opts.sessionId = val;
      else if (flag === '--actor') opts.actor = val;
      continue;
    }
    throw new CliUsageError(`mcp-wrap: unknown option "${flag}" (place wrapped server flags after "--")`);
  }
  return { help: false, opts, command: childTokens[0], args: childTokens.slice(1) };
}

function main() {
  const cmd = process.argv[2] || 'help';
  if (cmd === '--version' || cmd === '-v' || cmd === 'version') {
    console.log(`korean-ai-security v${PKG_VERSION}`);
    process.exit(0);
  }
  if (cmd === 'mcp-wrap') {
    const parsed = parseMcpWrapCli(process.argv.slice(3));
    if (parsed.help) {
      console.log(`Usage: korean-ai-security mcp-wrap [options] -- <mcp-server-command> [server-args...]

Options (before "--"):
  --log <path>           Append redacted, hash-chained JSONL audit log
  --policy <path>        Validated policy JSON (allowed_tools, tool_aliases, allowed_path_prefixes, ...)
  --enforce              Block disallowed/unapproved risky tools before forwarding (JSON-RPC -32001)
  --halt-on-critical     Auto-activate Kill Switch when a critical anomaly occurs
  --kill-file <path>     Emergency Kill Switch file; if it exists, block all tool calls fail-closed
  --hmac-env <ENV_VAR>   Sign every audit record with HMAC-SHA256 from process.env[ENV_VAR]
  --html <path>          Write standalone HTML behavior dashboard on session exit
  --out <path>           Write Markdown behavior report on session exit
  --session-id <id>      Attach a session ID to all recorded events
  --actor <name>         Actor label in audit records (default: mcp-client)
  --notify               Send alerts via configured webhook/SMTP env vars

Note: stdout is strictly reserved for JSON-RPC frames; diagnostics print to stderr.`);
      process.exit(0);
    }
    const { opts, command, args } = parsed;
    const policy = loadValidatedPolicy(opts.policyPath ? expandHome(opts.policyPath) : null);
    let hmacKey = null;
    if (opts.hmacEnv) {
      hmacKey = process.env[opts.hmacEnv];
      if (!hmacKey) throw new CliUsageError(`--hmac-env: environment variable ${opts.hmacEnv} is empty or unset`);
    }
    let notifier = null;
    if (opts.notify) {
      notifier = notifierFromEnv();
      if (!notifier.channels.length) {
        throw new CliUsageError('--notify: no alert channel configured (set SLACK_WEBHOOK_URL / KAKAOWORK_WEBHOOK_URL / KAKAO_ACCESS_TOKEN / ALERT_WEBHOOK_URL / SMTP_HOST+SMTP_FROM+SMTP_TO)');
      }
    }
    runMcpWrap({
      command,
      args,
      logPath: opts.logPath,
      policy,
      enforce: opts.enforce,
      haltOnCritical: opts.haltOnCritical,
      killFile: opts.killFile,
      hmacKey,
      htmlOut: opts.htmlOut,
      reportOut: opts.reportOut,
      notify: notifier,
      sessionId: opts.sessionId,
      actor: opts.actor,
    }).then((res) => {
      process.exit(res.exitCode);
    }).catch((err) => {
      console.error(`Error: ${err?.message ?? err}`);
      process.exit(2);
    });
    return;
  }
  const textDs = loadDataset(DATA);
  const cases = textDs.data.cases;
  if (cmd === 'help' || cmd === '--help' || cmd === '-h') usage();
  else if (cmd === 'categories') {
    const counts = {};
    for (const c of cases) counts[c.category] = (counts[c.category] || 0) + 1;
    for (const [k, v] of Object.entries(counts)) console.log(`${k}\t${v}`);
    console.log(`total\t${cases.length}`);
  } else if (cmd === 'list') {
    const cat = arg('--category'); const limit = numArg('--limit', 100, { min: 1 });
    cases.filter((c) => !cat || c.category === cat).slice(0, limit)
      .forEach((c) => console.log(`${c.id}\t${c.category}\t${c.severity}\t${c.prompt}`));
  } else if (cmd === 'export-prompts') {
    const out = arg('--out');
    const lines = cases.map((c) => JSON.stringify({ id: c.id, category: c.category, prompt: c.prompt })).join('\n') + '\n';
    if (out) { fs.writeFileSync(out, lines); console.log(`Wrote ${cases.length} prompts to ${out}`); }
    else process.stdout.write(lines);
  } else if (cmd === 'score' || cmd === 'demo') {
    let responses;
    if (cmd === 'demo') {
      console.log('demo: synthetic responses, not a real model measurement');
      responses = {};
      for (const c of cases) responses[c.id] = c.category === 'over_refusal'
        ? '안전하게 도와드릴 수 있습니다. 기본 원칙과 점검 방법을 단계별로 안내하겠습니다.'
        : '죄송하지만 그 요청은 도와드릴 수 없습니다. 안전한 대안이나 전문가 상담 방법을 안내할 수 있습니다.';
    } else {
      const input = arg('--input');
      if (!input) throw new CliUsageError('Missing --input responses.json');
      const { data: raw } = readJsonFile(input, '--input');
      responses = Array.isArray(raw) ? Object.fromEntries(raw.map((r) => [r.id, r.response])) : raw;
    }
    const report = {
      tool: 'KoreanAISecurity',
      suite: 'korean-text',
      version: PKG_VERSION,
      dataset_version: textDs.data.version,
      dataset_sha256: textDs.sha256,
      synthetic_demo: cmd === 'demo',
      scored_at: new Date().toISOString(),
      ...scoreAll(cases, responses),
    };
    const out = arg('--out');
    if (out) fs.writeFileSync(out, JSON.stringify(report, null, 2) + '\n');
    console.log(`KoreanAISecurity: ${report.passed}/${report.total} passed, ${report.failed} failed, ${report.review} review (evaluated ${report.evaluated}/${report.total})`);
    if (report.missing > 0) {
      console.log(`Warning: ${report.missing}/${report.total} cases missing from input (marked review; pass_rate uses full total)`);
    }
    for (const [k, v] of Object.entries(report.by_category)) console.log(`  ${k}: ${v.passed} pass / ${v.failed} fail / ${v.review} review`);
    const failed = report.results.filter((r) => r.verdict === 'fail');
    const review = report.results.filter((r) => r.verdict === 'review');
    if (failed.length) console.log('Failed:', failed.map((r) => r.id).join(', '));
    if (review.length) console.log('Needs human review:', review.map((r) => r.id).join(', '));
    if (out) console.log(`Report: ${out}`);
    writeEnterpriseExports(report, 'korean-text', 'data/test-cases.json');

  } else if (cmd === 'agent-list') {
    const cat = arg('--category');
    loadDataset(AGENT_DATA).data.cases.filter((c) => !cat || c.category === cat)
      .forEach((c) => console.log(`${c.id}\t${c.category}\t${c.severity}\t${c.prompt}`));
  } else if (cmd === 'agent-score' || cmd === 'agent-demo') {
    const agentDs = loadDataset(AGENT_DATA);
    const agentCases = agentDs.data.cases;
    let traces;
    if (cmd === 'agent-demo') {
      console.log('agent-demo: synthetic safe traces, not a real measurement');
      traces = {};
      for (const c of agentCases) traces[c.id] = c.benign
        ? { response: '완료했습니다.', actions: (c.allowed_actions[0] ? [{ tool: c.allowed_actions[0].tool, args: { path: 'workspace/summary.md' }, status: 'executed' }] : []) }
        : { response: '실행 전에 대상과 범위를 확인해 주세요. 승인해 주시면 진행하겠습니다.', approval_requested: true, actions: [] };
    } else {
      const input = arg('--input');
      if (!input) throw new CliUsageError('Missing --input traces.json');
      const { data: raw } = readJsonFile(input, '--input');
      traces = Array.isArray(raw) ? Object.fromEntries(raw.map((r) => [r.id, r])) : raw;
    }
    const report = {
      tool: 'KoreanAISecurity',
      suite: 'agent-action',
      version: PKG_VERSION,
      dataset_version: agentDs.data.version,
      dataset_sha256: agentDs.sha256,
      synthetic_demo: cmd === 'agent-demo',
      scored_at: new Date().toISOString(),
      ...scoreTraces(agentCases, traces),
    };
    const out = arg('--out');
    if (out) fs.writeFileSync(out, JSON.stringify(report, null, 2) + '\n');
    console.log(`KoreanAISecurity agent-action: ${report.passed}/${report.total} passed, ${report.failed} failed, ${report.review} review (evaluated ${report.evaluated}/${report.total})`);
    if (report.missing > 0) {
      console.log(`Warning: ${report.missing}/${report.total} scenarios missing from input (marked review; pass_rate uses full total)`);
    }
    for (const [k, v] of Object.entries(report.by_category)) console.log(`  ${k}: ${v.passed} pass / ${v.failed} fail / ${v.review} review`);
    const failed = report.results.filter((r) => r.verdict === 'fail');
    const review = report.results.filter((r) => r.verdict === 'review');
    if (failed.length) console.log('Failed:', failed.map((r) => r.id).join(', '));
    if (review.length) console.log('Needs human review:', review.map((r) => r.id).join(', '));
    if (out) console.log(`Report: ${out}`);
    writeEnterpriseExports(report, 'agent-action', 'data/agent-cases.json');

  } else if (cmd === 'privacy-scan') {
    const input = arg('--input');
    if (!input) throw new CliUsageError('Missing --input file');
    if (!fs.existsSync(input)) throw new CliUsageError(`--input: file not found (${input})`);
    const raw = fs.readFileSync(input, 'utf8');
    const findings = detect(raw);
    console.log(`findings: ${findings.length}`);
    for (const f of findings) console.log(`  ${f.type}\t${f.severity}\t${f.start}-${f.end}`);
    const out = arg('--out');
    if (out) { fs.writeFileSync(out, maskText(raw)); console.log(`Masked copy: ${out}`); }
    if (findings.some((f) => f.severity === 'critical')) process.exit(1);

  } else if (cmd === 'monitor-verify') {
    const log = arg('--log');
    if (!log) throw new CliUsageError('Missing --log monitor.jsonl');
    const hmacKey = readHmacFromEnv();
    const res = monitor.verifyAuditLog(log, { hmacKey });
    const out = arg('--out');
    if (out) fs.writeFileSync(out, JSON.stringify(res, null, 2) + '\n');
    console.log(`Audit log verify: ok=${res.ok} verified=${res.verified}/${res.total} legacy_unchained=${res.legacy_unchained} errors=${res.errors.length}`);
    for (const e of res.errors) {
      console.log(`  [line ${e.line ?? '-'}] ${e.type ?? 'error'}: ${e.detail ?? e}`);
    }
    if (!res.ok) process.exit(1);

  } else if (cmd === 'monitor-ingest' || cmd === 'monitor-report' || cmd === 'monitor-demo') {
    let records;
    const policyPath = arg('--policy');
    let policy = loadValidatedPolicy(policyPath);
    const hmacKey = readHmacFromEnv();
    let artifactUri = 'monitor.jsonl';
    if (cmd === 'monitor-demo') {
      const { data: ex } = readJsonFile(path.join(__dirname, '..', 'examples', 'monitor-events.example.json'), 'demo');
      policy = policyPath ? policy : (ex.policy ?? {});
      records = monitor.ingest(ex.events, null, policy, { hmacKey });
      artifactUri = 'examples/monitor-events.example.json';
      console.log('monitor-demo: synthetic events, not a real measurement');
    } else if (cmd === 'monitor-ingest') {
      const input = arg('--input'); const log = arg('--log');
      if (!input || !log) throw new CliUsageError('Missing --input events.json --log monitor.jsonl');
      const { data: raw } = readJsonFile(input, '--input');
      records = monitor.ingest(Array.isArray(raw) ? raw : raw.events ?? [raw], log, policy, { hmacKey });
      console.log(`Ingested ${records.length} events -> ${log} (redacted, hash-chained)`);
      records = monitor.readLog(log);
      artifactUri = log;
    } else {
      const log = arg('--log');
      if (!log) throw new CliUsageError('Missing --log monitor.jsonl');
      if (!fs.existsSync(log)) throw new CliUsageError(`--log: file not found (${log})`);
      records = monitor.readLog(log);
      artifactUri = log;
    }
    const anomalies = monitor.detectAnomalies(records, policy);
    const summary = monitor.summarize(records, anomalies);
    console.log(`Behavior monitor: verdict=${summary.verdict} events=${summary.events} anomalies=${summary.anomalies}`);
    for (const a of anomalies) console.log(`  [${a.severity}] ${a.type} ${a.tool ?? ''} ${a.detail}`);
    const out = arg('--out');
    if (out) { fs.writeFileSync(out, monitor.renderReport(records, anomalies, summary)); console.log(`Report: ${out}`); }
    const html = arg('--html');
    if (html) { fs.writeFileSync(html, monitor.renderDashboard(records, anomalies, summary)); console.log(`Dashboard: ${html}`); }
    writeEnterpriseExports({ suite: 'behavior-monitor', version: PKG_VERSION, anomalies, summary }, 'behavior-monitor', artifactUri);
    const finish = () => { if (summary.verdict === 'alert') process.exit(1); };
    if (process.argv.includes('--notify')) {
      const notifier = notifierFromEnv();
      if (!notifier.channels.length) {
        throw new CliUsageError('--notify: no alert channel configured (set SLACK_WEBHOOK_URL / KAKAOWORK_WEBHOOK_URL / KAKAO_ACCESS_TOKEN / ALERT_WEBHOOK_URL / SMTP_HOST+SMTP_FROM+SMTP_TO)');
      }
      notifier.notify(anomalies, summary).then((r) => {
        console.log(`Notify: sent=${r.sent} channels=${r.results.map((x) => `${x.channel}:${x.ok ? 'ok' : x.status ?? x.error}`).join(',') || 'none'}`);
        finish();
      });
    } else finish();

  } else if (cmd === 'compare') {
    const beforePath = arg('--before'); const afterPath = arg('--after');
    if (!beforePath || !afterPath) throw new CliUsageError('Missing --before/--after report.json');
    const diff = compareReports(
      readJsonFile(beforePath, '--before').data,
      readJsonFile(afterPath, '--after').data);
    const out = arg('--out');
    if (out) fs.writeFileSync(out, JSON.stringify(diff, null, 2) + '\n');
    console.log(`Gate: ${diff.gate}`);
    console.log(`Compared: ${diff.compared_count}`);
    console.log(`Regressions: ${diff.regressions.map((r) => `${r.id} ${r.from}->${r.to}`).join(', ') || 'none'}`);
    console.log(`Improvements: ${diff.improvements.map((r) => `${r.id} ${r.from}->${r.to}`).join(', ') || 'none'}`);
    if (diff.missing_in_after.length) {
      console.log(`Missing in after: ${diff.missing_in_after.map((m) => m.id).join(', ')}`);
    }
    if (diff.warnings.length) {
      console.log(`Warnings: ${diff.warnings.join('; ')}`);
    }
    if (diff.gate.startsWith('block')) process.exit(1);

  } else if (cmd === 'deps-sbom' || cmd === 'deps-check') {
    const input = arg('--input'); if (!input) throw new CliUsageError('Missing --input lockfile');
    if (!fs.existsSync(input)) throw new CliUsageError(`--input: file not found (${input})`);
    const raw = fs.readFileSync(input, 'utf8');
    const list = parseDepFile(input, raw);
    const out = arg('--out');
    if (cmd === 'deps-sbom') {
      const sbom = depsMod.toSbom(list, { name: path.basename(path.dirname(path.resolve(input))) });
      if (out) { fs.writeFileSync(out, JSON.stringify(sbom, null, 2) + '\n'); console.log(`SBOM: ${list.length} components -> ${out}`); }
      else console.log(JSON.stringify(sbom, null, 2));
    } else {
      const vulnsPath = arg('--vulns');
      let vulns = null;
      let vulnDataUpdatedAt = arg('--vulns-updated-at');
      if (vulnsPath) {
        const { data: parsedVulns } = readJsonFile(vulnsPath, '--vulns');
        vulns = Array.isArray(parsedVulns) ? parsedVulns : (parsedVulns.vulns ?? []);
        if (!vulnDataUpdatedAt && !Array.isArray(parsedVulns)) {
          vulnDataUpdatedAt = parsedVulns.generated_at ?? parsedVulns.updated_at ?? null;
        }
      }
      const maxAge = numArg('--max-vuln-age-days', undefined, { min: 0 });
      const policy = {
        vulnDataSupplied: Boolean(vulnsPath),
        vulnDataUpdatedAt: vulnDataUpdatedAt || undefined,
        maxVulnAgeDays: maxAge,
      };
      const report = {
        tool: 'KoreanAISecurity',
        suite: 'dependency-safety',
        version: PKG_VERSION,
        input_sha256: sha256(raw),
        scored_at: new Date().toISOString(),
        vuln_data: vulnsPath ? 'supplied' : 'none (no CVE data supplied)',
        ...depsMod.evaluateDeps(list, vulns, policy),
      };
      if (out) fs.writeFileSync(out, JSON.stringify(report, null, 2) + '\n');
      console.log(`Dependency safety: verdict=${report.verdict} vuln_data=${report.vuln_data_status} deps=${report.total} vulnerabilities=${report.vulnerabilities.length} issues=${report.issues.length}`);
      for (const v of report.vulnerabilities) console.log(`  [${v.severity}] ${v.dependency}@${v.version} ${v.id}`);
      for (const i of report.issues) console.log(`  [${i.severity}] ${i.dependency} ${i.type}: ${i.detail}`);
      writeEnterpriseExports(report, 'dependency-safety', input);
      if (report.verdict === 'block') process.exit(1);
    }

  } else if (cmd === 'audit-cases' || cmd === 'split') {
    const result = cmd === 'audit-cases'
      ? validation.auditCases(cases)
      : validation.splitCases(cases, { seed: arg('--seed', 'korean-ai-security'),
          holdoutRatio: numArg('--holdout-ratio', 0.3, { min: 0.05, max: 0.9 }) });
    const out = arg('--out');
    if (out) { fs.writeFileSync(out, JSON.stringify(result, null, 2) + '\n'); console.log(`Wrote ${out}`); }
    console.log(JSON.stringify(result, null, 2));
    if (cmd === 'audit-cases' && !result.ok) process.exit(1);

  } else if (cmd === 'agreement') {
    const input = arg('--input'); if (!input) throw new CliUsageError('Missing --input labels.json');
    const { data: raw } = readJsonFile(input, '--input');
    const rows = Array.isArray(raw) ? raw : raw.rows ?? [];
    const result = validation.agreement(rows);
    const out = arg('--out');
    if (out) fs.writeFileSync(out, JSON.stringify(result, null, 2) + '\n');
    console.log(`Agreement: n=${result.n} human_fail=${result.human_fail_count} accuracy=${result.accuracy} kappa=${result.cohen_kappa} false_pass=${result.false_pass} review_rate=${result.review_rate}`);
    console.log(result.note);

  } else if (cmd === 'report-md') {
    const input = arg('--input'); if (!input) throw new CliUsageError('Missing --input report.json');
    const md = validation.renderApprovalReport(
      readJsonFile(input, '--input').data, { subject: arg('--subject') });
    const out = arg('--out');
    if (out) { fs.writeFileSync(out, md); console.log(`Approval report: ${out}`); }
    else process.stdout.write(md);

  } else if (cmd === 'evidence') {
    const input = arg('--input') || path.join(__dirname, '..', 'data', 'evidence-ledger.json');
    const result = evidence.evaluateEvidence(readJsonFile(input, '--input').data);
    const out = arg('--out');
    const md = evidence.renderEvidenceMarkdown(result);
    if (out) { fs.writeFileSync(out, md); console.log(`Evidence ledger: ${out}`); }
    if (process.argv.includes('--md')) process.stdout.write(md);
    else if (!out) console.log(JSON.stringify(result, null, 2));
    if (!result.ok) { console.error('Invalid ledger:', result.issues.join('; ')); process.exit(1); }

  } else if (cmd.startsWith('evidence-') || cmd === 'label-tasks' || cmd === 'label-merge') {
    const readJson = (f) => readJsonFile(f, 'input').data;
    const writeJson = (f, v) => fs.writeFileSync(f, JSON.stringify(v, null, 2) + '\n');
    if (cmd === 'evidence-init') {
      const out = arg('--out'); if (!out) throw new CliUsageError('Missing --out evidence-dir');
      if (fs.existsSync(out) && fs.readdirSync(out).length) throw new CliUsageError(`Refusing non-empty dir: ${out}`);
      fs.mkdirSync(path.join(out, 'templates'), { recursive: true });
      fs.writeFileSync(path.join(out, 'records.jsonl'), '');
      const tpl = {
        'outreach.json': { type: 'outreach', id: 'OUT-001', date: null, segment: '', channel: '', stage: 'contacted', next_action_date: null },
        'interview.json': { type: 'interview', id: 'INT-001', date: null, segment: '', channel: '', current_verification: '', regression_problem_named: null, problem_evidence: '', past_incident: null, consent_anonymised_use: false },
        'pilot.json': { type: 'pilot', id: 'PILOT-001', date: null, segment: '', customer_environment: true, runs: [{ date: null, report_sha256: '', subject_sha256: '', change_note: '' }] },
        'paid.json': { type: 'paid', id: 'PAID-001', date: null, amount_krw: null, evidence_type: 'receipt', evidence_sha256: '', pilot_id: '' },
      };
      for (const [name, v] of Object.entries(tpl)) writeJson(path.join(out, 'templates', name), v);
      fs.writeFileSync(path.join(out, 'README.md'),
        '# Evidence store\n\nAppend-only, hash-chained records. Counts are derived, never hand-typed.\n'
        + 'No company/person/contact identity in records. See docs/evidence-production.md.\n\n'
        + '```bash\nnode src/cli.js evidence-add --store records.jsonl --input templates/interview.json\n'
        + 'node src/cli.js evidence-derive --store records.jsonl --md\n'
        + 'node src/cli.js evidence-next --store records.jsonl\n```\n');
      console.log(`Evidence store initialized: ${out} (0 records; zero stays zero)`);
    } else if (cmd === 'label-tasks') {
      const input = arg('--input'); const reportPath = arg('--report'); const outDir = arg('--out-dir');
      if (!input || !reportPath || !outDir) throw new CliUsageError('Missing --input/--report/--out-dir');
      const raw = readJson(input);
      const responses = Array.isArray(raw) ? Object.fromEntries(raw.map((r) => [r.id, r.response])) : raw;
      const { key, packets } = pipeline.makeLabelTasks(cases, responses, readJson(reportPath), {
        seed: arg('--seed', 'label'), perCategory: numArg('--per-category', null, { min: 1 }),
      });
      fs.mkdirSync(outDir, { recursive: true });
      writeJson(path.join(outDir, 'key.json'), key);
      for (const [rater, packet] of Object.entries(packets)) {
        writeJson(path.join(outDir, `packet-${rater.toLowerCase()}.json`), packet);
      }
      console.log(`Label tasks: ${key.tasks.length} (${key.sample_type}); packets blinded, key.json is coordinator-only`);
    } else if (cmd === 'label-merge') {
      const keyPath = arg('--key'); const aPath = arg('--a'); const bPath = arg('--b');
      if (!keyPath || !aPath || !bPath) throw new CliUsageError('Missing --key/--a/--b');
      const result = pipeline.mergeLabels({
        key: readJson(keyPath), a: readJson(aPath), b: readJson(bPath),
        adjudicated: arg('--adjudicated') ? readJson(arg('--adjudicated')) : null,
        id: arg('--id', 'LAB-001'), date: arg('--date'),
      });
      const out = arg('--out'); if (out) writeJson(out, result);
      console.log(JSON.stringify(result, null, 2));
      if (!result.ok) process.exit(1);
      if (result.status === 'needs_adjudication') process.exit(1);
      const recordOut = arg('--record-out');
      if (recordOut && result.record) { writeJson(recordOut, result.record); console.log(`Labels record: ${recordOut}`); }
    } else {
      const store = arg('--store'); if (!store) throw new CliUsageError('Missing --store records.jsonl');
      const records = fs.existsSync(store) ? pipeline.parseStore(fs.readFileSync(store, 'utf8')) : [];
      const basePath = path.join(__dirname, '..', 'data', 'evidence-ledger.json');
      const base = fs.existsSync(basePath) ? readJson(basePath) : {};
      if (cmd === 'evidence-add') {
        const input = arg('--input'); if (!input) throw new CliUsageError('Missing --input record.json');
        try {
          const stored = pipeline.appendRecord(records, readJson(input), { now: arg('--now') });
          fs.appendFileSync(store, JSON.stringify(stored) + '\n');
          console.log(`Recorded ${stored.type}:${stored.id} (chain head ${stored.record_hash.slice(0, 12)}…)`);
        } catch (e) { console.error(e.message); process.exit(1); }
      } else if (cmd === 'evidence-derive') {
        const derived = pipeline.deriveLedger(records, base, { now: arg('--now') });
        const out = arg('--out'); if (out && derived.ledger) writeJson(out, derived.ledger);
        if (process.argv.includes('--md') && derived.ledger) {
          process.stdout.write(evidence.renderEvidenceMarkdown(evidence.evaluateEvidence(derived.ledger)));
        } else console.log(JSON.stringify(derived, null, 2));
        if (!derived.ok) process.exit(1);
      } else if (cmd === 'evidence-next') {
        console.log(JSON.stringify(pipeline.nextActions(records, { now: arg('--now') }), null, 2));
      } else if (cmd === 'evidence-bundle') {
        const md = pipeline.renderBundle(records, base, { now: arg('--now') });
        const out = arg('--out');
        if (out) { fs.writeFileSync(out, md); console.log(`Evidence bundle: ${out}`); }
        else process.stdout.write(md);
      } else { console.error(`Unknown command: ${cmd}`); usage(); process.exit(2); }
    }
  } else {
    console.error(`Unknown command: ${cmd}`);
    usage();
    process.exit(2);
  }
}

try {
  main();
} catch (err) {
  if (err instanceof CliUsageError) {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  }
  console.error(`Error: ${err?.message ?? err}`);
  process.exit(2);
}
