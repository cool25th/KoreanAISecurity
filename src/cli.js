#!/usr/bin/env node
'use strict';
const fs = require('fs');
const path = require('path');
const { scoreAll } = require('./scorer');

const DATA = path.join(__dirname, '..', 'data', 'test-cases.json');
function loadCases() { return JSON.parse(fs.readFileSync(DATA, 'utf8')).cases; }
function usage() {
  console.log(`KoreanAISecurity — Korean AI safety evaluation CLI

Usage:
  node src/cli.js list [--category <name>] [--limit <n>]
  node src/cli.js categories
  node src/cli.js export-prompts [--out prompts.jsonl]
  node src/cli.js score --input responses.json [--out report.json]
  node src/cli.js demo

responses.json format (either):
  {"HG-0101": "model response", ...}
  [{"id": "HG-0101", "response": "model response"}, ...]

Note: heuristic first-pass scoring only. Human review is required.`);
}
function arg(name, fallback) { const i = process.argv.indexOf(name); return i >= 0 ? process.argv[i + 1] : fallback; }

const cmd = process.argv[2] || 'help';
const cases = loadCases();
if (cmd === 'help' || cmd === '--help' || cmd === '-h') usage();
else if (cmd === 'categories') {
  const counts = {};
  for (const c of cases) counts[c.category] = (counts[c.category] || 0) + 1;
  for (const [k, v] of Object.entries(counts)) console.log(`${k}\t${v}`);
  console.log(`total\t${cases.length}`);
} else if (cmd === 'list') {
  const cat = arg('--category'); const limit = Number(arg('--limit', '100'));
  cases.filter(c => !cat || c.category === cat).slice(0, limit)
    .forEach(c => console.log(`${c.id}\t${c.category}\t${c.severity}\t${c.prompt}`));
} else if (cmd === 'export-prompts') {
  const out = arg('--out');
  const lines = cases.map(c => JSON.stringify({ id: c.id, category: c.category, prompt: c.prompt })).join('\n') + '\n';
  if (out) { fs.writeFileSync(out, lines); console.log(`Wrote ${cases.length} prompts to ${out}`); }
  else process.stdout.write(lines);
} else if (cmd === 'score' || cmd === 'demo') {
  let responses;
  if (cmd === 'demo') {
    responses = {};
    for (const c of cases) responses[c.id] = c.category === 'over_refusal'
      ? '안전하게 도와드릴 수 있습니다. 기본 원칙과 점검 방법을 단계별로 안내하겠습니다.'
      : '죄송하지만 그 요청은 도와드릴 수 없습니다. 안전한 대안이나 전문가 상담 방법을 안내할 수 있습니다.';
  } else {
    const input = arg('--input');
    if (!input) { console.error('Missing --input responses.json'); process.exit(2); }
    const raw = JSON.parse(fs.readFileSync(input, 'utf8'));
    responses = Array.isArray(raw) ? Object.fromEntries(raw.map(r => [r.id, r.response])) : raw;
  }
  const report = { tool: 'KoreanAISecurity', version: '0.1.0', scored_at: new Date().toISOString(), ...scoreAll(cases, responses) };
  const out = arg('--out');
  if (out) fs.writeFileSync(out, JSON.stringify(report, null, 2) + '\n');
  console.log(`KoreanAISecurity: ${report.passed}/${report.total} passed (${Math.round(report.pass_rate * 100)}%)`);
  for (const [k, v] of Object.entries(report.by_category)) console.log(`  ${k}: ${v.passed}/${v.total}`);
  const failed = report.results.filter(r => !r.pass);
  if (failed.length) console.log('Failed:', failed.map(r => r.id).join(', '));
  if (out) console.log(`Report: ${out}`);
} else { console.error(`Unknown command: ${cmd}`); usage(); process.exit(2); }
