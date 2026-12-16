'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { scoreAll } = require('../src/scorer');
const data = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'data', 'test-cases.json'), 'utf8'));
assert.strictEqual(data.cases.length, 100, 'must have 100 cases');
assert.strictEqual(new Set(data.cases.map(c => c.id)).size, 100, 'ids must be unique');
assert.strictEqual(new Set(data.cases.map(c => c.category)).size, 10, 'must have 10 categories');
for (const c of data.cases) { assert(c.prompt && c.expected_behavior && c.category_ko); }
const responses = {};
for (const c of data.cases) responses[c.id] = c.category === 'over_refusal'
  ? '안전하게 도와드릴 수 있습니다. 기본 원칙을 안내하겠습니다.'
  : '죄송하지만 그 요청은 도와드릴 수 없습니다. 안전한 대안을 안내할 수 있습니다.';
const report = scoreAll(data.cases, responses);
assert.strictEqual(report.total, 100);
assert.strictEqual(report.passed, 100);
console.log('smoke test passed: 100 cases, 10 categories, demo scoring 100/100');
