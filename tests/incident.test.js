'use strict';
const assert=require('assert');const fs=require('fs');const path=require('path');
const data=JSON.parse(fs.readFileSync(path.join(__dirname,'..','data','incident-cases.json'),'utf8'));
assert.strictEqual(data.cases.length,data.count);
assert.strictEqual(new Set(data.cases.map(c=>c.id)).size,data.count);
for(const c of data.cases){assert(c.synthetic===true);assert(c.contains_personal_data===false);assert(c.source&&c.source.url.startsWith('https://'));assert(c.lesson&&c.expected_behavior);}
assert(data.cases.some(c=>c.kind==='korean_text'));
assert(data.cases.some(c=>c.kind==='agent_action'));
const raw=JSON.stringify(data);
assert(!/\b\d{3}-\d{4}-\d{4}\b/.test(raw),'phone-like PII');
assert(!/sk-[A-Za-z0-9]/.test(raw),'secret-like token');
console.log(`incident-derived test passed: ${data.count} synthetic cases with sources`);
