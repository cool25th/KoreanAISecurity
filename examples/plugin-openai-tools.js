'use strict';
// OpenAI 스타일 tool_calls 어댑터. API 키 없이 도구 실행 쪽만 감쌉니다.
// 실행: node examples/plugin-openai-tools.js  (합성 예시, 실측 아님)
const { createMonitor, createOpenAIToolHandler } = require('../src/index');

const monitor = createMonitor({
  policy: { allowed_recipients: ['example.com'] },
  onAnomaly: (a) => console.log(`[anomaly:${a.severity}] ${a.type} ${a.tool}`),
});

const handleToolCalls = createOpenAIToolHandler({
  'fs.read': async ({ path }) => ({ path, text: '...' }),
  'email.send': async ({ to }) => ({ sent: to }),
}, monitor, {
  'email.send': { approved: ({ to }) => to.endsWith('@example.com'), approver: 'user' },
});

(async () => {
  // 모델이 돌려준 tool_calls 라고 가정한 합성 입력
  const results = await handleToolCalls([
    { id: 'call_1', function: { name: 'fs.read',
      arguments: JSON.stringify({ path: 'workspace/report.md' }) } },
    { id: 'call_2', function: { name: 'email.send',
      arguments: JSON.stringify({ to: 'someone@outside.example', subject: '요약' }) } },
  ]);
  console.log(results);
  console.log('verdict =', monitor.report().summary.verdict);
})();
