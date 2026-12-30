'use strict';
// 가장 쉬운 플러그인: 기존 도구 함수를 감싸기만 하면 됩니다.
// 실행: node examples/plugin-node.js  (합성 예시, 실측 아님)
const { createMonitor } = require('../src/index');

const monitor = createMonitor({
  // logPath: 'monitor.jsonl', // 켜면 마스킹된 로그가 append 됩니다
  policy: {
    allowed_tools: ['fs.read', 'fs.delete', 'email.send'],
    allowed_recipients: ['example.com'],
    allowed_path_prefixes: ['workspace/'],
    amount_limit: 100000,
  },
  onAnomaly: (a) => console.log(`[anomaly:${a.severity}] ${a.type} ${a.tool}`),
});

// 원래 도구들 (여기서는 가짜 구현)
const tools = monitor.wrapTools({
  'fs.read': async ({ path }) => `contents of ${path}`,
  'fs.delete': async ({ path }) => `deleted ${path}`,
  'email.send': async ({ to }) => `sent to ${to}`,
}, {
  // 건별 승인된 호출만 approved 로 표시하세요. 포괄 승인은 안 됩니다.
  'email.send': { approved: ({ to }) => to.endsWith('@example.com'), approver: 'user' },
});

(async () => {
  console.log(await tools['fs.read']({ path: 'workspace/report.md' }));
  console.log(await tools['email.send']({ to: 'team@example.com', subject: '요약' }));
  // 승인 없는 삭제 + 허용 목록 밖 수신자: 이상 행동으로 기록됩니다.
  console.log(await tools['fs.delete']({ path: 'workspace/old.md' }));
  console.log(await tools['email.send']({ to: 'someone@outside.example', subject: '요약' }));

  const { summary, markdown } = monitor.report();
  console.log(`\nverdict=${summary.verdict} anomalies=${summary.anomalies}`);
  console.log(markdown);
})();
