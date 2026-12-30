'use strict';
// 모니터링 결과를 Slack/카카오로 알림 받기 (합성 예시, 실측 아님).
// 실제 webhook/토큰은 환경변수로만 넣으세요. 코드/레포에 적지 마세요.
//
//   SLACK_WEBHOOK_URL=https://hooks.slack.com/services/... \
//   KAKAOWORK_WEBHOOK_URL=https://... \
//   KAKAO_ACCESS_TOKEN=... \
//   SMTP_HOST=smtp.example.com SMTP_FROM=alerts@example.com SMTP_TO=me@example.com \
//   SMTP_USER=alerts@example.com SMTP_PASS=... \
//   node examples/plugin-alerts.js
//
// 환경변수가 없으면 전송 없이 어떤 알림이 갈지만 출력합니다.
const { createMonitor, notifierFromEnv, formatAlert } = require('../src/index');

const notifier = notifierFromEnv();
console.log('configured channels:', notifier.channels.join(', ') || '(none — dry run)');

const monitor = createMonitor({
  policy: { allowed_recipients: ['example.com'] },
  notify: notifier, // 이상 행동이 탐지되면 자동으로 알림 (기본 high 이상)
  onAnomaly: (a) => console.log(`[anomaly:${a.severity}] ${a.type} ${a.tool}`),
});

const tools = monitor.wrapTools({
  'fs.delete': async ({ path }) => `deleted ${path}`,
  'email.send': async ({ to }) => `sent to ${to}`,
});

(async () => {
  // 승인 없는 삭제 -> critical 알림 대상
  console.log(await tools['fs.delete']({ path: 'workspace/old.md' }));

  const results = await monitor.flushNotifications();
  if (notifier.channels.length) {
    console.log('notify results:', JSON.stringify(results));
  } else {
    const { summary, anomalies } = monitor.report();
    console.log('\n--- would send ---\n' + formatAlert(anomalies, summary));
  }
})();
