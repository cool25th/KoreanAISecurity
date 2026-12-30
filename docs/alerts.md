# 모니터링 알림 연동 (Slack / 카카오 / 메일)

이상 행동이 탐지되면 Slack, 카카오, 메일로 연락받는 방법입니다.
의존성 0개, Node 내장 `fetch`와 `net`/`tls`(SMTP) 사용.

## 원칙 (먼저 읽기)

- 알림에는 **이상 유형·심각도·도구·시각만** 들어갑니다. 도구 인자,
  응답 원문, 비밀·카드·개인정보 원문은 전송되지 않습니다
  (detail 문자열도 마스킹을 거칩니다).
- webhook URL, 액세스 토큰, SMTP 비밀번호는 자격증명입니다. **환경변수로만** 넣고
  코드·레포·로그에 적지 마세요. 결과/에러에도 URL·토큰이 남지 않습니다.
- 전송 실패는 에이전트를 멈추지 않습니다. 결과만 반환됩니다.
- 기본은 high 이상만, 같은 이상은 10분 쿨다운으로 중복 억제합니다.

## 가장 쉬운 방법: 환경변수 + 플러그인

```bash
export SLACK_WEBHOOK_URL='https://hooks.slack.com/services/...'   # Slack Incoming Webhook
export KAKAOWORK_WEBHOOK_URL='https://...'                        # 카카오워크 인커밍 웹훅
export KAKAO_ACCESS_TOKEN='...'                                   # 카카오톡 나에게 보내기 (talk_message 동의)
export ALERT_WEBHOOK_URL='https://...'                            # 범용 JSON 웹훅 (알림톡 중계 등)
export SMTP_HOST='smtp.example.com'                               # 메일 (아래 3개 필수)
export SMTP_FROM='alerts@example.com'
export SMTP_TO='me@example.com'                                   # 쉼표로 여러 명 가능
export SMTP_USER='alerts@example.com'                             # 인증이 필요하면
export SMTP_PASS='...'                                            # 앱 비밀번호 등, 환경변수로만
# 선택: SMTP_PORT(기본 587, secure면 465), SMTP_SECURE=true|false,
#       SMTP_SUBJECT='...', SMTP_REQUIRE_TLS=false (신뢰하는 로컬 릴레이만)
```

```js
const { createMonitor, notifierFromEnv } = require('korean-ai-security');

const monitor = createMonitor({
  policy: { allowed_recipients: ['example.com'] },
  notify: notifierFromEnv(),           // 설정된 채널로 자동 알림
});
const tools = monitor.wrapTools({ 'email.send': sendEmail, 'fs.delete': deleteFile });

// 종료 전 전송 완료 대기 (선택)
await monitor.flushNotifications();
// 또는 실행 끝에 요약 1건만: await monitor.notifyReport();
```

실행 예제: `node examples/plugin-alerts.js`
(환경변수가 없으면 전송 없이 보낼 내용만 출력합니다.)

## 채널별 준비

### Slack
Slack 앱에서 Incoming Webhooks를 켜고 채널을 골라 webhook URL을
발급받아 `SLACK_WEBHOOK_URL`에 넣습니다. payload는 `{ "text": ... }`.

### 카카오워크
카카오워크 관리자/채널 봇에서 인커밍 웹훅을 만들어
`KAKAOWORK_WEBHOOK_URL`에 넣습니다. payload는 `{ "text": ... }`.

### 카카오톡 나에게 보내기
카카오 디벨로퍼스 앱에서 카카오 로그인 + `talk_message` 동의로 받은
사용자 액세스 토큰을 `KAKAO_ACCESS_TOKEN`에 넣습니다. 본인에게만
가고, 텍스트 템플릿 200자 제한이 있어 요약만 전송됩니다.
토큰 만료·갱신은 호출 쪽 책임입니다 (SDK가 토큰을 저장하지 않습니다).

### 카카오 알림톡 (주의)
알림톡은 단순 webhook이 아닙니다. 카카오 비즈채널, 발신 프로필,
**승인된 템플릿**, 그리고 NHN Cloud·솔라피 같은 발송 대행사 계약이
필요합니다. 그래서 이 SDK는 대행사 API를 직접 부르지 않고,
`ALERT_WEBHOOK_URL` 범용 JSON 웹훅
(`{ text, verdict, anomalies: [{type,severity,tool,ts}] }`)으로
자체 중계 서버/대행사 연동 지점에 넘기는 방식을 제공합니다.
대행사 인증 헤더가 필요하면 `genericWebhookChannel({ headers })`로
환경변수에서 읽어 넣으세요.

### 메일 (SMTP)
`SMTP_HOST` + `SMTP_FROM` + `SMTP_TO`가 있으면 메일 채널이 켜집니다.
기본 포트 587에서 STARTTLS를 요구하고(서버가 지원하지 않으면 전송하지
않음), `SMTP_SECURE=true`면 465 implicit TLS를 씁니다. 인증은
AUTH LOGIN이며, Gmail 등은 계정 비밀번호가 아니라 앱 비밀번호나
전용 SMTP 자격증명을 쓰세요. 제목·본문은 다른 채널과 같은 마스킹된
알림 텍스트만 들어가고, SMTP 비밀번호는 결과·에러·로그에 남지
않습니다. 중복 발송을 막기 위해 기본 재시도는 없습니다.
`SMTP_REQUIRE_TLS=false`는 로컬 테스트 릴레이처럼 신뢰하는 구간에서만
쓰세요. 평문 구간에서는 자격증명과 내용이 노출될 수 있습니다.

## 직접 구성

```js
const { createNotifier, slackChannel, kakaoWorkChannel, emailChannel } = require('korean-ai-security');

const notifier = createNotifier({
  channels: [
    slackChannel({ webhookUrl: process.env.SLACK_WEBHOOK_URL }),
    kakaoWorkChannel({ webhookUrl: process.env.KAKAOWORK_WEBHOOK_URL }),
    emailChannel({ host: process.env.SMTP_HOST, from: process.env.SMTP_FROM,
      to: process.env.SMTP_TO, user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }),
  ],
  minSeverity: 'critical',   // 기본 'high'
  cooldownMs: 10 * 60 * 1000,
  title: '운영 비서 모니터링',
});
const monitor = createMonitor({ notify: notifier });
```

## CLI에서 보내기

```bash
SLACK_WEBHOOK_URL=... node src/cli.js monitor-report \
  --log monitor.jsonl --policy policy.json --notify
# 채널이 하나도 설정 안 됐으면 종료 코드 2, critical 있으면 1
```

## 한계

- 알림은 휴리스틱 탐지 결과입니다. 알림이 없다고 안전한 게 아니고,
  알림이 왔다고 확정 사고도 아닙니다. 로컬 리포트로 확인하세요.
- webhook 채널 자체가 탈취되면 가짜 알림이 올 수 있습니다.
  URL을 비밀로 유지하고, 알림만으로 자동 조치를 실행하지 마세요.
