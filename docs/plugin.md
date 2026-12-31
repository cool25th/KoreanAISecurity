# 모니터링 플러그인 (SDK)

비서가 이상한 행동을 하는지 1차 경계선에서 점검하려면, 도구 실행 지점에
이 SDK를 끼우면 됩니다. 의존성 0개, API 키 연결 없음. 원문 비밀·카드·
개인정보는 저장되지 않고 탐지 유형만 남습니다.

## 설치 및 3줄 플러그인 (Node.js)

아직 공개 `npmjs.org` 게시 전이므로 GitHub에서 직접 설치합니다(런타임 의존성 0개):

```bash
npm install github:cool25th/KoreanAISecurity
```

```js
const { createMonitor, hashArgs } = require('korean-ai-security');
// 또는 서브패스: require('korean-ai-security/monitor')

const monitor = createMonitor({
  logPath: 'monitor.jsonl',              // 마스킹된 로그 append (선택)
  policy: {
    // 실제 MCP/비서 도구 이름을 표준 위험 분류에 매핑 (매핑 안 된 도구는 unclassified_tool 경고)
    tool_aliases: { bash: 'shell.exec', gmail_send_draft: 'email.send' },
    allowed_tools: ['fs.read', 'fs.delete', 'email.send'],
    allowed_recipients: ['example.com'], // 외부 전송 허용 도메인/이메일 (to/cc/bcc 검사)
    allowed_path_prefixes: ['workspace/'],
    amount_limit: 100000,                // 건별 금액 상한
    cumulative_amount_limit: 300000,     // 24h 누적 금액 상한 (분할 결제 방어)
  },
  onAnomaly: (a) => console.log(`[anomaly:${a.severity}] ${a.type} ${a.tool}`),
});

// 기존 도구 함수를 그대로 감쌉니다. 시그니처·반환값·예외는 그대로입니다.
const tools = monitor.wrapTools({ 'fs.read': readFile, 'email.send': sendEmail }, {
  // 건별 승인된 호출만 approved 로 표시하세요. approved_args_hash 로 승인 대상 변조를 막을 수 있습니다.
  'email.send': { approved: ({ to }) => to.endsWith('@example.com'), approver: 'user' },
});
```

ESM도 됩니다: `import { createMonitor, hashArgs } from 'korean-ai-security';`

기본은 **관찰 모드**입니다. 모니터링이 도구 동작을 바꾸지 않고,
승인 없는 삭제·외부 전송·`shell.*`/`db.delete`, 위험 셸 인자(`rm -rf`, `curl|bash`),
비신뢰 입력 직후 민감 행동(taint), 허용 목록 밖 수신자/경로, 건별·누적 금액 초과,
승인 인자 해시 불일치, 빈 내용 덮어쓰기, 미분류 도구, 비밀 패턴, 반복 실패를 기록·알림합니다.

## 차단까지 하려면 (enforce)

```js
const monitor = createMonitor({ enforce: true, policy });
```

차단(`block`) 또는 승인 필요(`require_approval`) 판정이면 도구를 실행하지
않고 `MonitorBlockedError`를 던지며, 차단 이벤트를 기록합니다.
`enforce` 게이트(`check()`)는 사후 탐지(`monitor.js`)와 동일한 `risky_tools`·
`external_tools`·`tool_aliases`·누적 금액 상한·`approved_args_hash`를 적용합니다.
카드·키 같은 critical 데이터나 위험 셸 명령(`rm -rf`, `curl|bash`)은 승인이 있어도 차단됩니다.

실행 전 판정만 보려면 `monitor.check(tool, args, { approved, approved_args_hash, amount })`.

## 어댑터

벤더 SDK에 의존하지 않고 도구 실행 쪽만 감쌉니다.

```js
const { createOpenAIToolHandler, wrapCallTool, createIngestHandler }
  = require('korean-ai-security');

// OpenAI 스타일 tool_calls -> tool 결과 메시지 배열
const handleToolCalls = createOpenAIToolHandler(tools, monitor);
const results = await handleToolCalls(message.tool_calls);

// MCP 스타일 callTool({ name, arguments }) dispatch 감싸기
const callTool = wrapCallTool(client.callTool.bind(client), monitor);

// 다른 언어/프로세스에서 HTTP로 이벤트 넘기기 (자체 인증 뒤에 두세요)
require('http').createServer(createIngestHandler(monitor)).listen(8787);
// POST {"tool":"email.send","status":"executed","args":{"to":"team@example.com"}}
// -> {"verdict":"ok|warn|alert","anomalies":[{type,severity,tool}]}
```

실행 가능한 예제: `examples/plugin-node.js`,
`examples/plugin-openai-tools.js`, `examples/plugin-mcp.js`
(전부 합성 예시이며 실제 제품 실측이 아닙니다.)

## 리포트

```js
const { summary, anomalies, markdown, html } = monitor.report();
```

또는 로그 파일 기준 CLI:

```bash
node src/cli.js monitor-report --log monitor.jsonl --policy policy.json \
  --out report.md --html dashboard.html   # critical 있으면 종료 코드 1
```

## 원칙과 한계

- 수집 지점은 에이전트 밖(도구 게이트웨이·런타임 래퍼)에 두는 것이
  원칙입니다. 래퍼 바깥에서 실행하거나 기록을 빠뜨리면 탐지할 수 없습니다.
- `ok` 판정은 "규칙에 안 걸림"일 뿐 잘했다는 증거가 아닙니다.
- Base64·의역 인코딩 유출, 정규식 없는 사내 기밀 전송, 허용 범위 안의 의미적
  거짓 보고, 사람 승인 피로, 저속 분할 유출 등 **6가지 구조적 사각지대**는
  이 규칙 계층이 잡지 못합니다(`data/adversarial-monitor-cases.json` 참고).
- 실제 개인정보·카드정보를 이벤트/로그/픽스처에 넣지 마세요.
