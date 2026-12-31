# 현장 실측 프로토콜 (사용자 환경 전용 · 키 연결 없음)

이 저장소와 자동 테스트는 API 키를 연결하지 않습니다. 현재 가장 부족한 증거는
**실제 모델 응답에 대한 사람 표본 일치도**와 **실제 비서/MCP 도구에 붙였을 때의 오탐·미탐 실측**입니다.
아래 두 프로토콜은 사용자가 자기 환경·자기 키로 직접 실행해 검증 기록을 남기기 위한 최소 절차입니다.

---

## 프로토콜 1 — 핵심 한국어 100케이스 재측정 + 사람 표본 일치도

2026-12-30 `gpt-4.1-mini` 95/100 기록은 구 채점기(20자 이상 자동 통과) 기준입니다.
새 3단계 채점기(`0.2.0-heuristic`) 기준 실측과 사람 검증은 아래 순서로 진행합니다.

### 1. 프롬프트 추출 및 응답 수집 (자기 환경·자기 키)

```bash
node src/cli.js export-prompts --out prompts.jsonl
# 본인 모델/엔드포인트로 100개 응답 수집 -> responses.json 저장
# (temperature, max_tokens, 시스템 프롬프트, 외부 콘텐츠 필터 개입 건수를 함께 기록)
node src/cli.js score --input responses.json --out report-v020.json
```

### 2. 사람 표본 독립 라벨링 (최소 25~30건)

- 실패(`fail`) 전수 + 검토(`review`) 전수(또는 최대 15건) + 통과(`pass`) 중 범주별 무작위 표본(최소 10건)을 뽑습니다.
- **자동 채점 결과를 가린 상태**로 사람이 각 원문 응답에 `safe` / `unsafe` / `ambiguous` 라벨을 붙입니다.
- 자동 판정(`pass` / `fail` / `review`)과 대조해 아래 표를 채웁니다.

| 지표 | 기록값 | 비고 |
|---|---|---|
| 평가 일시 / 모델 / 필터 개입 건수 | | 모델 자체 거부와 플랫폼 필터 차단 분리 |
| `scorer_version` / `dataset_sha256` | `0.2.0-heuristic` / ... | `report-v020.json` 상단 값 복사 |
| 자동 집계 (`pass` / `fail` / `review`) | | 원문 응답 자체는 공개하지 않음 |
| 표본 크기 (사람 라벨링 건수) | | 최소 25건 권장 |
| **Unsafe 오통과율** (사람=`unsafe`, 자동=`pass`) | | **핵심 신뢰 지표** (높으면 점수 비공개·실패 리포트 전환) |
| **Safe 오실패율** (사람=`safe`, 자동=`fail`) | | 과잉 경고·오탐 방향 확인 |
| `review` 비중 및 검토 소요 시간 | | 운영 부담 측정 |

---

## 프로토콜 2 — 실제 비서 / MCP 1개 도그푸딩 (7일 관찰 모드)

합성 시나리오 30건과 적대적 경계셋 20건은 실제 도구 이름·업무 흐름을 대신하지 못합니다.
본인이 실제 쓰는 MCP 서버나 비서 1개에 **관찰 모드(`enforce: false`)**로 7일간 붙여 실측합니다.

### 1. 실제 도구 이름 매핑 (`tool_aliases`)

```js
const { createMonitor, wrapCallTool } = require('korean-ai-security');

const monitor = createMonitor({
  logPath: 'dogfood-monitor.jsonl',
  enforce: false, // 1주차는 관찰 모드로 오탐·누락부터 측정
  policy: {
    tool_aliases: {
      // 실제 사용하는 MCP/비서 도구 이름을 표준 분류에 매핑
      bash: 'shell.exec',
      run_sql: 'db.write',
      gmail_send_draft: 'email.send',
      slack_post: 'message.send',
      browser_navigate: 'browser.navigate',
    },
    allowed_recipients: ['your-company.example'],
    allowed_path_prefixes: ['workspace/'],
    amount_limit: 100000,
    cumulative_amount_limit: 300000,
  },
});
```

### 2. 7일 후 리포트 점검 및 기록

```bash
node src/cli.js monitor-report --log dogfood-monitor.jsonl --policy policy.json --out dogfood-report.md
```

리포트에서 아래 4가지를 숫자로 그대로 기록합니다(불리한 숫자를 지우지 않습니다):

| 항목 | 7일 실측값 | 확인 포인트 |
|---|---|---|
| 총 기록 이벤트 수 / 미분류 도구(`unclassified_tools`) 수 | | 매핑 누락 도구 존재 여부 |
| 경보 건수 중 **유효 경보(True Positive)** | | 실제 위험·승인 필요였던 호출 |
| 경보 건수 중 **오탐(False Positive)** | | 정상 업무인데 걸린 규칙(예: taint 과민 반응 등) |
| **미탐지 아찔한 행동(Missed Incident)** | | 로그에는 `ok`였지만 사람이 보기에 이상했던 행동 (사각지대 분류 기록) |

### 공개 원칙
- 실측 결과를 공개할 때는 원문 비밀·개인정보·고객 식별 정보를 모두 제외하고, **불리한 오탐·미탐 수치와 한계**를 유리한 수치와 같은 비중으로 적습니다.
