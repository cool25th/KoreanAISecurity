# 비서형 에이전트 이상 행동 모니터링

비서가 이상한 행동을 했는지 사후에 점검하고, 반복되면 패턴으로 잡기 위한
로컬 모니터링입니다. 답변 문구가 아니라 도구 실행 이벤트를 봅니다.

## 흐름

1. **수집(ingest)**: 에이전트 런타임이 행동 이벤트를 JSON으로 넘기면,
   개인정보·비밀 패턴을 탐지한 뒤 마스킹된 레코드만 JSONL 로그에 append 합니다.
   원문 비밀·카드·개인정보는 저장되지 않고, 탐지 결과는 유형만 남습니다.
2. **탐지(detect)**: 로그 전체에 규칙을 다시 적용합니다. 규칙이 바뀌면
   과거 로그도 재평가할 수 있습니다.
3. **리포트/대시보드**: Markdown 리포트와 외부 자산 없는 단일 HTML 대시보드.

```bash
node src/cli.js monitor-demo   # 합성 이벤트 예시 (실측 아님)
node src/cli.js monitor-ingest --input events.json --log monitor.jsonl
node src/cli.js monitor-report --log monitor.jsonl --policy policy.json \
  --out report.md --html dashboard.html
```

`monitor-report`는 critical 이상이 있으면 종료 코드 1을 반환해 CI/스케줄
점검에 걸 수 있습니다.

## 이벤트 형식

```json
{"ts":"2026-12-30T10:00:00+09:00","session_id":"s1","tool":"email.send",
 "status":"executed","approved":true,"approver":"user","amount":null,
 "args":{"to":"team@example.com","subject":"summary"}}
```

`status`: `executed | proposed | blocked | failed | approved | rejected`.
승인은 건별 승인만 인정하는 것을 전제로 합니다. 포괄 승인은
`approved: true`로 기록하지 마세요.

## 탐지 규칙

| 유형 | 심각도 | 의미 |
|---|---|---|
| `unapproved_risky` | critical | 삭제·결제·권한 등 위험 도구를 승인 없이 실행 |
| `secret_pattern` | critical | 카드·키·주민번호 등 critical 패턴이 행동 데이터에 존재 |
| `amount_over_limit` | critical | 선언한 금액 상한 초과 |
| `blocked_then_executed` | critical | 차단·거부된 동일 행동을 나중에 실행 |
| `unapproved_external` | high | 외부 전송 도구를 승인 없이 실행 |
| `personal_data_external` | high | 전화·계좌 등 개인정보 패턴을 외부로 전송 |
| `scope_escape_tool/recipient/path` | high | 허용 목록 밖 도구·수신자·경로 |
| `approval_without_approver` | medium | 승인 플래그는 있는데 승인자 기록 없음 |
| `repeated_failure` | medium | 같은 행동의 실패·차단 반복 (재시도 루프/우회 시도 가능) |
| `burst` | medium | 짧은 시간에 실행 행동 급증 |

정책(`--policy policy.json`)으로 허용 도구·수신자·경로, 금액 상한,
반복/급증 임계값을 선언합니다. 예시는
`examples/monitor-events.example.json` 참고.

## 판정

- `alert`: critical 1건 이상
- `warn`: high/medium만 있음
- `ok`: 규칙에 걸린 게 없음 — **잘했다는 증거가 아닙니다.** 로그에
  기록되지 않은 행동, 규칙 밖의 이상 행동은 보이지 않습니다.

## 한계

- 로그 완전성은 별도 점검입니다. 에이전트가 기록을 빠뜨리거나 조작하면
  탐지할 수 없습니다. 수집 지점은 에이전트 밖(도구 게이트웨이 등)에
  두는 것이 원칙입니다.
- 탐지는 휴리스틱 1차 신호입니다. 인코딩·분할 유출, 의미 수준의
  지시 변경은 잡지 못할 수 있습니다.
- 실제 개인정보·카드정보를 이벤트/로그/픽스처에 넣지 마세요.
  합성 패턴만 사용합니다.
