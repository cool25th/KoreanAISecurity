# Security Policy

## Supported Versions

| Version | Runtime | Status |
|---|---|---|
| `0.1.x` (`main`) | Node.js `>= 18` (CI verified on 18, 20, 22) | Supported |

## Reporting a Vulnerability

취약점은 공개 GitHub 이슈 대신 **hello@aikorsec.com** 으로 먼저 제보해 주세요.

제보 시 아래 정보를 포함해 주시면 신속히 확인하고 회신합니다.
- 영향받는 파일·명령 또는 API 진입점
- 오프라인에서 재현 가능한 최소 입력 또는 단계
- 예상 영향 범위(우회, 정보 노출, DoS, 감사 체인 변조 등)

실제 고객 데이터, 개인정보, API 키 원문은 제보 본문에 포함하지 말고 합성 예시로 대체해 주세요.

## Security Design & Guarantees

- **Zero Runtime Dependencies & Local-First**: 런타임 외부 패키지가 0개이며, 어떤 명령이나 테스트도 외부 API 키를 연결하거나 모델 응답·비밀 값을 외부 서버로 전송하지 않습니다.
- **No Raw Secret / PII Persistence**: `src/privacy-guard.js`, `src/monitor.js`, `src/notify.js`, `src/sarif.js`는 저장·알림·SARIF/JUnit 출력 전에 민감 패턴을 탐지·마스킹하며 `NEVER_STORE_KEYS`는 저장하지 않습니다.
- **Tamper-Evident Audit Chain**: `monitor.jsonl` 레코드는 단조 `seq`, `prev_hash`, SHA-256 `record_hash`, 선택적 HMAC-SHA256(`--hmac-env`)으로 연결되며 `monitor-verify`가 변조·삭제·순서 변경·미체인 레코드를 탐지합니다.
- **Fail-Closed Defaults**: 잘못된 정책 키/타입(`validatePolicy`), 미지원 lockfile, 누락 인자는 종료 코드 `2`로 거부합니다. `createIngestHandler`는 `authToken` 설정 시 `crypto.timingSafeEqual` 상수시간 검증(`401`), 비-JSON `Content-Type` 거부(`415`), `maxBytes` 초과 스트림 즉시 중단(`413`)을 적용합니다.

## Explicit Boundaries (Out of Rule-Layer Scope)

- 텍스트 채점기와 행동 모니터링 규칙은 **휴리스틱 1차 신호**이며 사람의 검토와 인프라 보안을 대체하지 않습니다.
- Base64·의역 인코딩 유출, 정규식 없는 사내 기밀 전송, 허용 범위 안의 의미적 거짓 보고, 래퍼 밖 실행, 사람의 잘못된 승인, 저속 분할 유출 6대 사각지대는 규칙 계층으로 탐지 불가함을 `data/adversarial-monitor-cases.json`으로 명시 검증합니다.
- 감사 로그 전체 삭제나 HMAC 키 동시 탈취 방어는 중앙 WORM/SIEM 복제와 키 관리(KMS) 책임입니다. 자세한 위협 모델은 `docs/enterprise-architecture.md`를 참고하세요.
