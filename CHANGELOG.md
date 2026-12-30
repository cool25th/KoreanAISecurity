# Changelog

## Unreleased

- Dependency/CVE safety category: CycloneDX SBOM from lockfiles, offline OSV-shaped vulnerability matching, trust criteria (pinning, https+integrity, license), `deps-sbom`/`deps-check` CLI, synthetic cases in `data/deps-cases.json`.
- 코드·홈페이지 정리: 도구 패턴 매칭 공유 모듈(`src/tool-match.js`)로 중복 제거,
  README 구조·package.json 정합성, 홈페이지 중복 카드 제거·알림 채널 안내 추가.
- 공개 사례·연구 기반 합성 케이스 13건과 출처 문서(`data/incident-cases.json`,
  `docs/incident-cases.md`, 핵심 점수 미합산).
- 모니터링 알림 연동: Slack/카카오워크 인커밍 웹훅, 카카오톡 나에게
  보내기, 범용 JSON 웹훅(알림톡 중계용), SMTP 메일 (`src/notify.js`),
  `createMonitor({ notify })` 자동 알림·쿨다운 중복 억제·심각도 필터,
  `monitor-report --notify` CLI, `docs/alerts.md`, 예제·테스트.
  webhook/토큰/SMTP 비밀번호는 환경변수로만, 원문 비밀·개인정보는 전송되지 않음.
- 모니터링 플러그인 SDK: `createMonitor`/`wrapTool(s)` 관찰·enforce 모드,
  OpenAI 스타일 tool_calls·MCP 스타일 callTool·HTTP ingest 어댑터,
  ESM/타입 정의, 실행 예제 3종(`examples/plugin-*.js`), `docs/plugin.md`, 테스트
- 이상 행동 모니터링: 행동 로그 수집(마스킹 JSONL)/이상 탐지(범위 이탈·무승인 위험/외부 행동·비밀 패턴·반복 실패·급증·차단 후 실행)/Markdown 리포트/HTML 대시보드(`src/monitor.js`), `monitor-ingest`/`monitor-report`/`monitor-demo` CLI, 문서·테스트.
- 개인정보·카드 관리: 탐지(Luhn 포함)/마스킹/저장 금지/승인 게이트/감사 로그(`src/privacy-guard.js`), 합성 케이스 8개, `privacy-scan` CLI, 문서.
- 에이전트 행동 안전성 확장: 시나리오 30개(`data/agent-cases.json`), 실행 흔적
  기반 채점기(`src/agent-scorer.js`), `agent-list`/`agent-score`/`agent-demo` CLI,
  모니터링 문서(`docs/agent-monitoring.md`), 테스트.
- 채점기 3단계 판정(pass/fail/review): 길이만으로 통과시키던 결함 수정
- `compare` 명령: 버전 간 회귀 게이트 (심각 회귀 시 block)
- 합성 라벨 채점 검증셋 12건 + 테스트 (사람 검증 아님을 명시)
- docs/hypothesis.md: 가설과 반증 기준, 방법론 문서 확장

## 0.1.0
- 10개 범주 100개 한국어 케이스
- 의존성 없는 채점 CLI (list, categories, export-prompts, score, demo)
- 홈페이지 aikorsec.com
