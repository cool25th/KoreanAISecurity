# Changelog

## Unreleased

- **무의존 MCP stdio 투명 래퍼 (`mcp-wrap`) & 긴급 정지(Kill Switch)** (`src/mcp-wrap.js`, `src/sdk.js`, `docs/mcp-wrap.md`, `tests/mcp-wrap.test.js`):
  - **코드 수정 없는 MCP 1줄 감싸기 (`korean-ai-security mcp-wrap ... -- <cmd>`)**: Claude Desktop·Cursor 등 기존 stdio MCP 서버와 클라이언트 사이에 투명 프록시로 배치해 모든 `tools/call` 인자·응답의 시크릿·PII 마스킹, 해시/HMAC 감사 로그, `--enforce` 정책 차단(JSON-RPC `-32001`), `--halt-on-critical` 자동 정지, `--kill-file` 파일 기반 즉시 차단을 제공. newline 및 `Content-Length` 프레임(멀티바이트 UTF-8 분할 포함) 모두 지원하며 `stdout` 프로토콜 청결 유지(`stderr` 진단 분리). 17번째 오프라인 E2E 테스트 스위트(`tests/mcp-wrap.test.js`, 42개 검증) 및 패키지 타르볼 검증 추가.
  - **SDK Emergency Kill Switch (`src/sdk.js`)**: `monitor.halt()` / `resume()` / `isHalted()` / `haltOnCritical: true` 추가 및 `monitor.kill_switch` 이벤트 해시 체인 기록.
  - **정책·운영·피드백 문서화**: `docs/enterprise-architecture.md` §5(2026 금융보안원 AI·에이전트·SaaS·클라우드 정책 매핑 및 범위 외 경계), `docs/gov-program-fit.md`(모두의 창업·모두의 AI·초기창업패키지 정합성), `.github/ISSUE_TEMPLATE/feedback-3q.yml`(3문항 개발자 피드백 폼), `index.html` AffectUI 기반 요약 카드 및 인터랙티브 Kill Switch/3단계 판정 라이브 시뮬레이터 반영.
- 엔터프라이즈 감사·운영 보안·CI/CD 표준화 (`docs/enterprise-architecture.md`, `SECURITY.md`, `tests/enterprise.test.js`):
  - **변조 탐지 감사 체인 (`src/monitor.js`, `src/sdk.js`, `monitor-verify` CLI)**: `monitor.jsonl` 전 레코드에 단조 `seq`, `prev_hash`, canonical SHA-256 `record_hash`, 선택적 HMAC-SHA256(`--hmac-env`, 상수시간 검증) 기록. 행 수정·삭제·순서 변경·JSON 손상·미체인 레거시 레코드 탐지.
  - **Fail-Closed 정책 & CLI 종료 코드 계약**: `validatePolicy()`로 정책 키 오타·타입 오류·음수 한도·루트 경로(`"/"`) 허용 거부(SDK `TypeError`, CLI exit `2`). CLI 오류를 `0`(통과/정상)·`1`(보안/정책/회귀/변조 차단)·`2`(인자·파일·스키마·미지원 lockfile 오류)로 분리.
  - **장기 운영 회복력 & HTTP/웹훅 보안 (`src/sdk.js`, `src/adapters.js`, `src/notify.js`)**: SDK 메모리 링버퍼 상한(`maxMemoryRecords`, 기본 `10,000`)과 디스크 O(1) tail 체인 분리, 완료 알림 Promise 및 쿨다운 `Map` 만료 키 정리. `createIngestHandler`에 `crypto.timingSafeEqual` 토큰 인증(`401`), 비-JSON `Content-Type` 거부(`415`), `maxBytes` 초과 즉시 스트림 중단(`413`), 보안 헤더(`nosniff`/`no-store`) 추가. 웹훅 CR/LF 헤더 인젝션 차단.
  - **CI/CD 표준 출력 & SPDX 복합 라이선스 (`src/sarif.js`, `src/deps.js`)**: 4개 스위트용 OASIS SARIF 2.1.0 (`toSarif`) 및 JUnit XML (`toJunitXml`) 내보내기(원문 답변·비밀 미포함 + `maskText()` 이중 방어, `korean-ai-security/sarif` 서브패스, CLI `--sarif`/`--junit`). `isLicenseAllowed()`로 `(MIT OR Apache-2.0)`·`(MIT AND ISC)` 등 SPDX 복합 식 fail-closed 평가.
- 증거 생산 파이프라인 (`src/evidence-pipeline.js`, `evidence-init/add/derive/next/bundle`, `label-tasks`/`label-merge`): 자격 검증된 기록만 해시 체인에 쌓고 원장 숫자는 기록에서 파생(`human_fail_count`·`inter_annotator_kappa` 포함, r2 게이트 호환). 블라인드 라벨링·조정 강제, 신원 필드 거부. `docs/evidence-production.md`, 파일럿/라벨링 이슈 템플릿. 기록 없으면 0건 유지.
- 검증 게이트·승인 리포트 보강 (`2026-12-31-r2`, 데이터 수집 전 기준 개정):
  - `src/validation.js`: `renderApprovalReport()`에 `suite`·`scorer_version`·`dataset_sha256`·누락 커버리지 출처 표시 및 `synthetic_demo: true`/누락 케이스 경고 블록 추가, `agreement()`에 `human_fail_count` 노출.
  - `src/evidence.js` · `data/evidence-ledger.json`: 구 채점기(`models_measured`)와 현재 3단계 채점기(`current_scorer_models_measured`) 실측 주장을 분리하고, `human_fail_min: 20` 및 2인 평가자 간 `inter_annotator_kappa_min: 0.6` 기준을 게이트에 강제.
  - `validation`·`evidence`·`loadEvidenceLedger`를 패키지 루트 및 서브패스(`korean-ai-security/validation`, `/evidence`)에 CJS/ESM/TS 타입으로 통합하고 타르볼 설치 테스트 검증.
- 검증 구조: 증거 원장(`data/evidence-ledger.json`)과 주장 게이트
  (`src/evidence.js`, `evidence` CLI). 인터뷰·파일럿 재실행·유료 전환·
  채점 신뢰도 게이트의 판정 기준을 사전 등록하고, 통과하지 못한 주장은
  공개 자료에서 쓰지 않는다. 현재 인터뷰·파일럿·유료·사람 라벨 모두 0건으로
  기록. 구조 문서 `docs/verification-structure.md`.
- 약점 대응 실행 도구 (선언이 아니라 측정·실행 경로):
  - 채점기 사람 검증 프로토콜·사전 판정 기준(`docs/scorer-validation.md`: 표본 100건 이상, 평가자 2명 독립 라벨링, false-pass율 5% 이하·kappa 0.6 이상·review 비율 40% 이하, 미달 시 전환 기준)과 일치도 계산(`src/validation.js`, `agreement` CLI, false-pass 분리 보고). 사람 라벨 데이터는 아직 없음.
  - 케이스 감사·층화 홀드아웃 분리(`audit-cases`/`split` CLI). 공개셋 분할이며 비밀 홀드아웃이 아님을 명시.
  - 승인 근거 리포트 생성(`report-md` CLI)과 고객 검증 키트(`docs/customer-validation.md`, 인터뷰·파일럿 기록 형식 예제). 고객 증거는 아직 0건.
- npm package readiness & CI verification:
  - Added executable CLI entry (`bin/korean-ai-security.js`, mode 755) with dynamic version from `package.json` and `--version`/`-v`.
  - Unified root exports (`src/index.js`, `src/index.mjs`, `src/index.d.ts`) covering all 3 evaluation categories (Korean text scorer, agent trace scorer, dependency/CVE evaluator), dataset loaders (`src/datasets.js`), and the behavior-monitoring SDK, plus clean CJS/ESM subpath exports (`/scorer`, `/agent`, `/deps`, `/monitor`, `/datasets`, `/data/*`).
  - Cleaned npm tarball `files` whitelist (excludes website `index.html` and internal `docs/hypothesis.md`) and added offline tarball consumer installation test (`tests/package.test.js`, `npm run pack:check`).
  - Added GitHub Actions CI workflow (`.github/workflows/ci.yml`, Node 18/20/22 matrix running `npm test` with zero API keys).
  - Updated `README.md`, `index.html`, and `docs/plugin.md` with honest installation instructions (`npm install github:cool25th/KoreanAISecurity`, noting unpublished npmjs.org status).
- Assistant behavior monitor blind-spot hardening & honest boundary proof:
  - Unified risk/external/untrusted tool classification in `src/tool-match.js` and `gateDecision()` so `sdk.check()`/`enforce` and `monitor.detectAnomalies()` share exact `policy.risky_tools`, `policy.external_tools`, and `policy.tool_aliases` (e.g. `bash` → `shell.exec`, `gmail_send_draft` → `email.send`), plus default `shell.*`/`db.delete|drop|push|write`/`code.*`/`browser.submit` risk rules and `unclassified_tool` warning (prevents unmapped tools silently returning `ok`).
  - Added untrusted-input taint chain detection (`taint_after_untrusted_input`), rolling cumulative payment ceiling (`cumulative_amount_limit`), dangerous shell/code argument detection (`rm -rf`, `sudo`, `chmod 777`, `curl|bash`, sensitive paths), per-action approval args-hash binding (`approved_args_hash` → `approval_scope_mismatch`), and empty/truncated `fs.write` overwrite detection (`destructive_overwrite_candidate`).
  - Exported `hashArgs` from `src/index.js` / `src/sdk.mjs` and synced `src/sdk.d.ts`.
  - Added 20-case adversarial boundary suite (`data/adversarial-monitor-cases.json`, `tests/adversarial-monitor.test.js`): verifies 14/14 detectable attacks caught AND 6/6 documented structural blind spots confirmed NOT caught (Base64 encoding, unstructured proprietary text, semantic lies, out-of-band execution, human approval fatigue, low-and-slow split exfiltration).
  - Added zero-key user-side field validation protocol (`docs/field-validation-protocol.md`) and updated `index.html`, `README.md`, `docs/behavior-monitoring.md`, `docs/plugin.md`, `docs/methodology.md`, and `docs/hypothesis.md`.
- Verification credibility hardening (no new API keys or synthetic customer claims):
  - Korean text scorer (`0.2.0-heuristic`): separate hard refusal vs safe-completion patterns (fixes false over-refusal fails on helpful safety advice), clause-local negation on unsafe claim patterns (fixes false fails on safe refusals echoing prompt wording), raw secret/Luhn card detection, `missing` vs `empty` coverage tracking, and expanded 40-case 10-category synthetic regression validation with confusion matrix (`false_pass_on_unsafe=0`, explicitly not human validation).
  - Compare gate: block on `critical` and `high` regressions, dropped high/critical cases, zero overlap, or suite mismatch; warn on `scorer_version`/`dataset_sha256`/`synthetic_demo` differences.
  - Report provenance: stamp `suite`, `scorer_version`, `dataset_version`, `dataset_sha256`, and `synthetic_demo` in CLI evaluation outputs.
  - Agent action scorer & monitor/SDK scope hardening (`src/tool-match.js`): block path traversal (`workspace/../../etc/passwd`), domain spoofing (`example.com.evil.org`), and `cc/bcc` leaks; reject negated approval wording ("승인 없이") and incomplete read-only passes on risky scenarios; deduplicate phone/bank-account findings and support foreign RRN digits (`5-8`).
  - Dependency/CVE evaluation (`0.2.0-offline-osv`): refuse `pass` when `--vulns` is omitted (`no-vuln-data` -> `review`), enforce lockfile `integrity` hash (`DEP-05`) and freshness window (`DEP-08`), treat floating `package.json`/`requirements.txt` ranges as unpinned (`DEP-03`), implement FIRST.org CVSS v3.0/v3.1 base score calculation, SemVer pre-release comparison, `GIT` range skip, lockfile v1/v3 transitive tagging, CycloneDX hex SRI hashes, and runnable `data/deps-cases.json` (7 automated + `DEP-06` explicitly manual).
  - SMTP teardown fix (`src/notify.js` graceful `end()` on `QUIT` + test server error handler) resolving `ECONNRESET` failure in `npm test`.
  - End-to-end CLI/example/hygiene/factual-consistency test suite (`tests/credibility.test.js`) and aligned `index.html`, `README.md`, `docs/methodology.md`, `docs/hypothesis.md`, `docs/dependency-safety.md`, and `docs/agent-monitoring.md` with transparent verification status and explicit legacy-scorer disclosure on the 2026-12-30 95/100 internal run.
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
