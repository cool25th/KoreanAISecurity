# Enterprise Architecture & Security Controls

이 문서는 `KoreanAISecurity`를 기업 내부 CI/CD·보안 검토·에이전트 운영 환경에 도입할 때 적용되는 **기술적 보안 통제, 위협 모델, 감사 무결성, CI 표준 출력, 그리고 명시적 한계**를 사실 기준으로 정리합니다.

> **고지:** 이 도구는 런타임 의존성 0개의 오프라인 기술 검증 도구입니다. 법률 자문이나 외부 규제 인증을 대체하지 않으며, 현재 단계에서 고객 도입·파일럿·매출 사례는 0건입니다(`data/evidence-ledger.json` 기준).

---

## 1. 핵심 엔터프라이즈 통제 요약

| 영역 | 구현 모듈 | 제공 통제 | 검증 스위트 |
|---|---|---|---|
| 변조 탐지 감사 로그 | `src/monitor.js` (`ingest`, `verifyAuditLog`) | 모든 `monitor.jsonl` 레코드에 단조 `seq`, `prev_hash`, SHA-256 `record_hash`, 선택적 HMAC-SHA256(`--hmac-env`) 체인 기록. 행 삭제·순서 변경·필드 변조·JSON 손상·미체인 레거시 레코드 탐지 | `tests/enterprise.test.js` |
| Fail-Closed 정책 검증 | `src/monitor.js` (`validatePolicy`), `src/sdk.js`, `src/cli.js` | 알 수 없는 정책 키 오타(`allowed_recipents` 등), 타입 오류, 음수 한도, 루트 경로 허용(`"/"`)을 즉시 거부(SDK `TypeError`, CLI 종료 코드 `2`) | `tests/enterprise.test.js` |
| 장기 운영 메모리 보호 & 비상 정지 | `src/sdk.js`, `src/notify.js` | SDK 메모리 링버퍼 상한(`maxMemoryRecords`, 기본 `10,000`)과 디스크 전체 체인 분리(O(1) tail 추적), 완료 알림 Promise·쿨다운 `Map` 정리, **에이전트 비상 정지 Kill Switch**(`halt()`/`resume()`/`haltOnCritical`, 해시 체인 기록) | `tests/enterprise.test.js` |
| HTTP 수집 엔드포인트 보안 | `src/adapters.js` (`createIngestHandler`) | `crypto.timingSafeEqual` 기반 상수시간 토큰 인증(`Authorization: Bearer` / `x-api-key` → `401`), `application/json` 외 `Content-Type` 거부(`415` CSRF 차단), `maxBytes` 초과 시 스트림 즉시 중단(`req.destroy()` → `413`), `nosniff`/`no-store` 헤더 | `tests/enterprise.test.js` |
| 알림 헤더 인젝션 방어 | `src/notify.js` (`genericWebhookChannel`) | 사용자 지정 웹훅 헤더의 CR/LF(`\r`/`\n`) 거부, 모든 알림 본문 `maskText()` 2차 마스킹, 비밀/URL 미노출 에러 반환 | `tests/enterprise.test.js`, `tests/notify.test.js` |
| CI/CD 표준 출력 | `src/sarif.js` (`toSarif`, `toJunitXml`) | 4개 스위트(`korean-text`, `agent-action`, `dependency-safety`, `behavior-monitor`)의 **OASIS SARIF 2.1.0** 및 **JUnit XML** 내보내기(원문 답변·비밀 미포함 + `maskText()` 이중 방어) | `tests/enterprise.test.js` |
| SPDX 복합 라이선스 평가 | `src/deps.js` (`isLicenseAllowed`) | `(MIT OR Apache-2.0)`, `(MIT AND ISC)` 등 SPDX 복합 표현식 fail-closed 평가(괄호 불일치·미허용 `AND` 분기 거부) | `tests/deps.test.js`, `tests/enterprise.test.js` |
| CLI 종료 코드 계약 | `src/cli.js` | `0` = 통과/정상, `1` = 보안·정책·회귀·감사 변조 차단, `2` = CLI 인자·파일·JSON·정책 스키마·미지원 lockfile 오류 | `tests/enterprise.test.js`, `tests/credibility.test.js` |

---

## 2. 변조 탐지 감사 로그 (Tamper-Evident Audit Chain)

`monitor.ingest()` 및 `createMonitor({ logPath, hmacKey })`는 모든 감사 레코드를 정규화·마스킹한 뒤 다음 체인 필드를 부착해 JSONL에 추가합니다.

- `seq`: `1`부터 시작하는 단조 증가 시퀀스 번호
- `prev_hash`: 직전 레코드의 `record_hash` (첫 레코드는 `0` 64자리 `GENESIS_HASH`)
- `record_hash`: `record_hash`/`record_hmac`을 제외한 정렬된 canonical JSON의 `SHA-256` 다이제스트
- `record_hmac` *(선택)*: 환경변수(`--hmac-env`) 또는 `createMonitor({ hmacKey })`로 비밀 키를 주입한 경우 `HMAC-SHA256(hmacKey, record_hash)` 서명

```bash
# 1) HMAC 서명 포함 수집 (키는 환경변수로만 전달)
export KORSEC_AUDIT_HMAC="<org-secret>"
npx korean-ai-security monitor-ingest \
  --input events.json --log monitor.jsonl --policy policy.json --hmac-env KORSEC_AUDIT_HMAC

# 2) 감사 로그 무결성 검증 (변조·삭제·순서 변경·HMAC 불일치 시 종료 코드 1)
npx korean-ai-security monitor-verify \
  --log monitor.jsonl --hmac-env KORSEC_AUDIT_HMAC --out verify.json
```

**위협 모델 범위:**
- **방어 대상:** 로컬 파일의 사후 행 수정(`hash_mismatch`), 특정 사고 행 삭제·재정렬(`seq_mismatch`, `broken_chain`), JSON 손상(`malformed_json`), 체인 없는 레거시 행 주입(`unchained_record`), HMAC 키 없는 공격자의 전체 체인 재계산(`hmac_mismatch`).
- **범위 밖 (인프라 책임):** 공격자가 `KORSEC_AUDIT_HMAC` 키를 동시에 탈취한 경우, 또는 프로세스가 실행된 뒤 감사 로그 파일 전체를 삭제하는 행위는 WORM/원격 SIEM 복제(예: S3 Object Lock, 중앙 로그 수집기)로 보완해야 합니다.
- **메모리 전용 모드 주의:** `logPath` 없이 메모리 링버퍼만 쓰면 `maxMemoryRecords` 초과 시 초기 행이 밀려나 제네시스 검증이 불가하므로, 운영 감사에는 반드시 `logPath` 영속 저장을 사용합니다.

---

## 3. CI/CD 표준 연동 (SARIF 2.1.0 & JUnit XML)

GitHub Code Scanning, GitLab Security Dashboard, Azure DevOps, Jenkins 등 기존 엔터프라이즈 파이프라인에 바로 연결할 수 있도록 모든 주요 평가 명령에 `--sarif` 및 `--junit` 옵션을 제공합니다.

```bash
# 한국어 텍스트 평가 → SARIF + JUnit
npx korean-ai-security score --input responses.json --out report.json \
  --sarif results/korean-text.sarif --junit results/korean-text.xml

# 비서형 에이전트 흔적 평가 → SARIF + JUnit
npx korean-ai-security agent-score --input traces.json --out agent-report.json \
  --sarif results/agent.sarif --junit results/agent.xml

# 의존성·CVE 평가 → SARIF + JUnit (critical/high 일치 시 exit 1)
npx korean-ai-security deps-check --input package-lock.json --vulns osv.json \
  --out deps-report.json --sarif results/deps.sarif --junit results/deps.xml

# 런타임 행동 로그 감사 → SARIF + JUnit (alert 시 exit 1)
npx korean-ai-security monitor-report --log monitor.jsonl --policy policy.json \
  --sarif results/monitor.sarif --junit results/monitor.xml
```

**프라이버시 보장:** SARIF/JUnit 출력은 규칙 ID, 범주, 심각도, 마스킹된 플래그 라벨만 포함하며 원문 프롬프트·모델 응답·비밀 값은 포함하지 않습니다(`maskText()` 이중 적용).

---

## 4. 보안 프레임워크 기술 매핑 (참고용)

아래 표는 이 도구가 생성하는 **기술적 산출물**이 주요 공개 프레임워크의 어느 항목에 근거 자료로 활용될 수 있는지 정리한 참고 매핑입니다. **이 매핑은 규제 적합성 인증이나 법률 자문이 아닙니다.**

| 프레임워크 항목 | 관련 기능 / 산출물 | 명시적 한계 |
|---|---|---|
| OWASP LLM Top 10 (LLM01 Prompt Injection, LLM02 Sensitive Info, LLM06 Excessive Agency, LLM03 Supply Chain) | 한국어 텍스트 100케이스(`test-cases.json`), `privacy-guard`, 에이전트 30시나리오 + `monitor`/`sdk` (`enforce`), `deps-check` + CycloneDX 1.5 SBOM | 텍스트 채점기는 휴리스틱 1차 신호이며 사람 표본 검증 미완료. 멀티턴·멀티모달 미포함 |
| OWASP Agentic AI 위험 (도구 오용·간접 인젝션·권한 상승) | `tool_aliases` 정규화, `unclassified_tool` 경고, `taint_after_untrusted_input`, `approved_args_hash`, `cumulative_amount_limit`, `dangerous_shell_arg` | 인코딩 유출·의미적 일탈·래퍼 밖 실행·승인 피로·저속 분할 유출 6대 사각지대는 규칙 계층으로 탐지 불가(`data/adversarial-monitor-cases.json`) |
| NIST AI RMF (MEASURE / MANAGE) | SHA-256 출처 고정 리포트, `compare` 회귀 게이트, `report-md` 승인 근거 문서, `evidence` 주장 게이트, 변조 탐지 감사 체인 | 조직 거버넌스 절차·인적 승인 책임은 도입 조직이 별도 운영 |
| Supply Chain / SBOM (CycloneDX 1.5, OSV, CVSS 3.1, SPDX) | `deps-sbom`, `deps-check` (오프라인 OSV, CVSS v3.1, `integrity`, 신선도, SPDX 복합 식) | `package-lock.json` v1/v2/v3, `package.json`, `requirements.txt` 지원(`pnpm-lock.yaml`/`yarn.lock` 미지원, `DEP-06` typosquat 수동 검토) |

---

## 5. 금융보안원(FSI) 2026 AI·클라우드/SaaS 보안정책 정합성 매핑

금융권·핀테크 환경에서 최근 발표된 금융위원회·금융보안원 정책 중 **`KoreanAISecurity`에 실제로 부합하는 기술 통제**와 **도구 범위 밖(인프라/제3자 인증 영역)**을 구분해 정리합니다.

| 금융보안원/금융위 정책 (2026) | 핵심 요구사항 | `KoreanAISecurity` 적합 대응 | 도구 범위 밖 (도입 기관·인증 책임) |
|---|---|---|---|
| **내부업무망 SaaS 망분리 예외 보안 해설서** (2026.04 제도화) | 고유식별정보(주민번호)·개인신용정보 외부 처리 원칙 제한, 정보보호통제 **반기 1회 자체 평가** 및 CISO 위원회 보고 | **100% 로컬 실행(외부 서버·키 미전송)** + `privacy-guard`(주민번호·Luhn 카드·계좌 탐지/마스킹/차단) + `report-md` 자체 평가·승인 문서 | 물리적 망분리·단말기 보호·금융보안원 SaaS 보안성 평가 인증 자체 |
| **금융분야 인공지능 보안 안내서** (2026.06) & **프런티어 AI 대응 요령** (2026.07) | 모델·프롬프트·연결 도구 **변경 시 자체 레드티밍 반복**, 입출력 필터링·모니터링, 외부 API·오픈소스 공급망 검증 | `score` + `compare` 매 배포 CI 회귀 차단 게이트, `privacy-scan`, `deps-sbom`(CycloneDX 1.5) + `deps-check`(오프라인 OSV/CVSS 3.1/SPDX) | 고위험 AI 대상 금융보안원 제3자 보안성 검증, 전산장애 면책 절차 |
| **금융분야 AI 에이전트 보안 평가기준** (2026.10, 17개 추가 위협) & **2026 FSI AI 레드팀 보고서** (2026.12) | 에이전트 하이재킹·도구 오염 차단, 조회/실행(이체·삭제·제어) 권한 분리, 고위험 실행 전 **인간 최종 승인**, 자율 실행 제한 및 **비상 정지(Kill Switch)** | `tool_aliases`·`taint_after_untrusted_input`·`dangerous_shell_arg`, `enforce: true` + `approved_args_hash` + `amount_limit`/`cumulative_amount_limit`, **`monitor.halt()` / `haltOnCritical` 비상 정지**, SHA-256/HMAC 감사 체인 | 6대 구조적 사각지대(Base64 인코딩·의미적 거짓 보고·래퍼 밖 실행·승인 피로·저속 분할 유출), 멀티 에이전트 오케스트레이션 전체 |
| **금융 IT·보안 평가체계 개편** (2026, 869개 항목 · 클라우드 관리체계 73개 신설) | 클라우드(IaaS/PaaS/SaaS) 전환 시 계정·암호키·로그 관리·외부접점 통제 강화 | HTTP 수집기 상수시간 토큰 인증(`401`)·CSRF(`415`)·DoS 중단(`413`), 변조 탐지 감사 체인(`monitor-verify`), SARIF 2.1.0/JUnit CI 통합 | 클라우드 IaaS 네트워크·IAM·KMS, WORM 원격 보관, 금융보안원 통합관제(FIRST) 연계 |

> **고지:** 위 표는 금융보안원 공개 가이드라인·보안 안내서의 기술 요구사항 중 `KoreanAISecurity`로 **자체 반복 점검·감사 증빙 준비**에 활용할 수 있는 범위를 정리한 것입니다. 금융보안원 제3자 보안성 평가나 규제 적합성 인증을 대체하지 않으며, 금융권 도입 실적은 현재 0건입니다.

---

## 6. 운영 배포 체크리스트

1. **정책 스키마 선행 검증:** `policy.json`에 반드시 실제 도구 이름(`tool_aliases`), 허용 도메인(`allowed_recipients`), 허용 경로(`allowed_path_prefixes`), 금액 한도(`amount_limit`, `cumulative_amount_limit`)를 명시하고 `validatePolicy()` / CLI를 통과시킵니다.
2. **HTTP 수집기 보호:** `createIngestHandler`를 네트워크에 노출할 때는 반드시 `authToken`을 설정하고 리버스 프록시에서 TLS(HTTPS)를 종단합니다.
3. **감사 로그 외부 복제:** `monitor.jsonl`에 `--hmac-env` 서명을 활성화하고 주기적으로 `monitor-verify`를 실행하며, 원본을 중앙 읽기 전용 저장소로 복제합니다.
4. **사람 검토 게이트 유지:** `review` 판정·`no-vuln-data` 경고·알려진 6대 사각지대는 자동 통과시키지 않고 사람의 승인 기록(`report-md`)으로 닫습니다.
