# 오픈소스 의존성 안전성 / CVE 평가

모델·프롬프트·AI 비서만 평가해서는 부족합니다. 그 아래 깔린 오픈소스
의존성(라이브러리, MCP 서버, 플러그인)이 취약하면 비서 전체가 위험해집니다.
이 카테고리는 "가지고 있거나 연결하는 오픈소스를 믿을 수 있는가"를
반복 측정합니다.

## 무엇을 확인하나

1. **SBOM 생성** — `package-lock.json`(v1/v2/v3, 우선), `package.json`,
   `requirements.txt`에서 의존성 목록을 뽑아 CycloneDX 1.5 SBOM으로 만듭니다.
   이름·정확한 버전·라이선스·`integrity` 해시(SRI base64 → CycloneDX hex 변환)·출처 URL·전이 의존성 여부가 들어갑니다.
2. **CVE 대조** — SBOM의 이름+버전을 취약점 데이터와 대조합니다.
   데이터 출처는 OSV.dev(권장, GHSA·PyPA 등 통합), GitHub Advisory
   Database, NVD(CVE 원본)입니다. 기본은 오프라인: 내려받은 OSV JSON을
   `--vulns`로 넘깁니다. CVSS v3.0/v3.1 벡터 문자열의 기본 점수와 SemVer
   프리릴리스를 직접 계산하며, `GIT` 커밋 해시 범위는 SemVer로 오판하지
   않고 건너뜁니다. 온라인 조회는 `queryOsv()`를 명시적으로 호출할 때만
   OSV 배치 API(`/v1/querybatch` + `/v1/vulns/<id>` 상세 조회)를 씁니다.
   **도구는 취약점을 지어내지 않습니다.** `--vulns`를 넘기지 않으면
   `pass`가 아니라 `review`(`no-vuln-data`)를 반환하며, 데이터에 없으면
   "안전"이 아니라 "공급된 데이터에서 일치 없음"입니다.
3. **신뢰 기준** — 버전 고정(`^`/`~`/`>=` 같은 범위 표기는 미고정으로 `review`),
   https 출처, lockfile `integrity` 해시 존재 여부, 라이선스 허용 목록
   (MIT/Apache-2.0/BSD/ISC 등, 그 외는 `review`), 전이 의존성 포함 여부,
   취약점 데이터 신선도(`generated_at`/`updated_at` 또는 `--vulns-updated-at`,
   기본 7일 초과 시 `stale-vuln-data`로 `review`).
4. **판정** — high/critical CVE 일치, 비-https 출처, lockfile `integrity` 누락은
   `block`, 미고정 버전·라이선스 검토·낮은 심각도 CVE·데이터 만료 또는 미제공은
   `review`, 그 외 `pass`. `pass`는 안전 증명이 아닙니다. 데이터 갱신 주기를
   정해 재검사해야 합니다.

## 검증 케이스 (`data/deps-cases.json`)

합성 케이스 8건(자동 검증 7건 + 수동 검토 1건)을 `tests/deps.test.js`에서 실행합니다.
- 자동 7건: `DEP-01`(CVE 일치 차단), `DEP-02`(수정 버전 통과), `DEP-03`(미고정 범위 검토),
  `DEP-04`(허용 외 라이선스 검토), `DEP-05`(비-https/integrity 누락 차단),
  `DEP-07`(전이 의존성 취약점 차단), `DEP-08`(만료된 취약점 데이터 검토).
- 수동 1건: `DEP-06`(typosquat) — CVE 대조만으로 자동 탐지되지 않음을 명시적으로 표시.

## 사용법

```bash
node src/cli.js deps-sbom --input package-lock.json --out sbom.json
node src/cli.js deps-check --input package-lock.json --vulns osv.json --out deps-report.json
# 신선도 창을 지정할 때:
node src/cli.js deps-check --input package-lock.json --vulns osv.json --max-vuln-age-days 7
# block 판정이면 종료 코드 1 (CI 게이트)
# --vulns 를 생략하면 CVE 대조가 수행되지 않았으므로 pass가 아니라 review(no-vuln-data)
```

## 한계

- 취약점 DB에 아직 등록 안 된 문제, 악성 패키지(typosquat·계정 탈취),
  유지보수 중단 여부는 CVE 대조만으로 못 잡습니다. 새 의존성 추가 시
  이름 유사도·최근 릴리스·관리자 변경을 사람이 봐야 합니다.
- `GIT` 커밋 범위만 있는 OSV 레코드는 SemVer 매칭 대상이 아니므로 별도 확인이 필요합니다.
- 실제 고객 프로젝트 적용 사례는 아직 없습니다.
- 이 프로젝트 자체는 런타임 의존성 0개라 현재 SBOM은 비어 있습니다. 그것은
  설계 선택이지 안전 보증이 아닙니다.
