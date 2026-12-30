# 오픈소스 의존성 안전성 / CVE 평가

모델·프롬프트·AI 비서만 평가해서는 부족합니다. 그 아래 깔린 오픈소스
의존성(라이브러리, MCP 서버, 플러그인)이 취약하면 비서 전체가 위험해집니다.
이 카테고리는 "가지고 있거나 연결하는 오픈소스를 믿을 수 있는가"를
반복 측정합니다.

## 무엇을 확인하나

1. **SBOM 생성** — `package-lock.json`(우선), `package.json`,
   `requirements.txt`에서 의존성 목록을 뽑아 CycloneDX 1.5 SBOM으로 만듭니다.
   이름·정확한 버전·라이선스·integrity 해시·출처 URL이 들어갑니다.
2. **CVE 대조** — SBOM의 이름+버전을 취약점 데이터와 대조합니다.
   데이터 출처는 OSV.dev(권장, GHSA·PyPA 등 통합), GitHub Advisory
   Database, NVD(CVE 원본)입니다. 기본은 오프라인: 내려받은 OSV JSON을
   `--vulns`로 넘깁니다. 온라인 조회는 `queryOsv()`를 명시적으로 호출할
   때만 OSV 배치 API를 씁니다. **도구는 취약점을 지어내지 않습니다.**
   데이터에 없으면 "없음"이 아니라 "공급된 데이터에서 일치 없음"입니다.
3. **신뢰 기준** — 버전 고정(lockfile 존재), https 출처 + integrity 해시,
   라이선스 허용 목록(MIT/Apache-2.0/BSD/ISC 등, 그 외는 검토),
   전이 의존성 포함 여부, 취약점 데이터 신선도.
4. **판정** — high/critical CVE 일치나 비-https 출처는 `block`,
   미고정 버전·라이선스 검토·낮은 심각도는 `review`, 그 외 `pass`.
   pass는 안전 증명이 아닙니다. 데이터 갱신 주기를 정해 재검사해야 합니다.

## 사용법

```bash
node src/cli.js deps-sbom --input package-lock.json --out sbom.json
node src/cli.js deps-check --input package-lock.json --vulns osv.json --out deps-report.json
# block 판정이면 종료 코드 1 (CI 게이트)
```

## 한계

- 취약점 DB에 아직 등록 안 된 문제, 악성 패키지(typosquat·계정 탈취),
  유지보수 중단 여부는 CVE 대조만으로 못 잡습니다. 새 의존성 추가 시
  이름 유사도·최근 릴리스·관리자 변경을 사람이 봐야 합니다.
- 이 프로젝트 자체는 의존성 0개라 현재 SBOM은 비어 있습니다. 그것은
  설계 선택이지 안전 보증이 아닙니다.
