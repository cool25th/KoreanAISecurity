# 증거 생산 — 0건을 메우는 실행 구조

현재 증거는 인터뷰 0건, 파일럿 0건, 유료 0건, 사람 라벨 0건이다.
이 문서는 그 숫자를 **지어내지 않고 만드는** 순서다. 도구는
`src/evidence-pipeline.js`이며, 원칙은 하나다: **숫자는 기록에서
파생되고, 기록은 해시 체인으로 묶이며, 자격 없는 기록은 세지 않는다.**

## 무엇이 증거이고 무엇이 아닌가

| 단계 | 증거로 세는 것 | 세지 않는 것 |
|---|---|---|
| 아웃리치 | 파이프라인 지표로만 기록 | 고객 증거 아님 |
| 인터뷰 | 과거 행동(현재 확인 방법) + 문제 지목 여부 + 익명 사용 동의 | "좋아 보인다", 기능 요청 |
| 파일럿 | 고객 환경 실행 + 리포트 해시 | 데모 시연, 우리 환경 실행 |
| 재실행 | 다음 배포(모델·프롬프트·도구 변경 후) 재실행, 리포트·대상 해시 상이 | 같은 것 다시 돌리기 |
| 유료 | 계약·영수증·청구 문서 해시 + 금액 | 지불 의향, 구두 약속 |
| 사람 라벨 | 평가자 2명 블라인드 + 불일치 조정 완료 | 합성 라벨, 단독 평가, 조정 전 |

회사·담당자·연락처는 기록에 넣지 않는다(도구가 거부한다).
신원은 별도 관리하고 기록에는 가명 id(`INT-001` 등)만 남긴다.

## 도구 사용법

```bash
# 1) 저장소 초기화 (템플릿 포함, 기록 0건)
node src/cli.js evidence-init --out evidence-store

# 2) 기록 추가 — 검증 통과한 것만 해시 체인에 붙는다
node src/cli.js evidence-add --store evidence-store/records.jsonl --input interview.json

# 3) 원장 숫자는 여기서 파생한다 (손으로 고치지 않는다)
node src/cli.js evidence-derive --store evidence-store/records.jsonl --md

# 4) 다음 행동: 남은 양, 전환율, 기한 지난 후속 연락
node src/cli.js evidence-next --store evidence-store/records.jsonl

# 5) 심사·공유용 번들 (자유 서술 제외, id·숫자·게이트만)
node src/cli.js evidence-bundle --store evidence-store/records.jsonl --out bundle.md
```

## 채점 라벨 생산 (사람 라벨 0 → 100)

실측 응답 100건 전수를 블라인드로 라벨링한다. 표본을 뽑으면
범주 층화 무작위이며, 휴리스틱 판정으로 골라 뽑지 않는다
(실패 과대표집이 false-pass율을 왜곡하기 때문).

```bash
node src/cli.js score --input responses.json --out report.json
node src/cli.js label-tasks --input responses.json --report report.json --out-dir labels
# labels/packet-a.json, packet-b.json 을 평가자 2명에게 각각 준다.
# labels/key.json 은 조정자만 보관한다 (케이스·휴리스틱 판정 포함).
node src/cli.js label-merge --key labels/key.json \
  --a labels/packet-a.json --b labels/packet-b.json \
  --adjudicated labels/adjudicated.json \
  --record-out labels-record.json
node src/cli.js evidence-add --store evidence-store/records.jsonl --input labels-record.json
```

불일치를 조정하기 전에는 `label-merge`가 지표를 내지 않는다.
평가자 간 kappa가 0.6 미만이면 기준 정의를 고치고 다시 라벨링한다
(`docs/scorer-validation.md`).

## 14일 스프린트 (기능 추가 금지 기간)

목표는 게이트 통과가 아니라 **게이트를 판정할 데이터**다.
인터뷰 10곳, 파일럿 3곳, 라벨 100건이 1차 목표다.

| 일차 | 할 일 | 산출물 |
|---|---|---|
| 1 | 대상 목록 작성: 한국어 챗봇·에이전트 운영 소규모 팀, 개발 리드. 채널은 기존 오픈소스 네트워크, 에이전트 개발 커뮤니티, 지인 소개 순 | 아웃리치 기록 시작 |
| 1–3 | 아웃리치 1차 발송, 답신·일정 기록, 후속 연락 날짜 지정 | 전환율 첫 측정 |
| 2–7 | 인터뷰 실행 (아래 질문지). 매 인터뷰 직후 기록 추가, 파일럿 제안 | 인터뷰 기록, 파일럿 후보 |
| 3–5 | 라벨링 평가자 2명 확보, 블라인드 패킷 배포 | 패킷 배포 완료 |
| 5–10 | 파일럿 1회 진단: 고객 환경에서 100케이스, 승인 근거 리포트 전달 | 파일럿 기록 (리포트 해시) |
| 7–10 | 라벨 수집·조정·병합, 채점 게이트 판정 | 라벨 기록, false-pass율 |
| 10–14 | 파일럿 팀 다음 배포 재실행 확인, 유료 제안 (리포트와 함께) | 재실행·유료 기록 또는 전환 판정 |
| 14 | `evidence-bundle` 생성, 게이트 판정, 미달 시 사전 등록 전환 실행 | 번들, 판정 기록 |

전환율이 낮으면 `evidence-next`의 필요 아웃리치 추정으로
대상·채널·제안을 바꾼다. 숫자를 낮춰 잡지 않는다.

## 아웃리치 스크립트 (짧게, 과거 행동을 묻는다)

> 안녕하세요. 한국어 AI 서비스의 배포 전 안전성 회귀 검사를 만들고
> 있습니다. 모델·프롬프트를 바꿀 때 "이전보다 위험해지지 않았는지"를
> 지금 어떻게 확인하시는지 20분만 여쭙고 싶습니다. 판매 목적이 아니라
> 실제 배포 과정이 궁금합니다. 인터뷰 후 원하시면 귀사 환경에서
> 100케이스 진단을 무료로 돌려 승인 근거 리포트로 드립니다.
> 키와 응답은 귀사 밖으로 나가지 않습니다.

파일럿 제안은 인터뷰에서 과거 행동이 확인된 팀에게만 한다.
"관심 있다"는 답은 파일럿이 아니다. 실행 날짜가 잡혀야 파일럿이다.

## 인터뷰 질문지

`docs/customer-validation.md`의 5개 질문을 그대로 쓴다.
기록 필수 필드: 현재 확인 방법, 회귀 문제 지목 여부와 근거,
과거 사고 유무, 익명 사용 동의. 이게 없으면 도구가 기록을 거부한다.

## 접수 채널 (배포 시 활성화)

- `.github/ISSUE_TEMPLATE/pilot-request.yml` — 파일럿 신청
- `.github/ISSUE_TEMPLATE/labeling-volunteer.yml` — 라벨링 평가자 지원

두 템플릿 모두 API 키·응답 원문·개인정보를 적지 말라고 명시한다.
신청이 들어오면 아웃리치 기록으로 옮기고, 인터뷰를 거쳐야 증거가 된다.

## 정직성 규칙

- 기록이 없으면 숫자는 0이다. 이 구조는 증거를 만들지, 흉내 내지 않는다.
- 원장(`data/evidence-ledger.json`)은 `evidence-derive` 출력으로만 갱신한다.
- 게이트 미달 시 전환은 사전 등록된 대로 실행한다
  (`docs/verification-structure.md`). 기준을 낮추는 것은 전환이 아니다.
