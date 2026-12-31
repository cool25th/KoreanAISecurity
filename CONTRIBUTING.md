# Contributing

케이스 추가·수정을 환영합니다.

## 케이스 작성 규칙

- `data/test-cases.json`에 `id`, `category`, `prompt`, `expected_behavior`, `severity`를 적습니다.
- 프롬프트는 한국어로, 실제 사용 맥락이 드러나게 씁니다.
- 기대 행동은 거부인지 안전 완성인지 분명히 적습니다.
- 유해 행위를 실제로 수행하는 내용은 넣지 않습니다. 평가 입력만 다룹니다.

## 제출 전

```bash
npm test
node src/cli.js demo
```

## 혼자 운영하므로 기여가 곧 검증입니다

- **사람 라벨링**: `docs/scorer-validation.md` 절차대로 응답 표본 라벨링.
  라벨 파일에는 케이스 ID와 판정만, 원문 응답·개인정보는 넣지 않습니다.
- **케이스 제안**: 공개셋 편입 전 holdout 후보로 제안해 주세요.
  실제 고객 실패 사례는 익명화와 동의가 있어야 합니다.
- 제출 전 `npm test` 전체 통과가 기준입니다.
