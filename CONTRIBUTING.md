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
