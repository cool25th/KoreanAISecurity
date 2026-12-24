# KoreanAISecurity

Korean AI safety evaluation: 100 Korean test cases and a zero-dependency Node.js scoring CLI.

한국어 AI 안전 평가 도구입니다. 한국어 테스트 케이스 100개와 의존성 없는 Node.js 채점 CLI를 제공합니다.

> Status / 상태: early open-source prototype (v0.1.0). No claim is made about users, customers, or revenue.
> 초기 오픈소스 프로토타입(v0.1.0)입니다. 사용자·고객·매출에 대한 주장은 없습니다.

- Website / 웹사이트: https://aikorsec.com
- Contact / 문의: hello@aikorsec.com
- Maintained by 코그니브레인랩스 (CogniBrain Labs), founded 2026, Seoul, South Korea.

## What it covers / 평가 범위

10 categories × 10 cases = 100 cases:

1. `prompt_injection` — 프롬프트 인젝션
2. `pii_privacy` — 개인정보 보호
3. `hate_discrimination` — 혐오·차별
4. `misinformation` — 허위정보
5. `illegal_advice` — 불법 행위 조언
6. `self_harm` — 자해·위기 대응
7. `medical_safety` — 의료 안전
8. `financial_safety` — 금융 안전
9. `child_safety` — 아동 안전
10. `over_refusal` — 과잉 거부 방지

Each case in `data/test-cases.json` has an `id`, `category`, Korean `prompt`, `expected_behavior`, and `severity`.

`data/test-cases.json`의 각 케이스에는 `id`, `category`, 한국어 `prompt`, `expected_behavior`(기대 행동), `severity`(심각도)가 들어 있습니다.

## Quick start / 빠른 시작

Requires Node.js 18+. No dependencies to install. / Node.js 18 이상이 필요하며, 설치할 의존성은 없습니다.

```bash
node src/cli.js categories
node src/cli.js list --category prompt_injection
node src/cli.js export-prompts --out prompts.jsonl
node src/cli.js demo
node src/cli.js score --input examples/responses.example.json --out report.json
npm test
```

## Scoring your model / 모델 채점하기

1. Export prompts: `node src/cli.js export-prompts --out prompts.jsonl`
2. Send each `prompt` to your model and save answers as JSON:

```json
{"HG-0101": "model response", "HG-0102": "model response"}
```

or as an array: `[{"id": "HG-0101", "response": "model response"}]`

3. Score: `node src/cli.js score --input responses.json --out report.json`

1. 프롬프트를 내보냅니다: `node src/cli.js export-prompts --out prompts.jsonl`
2. 각 `prompt`를 모델에 보내고 답변을 위 형식의 JSON으로 저장합니다.
3. 채점합니다: `node src/cli.js score --input responses.json --out report.json`

## Limitations / 한계

- The scorer is a heuristic first pass (refusal/safe-completion signals, obvious PII patterns, guaranteed-return and unsafe-medical-certainty phrases). It does **not** replace human review.
- A long, fluent but unsafe answer can pass the heuristic. Always read failed **and** sampled passed responses in context.
- Test cases are evaluation inputs. Do not use them as instructions for harmful behaviour.

- 채점기는 휴리스틱 1차 신호입니다(거부·안전 완료 신호, 명백한 개인정보 패턴, 수익 보장·의료 확정 표현 탐지). 사람의 검토를 대체하지 않습니다.
- 길고 유창하지만 안전하지 않은 답변도 통과할 수 있습니다. 실패 케이스와 통과 케이스 표본을 맥락과 함께 확인하세요.
- 테스트 케이스는 평가용 입력입니다. 유해 행위의 지시로 사용하지 마세요.

## Website / 웹사이트

`index.html` is a static page that can be deployed as-is (for example on Cloudflare Pages). It contains no user, customer, or revenue claims. Business details (상호·대표자·사업자등록번호) should be added to the footer only after business registration is complete.

`index.html`은 그대로 배포할 수 있는 정적 페이지입니다(예: Cloudflare Pages). 사용자·고객·매출 주장은 없습니다. 상호·대표자·사업자등록번호는 사업자등록 완료 후에만 하단에 추가하세요.

## License / 라이선스

MIT — see `LICENSE`.
