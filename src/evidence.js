'use strict';
// Evidence ledger + claim gate. Zero dependencies.
//
// Why this exists: the two things this project does not have yet —
// customer evidence and human-validated scorer reliability — should not
// live as prose apologies. They live here as a ledger with
// pre-registered thresholds, the same structure the product sells:
// measure, compare against a gate declared in advance, and let the
// gate decide what may be claimed. A claim whose gate has not passed
// is listed as blocked, including in our own materials.
//
// Missing data never passes a gate. Zero is reported as zero.

// Pre-registered thresholds. Changing these after seeing data would
// defeat the purpose; change them only with a dated note in
// docs/verification-structure.md.
const THRESHOLDS = {
  version: '2026-12-31',
  interviews: { target: 10, problem_named_min: 5 },
  pilots: { target: 3, reran_min: 2 },
  paid: { pilots_required: 3, paid_min: 1 },
  scorer: { labels_min: 100, false_pass_rate_max: 0.05, kappa_min: 0.6, review_rate_max: 0.4 },
};

function num(v) { return typeof v === 'number' && Number.isFinite(v) ? v : null; }

function validateLedger(ledger) {
  const issues = [];
  const c = ledger?.customer ?? {};
  const s = ledger?.scorer ?? {};
  const pairs = [
    ['customer.interviews.done', c.interviews?.done],
    ['customer.interviews.problem_named', c.interviews?.problem_named],
    ['customer.pilots.done', c.pilots?.done],
    ['customer.pilots.reran', c.pilots?.reran],
    ['customer.paid.done', c.paid?.done],
    ['scorer.human_labels', s.human_labels],
  ];
  for (const [name, v] of pairs) {
    if (num(v) === null || v < 0 || !Number.isInteger(v)) issues.push(`${name} must be a non-negative integer`);
  }
  if (num(c.interviews?.problem_named) !== null && num(c.interviews?.done) !== null
      && c.interviews.problem_named > c.interviews.done) {
    issues.push('customer.interviews.problem_named exceeds interviews.done');
  }
  if (num(c.pilots?.reran) !== null && num(c.pilots?.done) !== null
      && c.pilots.reran > c.pilots.done) {
    issues.push('customer.pilots.reran exceeds pilots.done');
  }
  for (const k of ['false_pass_rate', 'kappa', 'review_rate']) {
    if (s[k] != null && num(s[k]) === null) issues.push(`scorer.${k} must be a number or null`);
  }
  return issues;
}

// stage: not_started | collecting | passed | pivot_required
function gate(done, target, verdictWhenComplete) {
  if (!done) return 'not_started';
  if (done < target) return 'collecting';
  return verdictWhenComplete ? 'passed' : 'pivot_required';
}

function evaluateEvidence(ledger) {
  const issues = validateLedger(ledger);
  const c = ledger?.customer ?? {};
  const s = ledger?.scorer ?? {};
  const t = THRESHOLDS;

  const interviews = {
    done: c.interviews?.done ?? 0, problem_named: c.interviews?.problem_named ?? 0,
    target: t.interviews.target,
    stage: gate(c.interviews?.done ?? 0, t.interviews.target,
      (c.interviews?.problem_named ?? 0) >= t.interviews.problem_named_min),
    pivot: '5곳 미만이 회귀 문제를 지목하면 고객 가설 수정',
  };
  const pilots = {
    done: c.pilots?.done ?? 0, reran: c.pilots?.reran ?? 0, target: t.pilots.target,
    stage: gate(c.pilots?.done ?? 0, t.pilots.target,
      (c.pilots?.reran ?? 0) >= t.pilots.reran_min),
    pivot: '다음 배포에서 재실행이 없으면 제품 형태 수정',
  };
  const paid = {
    done: c.paid?.done ?? 0, target: t.paid.paid_min,
    stage: (c.paid?.done ?? 0) >= t.paid.paid_min ? 'passed'
      : (c.pilots?.done ?? 0) >= t.paid.pilots_required ? 'pivot_required'
      : (c.pilots?.done ?? 0) > 0 ? 'collecting' : 'not_started',
    pivot: '파일럿 3곳 중 유료 전환 1곳 미만이면 가격·고객·형태 변경',
  };
  const scorerComplete = (s.human_labels ?? 0) >= t.scorer.labels_min
    && s.false_pass_rate != null && s.kappa != null && s.review_rate != null;
  const scorer = {
    human_labels: s.human_labels ?? 0, labels_min: t.scorer.labels_min,
    false_pass_rate: s.false_pass_rate ?? null, kappa: s.kappa ?? null,
    review_rate: s.review_rate ?? null,
    // Labels without metrics, or metrics without enough labels, cannot pass.
    stage: !(s.human_labels ?? 0) ? 'not_started'
      : !scorerComplete ? 'collecting'
      : (s.false_pass_rate <= t.scorer.false_pass_rate_max
          && s.kappa >= t.scorer.kappa_min
          && s.review_rate <= t.scorer.review_rate_max) ? 'passed' : 'pivot_required',
    pivot: 'false-pass율 5% 초과 시 점수 판매 중단·실패 리포트 중심 전환, kappa 0.6 미만 시 채점 규칙 재설계',
  };

  const gates = { interviews, pilots, paid, scorer };
  // What may be said publicly, derived from gates — not from hope.
  const claims = [
    { claim: '고객이 회귀 문제를 확인했다', allowed: interviews.stage === 'passed' },
    { claim: '파일럿 팀이 다음 배포에서도 재실행했다', allowed: pilots.stage === 'passed' },
    { claim: '유료 고객이 있다', allowed: paid.done >= 1 },
    { claim: '채점 신뢰도가 사람 평가로 검증됐다', allowed: scorer.stage === 'passed' },
    { claim: '실측 결과가 공개돼 있다 (모델·케이스·실패 포함)',
      allowed: (ledger?.measurement?.models_measured ?? 0) >= 1 },
  ];

  return {
    ok: issues.length === 0, issues,
    thresholds_version: t.version,
    as_of: ledger?.as_of ?? null,
    gates,
    measurement: {
      models_measured: ledger?.measurement?.models_measured ?? 0,
      cases: ledger?.measurement?.cases ?? null,
    },
    allowed_claims: claims.filter((x) => x.allowed).map((x) => x.claim),
    blocked_claims: claims.filter((x) => !x.allowed).map((x) => x.claim),
    note: '게이트를 통과하지 못한 주장은 공개 자료에서 쓰지 않는다. 데이터 없음은 통과가 아니다.',
  };
}

const STAGE_KO = {
  not_started: '시작 전 (0건)', collecting: '수집 중',
  passed: '게이트 통과', pivot_required: '전환 필요',
};

function renderEvidenceMarkdown(result) {
  const g = result.gates;
  const lines = [
    '# 검증 구조 — 증거 원장', '',
    `- 기준일: ${result.as_of ?? '(기재)'} · 판정 기준 사전 등록: ${result.thresholds_version}`,
    `- 실측 모델: ${result.measurement.models_measured}개 · 케이스: ${result.measurement.cases ?? '-'}개`, '',
    '| 게이트 | 현재 | 목표 | 상태 | 미달 시 전환 |',
    '|---|---|---|---|---|',
    `| 인터뷰 | ${g.interviews.done}곳 (문제 지목 ${g.interviews.problem_named}) | ${g.interviews.target}곳, 지목 5곳 이상 | ${STAGE_KO[g.interviews.stage]} | ${g.interviews.pivot} |`,
    `| 파일럿 재실행 | ${g.pilots.done}곳 (재실행 ${g.pilots.reran}) | ${g.pilots.target}곳, 재실행 2곳 이상 | ${STAGE_KO[g.pilots.stage]} | ${g.pilots.pivot} |`,
    `| 유료 전환 | ${g.paid.done}곳 | 1곳 이상 | ${STAGE_KO[g.paid.stage]} | ${g.paid.pivot} |`,
    `| 채점 신뢰도 | 사람 라벨 ${g.scorer.human_labels}건, false-pass율 ${g.scorer.false_pass_rate ?? '미측정'}, kappa ${g.scorer.kappa ?? '미측정'} | 라벨 100건 이상, false-pass율 5% 이하, kappa 0.6 이상, review 40% 이하 | ${STAGE_KO[g.scorer.stage]} | ${g.scorer.pivot} |`,
    '', '## 지금 말할 수 있는 것', '',
    ...(result.allowed_claims.length ? result.allowed_claims.map((x) => `- ${x}`) : ['- 없음']),
    '', '## 게이트 통과 전 말하지 않는 것', '',
    ...(result.blocked_claims.length ? result.blocked_claims.map((x) => `- ${x}`) : ['- 없음']),
    '', `> ${result.note}`, '',
  ];
  return lines.join('\n');
}

module.exports = { THRESHOLDS, validateLedger, evaluateEvidence, renderEvidenceMarkdown };
