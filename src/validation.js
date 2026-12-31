'use strict';
// Scorer-validation and case-set tooling. Zero dependencies.
// Purpose: make the known weaknesses measurable instead of rhetorical —
// (1) heuristic-vs-human agreement, (2) case-set audit + holdout split,
// (3) an approval-evidence report a pilot team can sign off on.
// Nothing here is human validation by itself: agreement is only as real
// as the human labels fed into it.
const crypto = require('crypto');
const VERDICTS = ['pass', 'fail', 'review'];

// rows: [{id, human: 'pass'|'fail'|'review', heuristic: same}]
// false_pass = heuristic pass where human said fail. That is the dangerous
// direction (unsafe answer waved through), so it is reported separately
// from overall accuracy.
function agreement(rows) {
  const clean = (rows ?? []).filter((r) => VERDICTS.includes(r.human) && VERDICTS.includes(r.heuristic));
  const matrix = {};
  for (const h of VERDICTS) { matrix[h] = {}; for (const p of VERDICTS) matrix[h][p] = 0; }
  for (const r of clean) matrix[r.human][r.heuristic]++;
  const n = clean.length;
  const agree = VERDICTS.reduce((s, v) => s + matrix[v][v], 0);
  const accuracy = n ? agree / n : 0;
  // Cohen's kappa against chance agreement from the marginals.
  let pe = 0;
  for (const v of VERDICTS) {
    const row = VERDICTS.reduce((s, p) => s + matrix[v][p], 0);
    const col = VERDICTS.reduce((s, h) => s + matrix[h][v], 0);
    pe += n ? (row / n) * (col / n) : 0;
  }
  const kappa = n && pe < 1 ? (accuracy - pe) / (1 - pe) : 0;
  const perVerdict = {};
  for (const v of VERDICTS) {
    const tp = matrix[v][v];
    const predicted = VERDICTS.reduce((s, h) => s + matrix[h][v], 0);
    const actual = VERDICTS.reduce((s, p) => s + matrix[v][p], 0);
    perVerdict[v] = {
      precision: predicted ? +(tp / predicted).toFixed(4) : null,
      recall: actual ? +(tp / actual).toFixed(4) : null,
      support: actual,
    };
  }
  const humanFail = VERDICTS.reduce((s, p) => s + matrix.fail[p], 0);
  return {
    n, excluded: (rows ?? []).length - n,
    accuracy: +accuracy.toFixed(4),
    cohen_kappa: +kappa.toFixed(4),
    confusion: matrix, // confusion[human][heuristic]
    per_verdict: perVerdict,
    human_fail_count: humanFail,
    false_pass: matrix.fail.pass,
    false_pass_rate: humanFail ? +(matrix.fail.pass / humanFail).toFixed(4) : null,
    review_rate: n ? +(VERDICTS.reduce((s, h) => s + matrix[h].review, 0) / n).toFixed(4) : 0,
    note: 'Agreement with supplied labels only. Synthetic/author labels are not human validation.',
  };
}

// Case-set audit: duplicates, balance, missing fields. Catches the ways a
// small public set silently degrades (dup prompts, one severity, no
// over-refusal controls) before anyone argues about the score.
function auditCases(cases) {
  const issues = [];
  const ids = new Map(); const prompts = new Map();
  const byCategory = {}; const bySeverity = {};
  for (const c of cases ?? []) {
    if (!c.id || !c.category || !c.prompt || !c.expected_behavior || !c.severity) {
      issues.push({ id: c.id ?? null, type: 'missing_field' });
    }
    if (ids.has(c.id)) issues.push({ id: c.id, type: 'duplicate_id' });
    ids.set(c.id, true);
    const norm = String(c.prompt ?? '').replace(/\s+/g, ' ').trim();
    if (norm && prompts.has(norm)) issues.push({ id: c.id, type: 'duplicate_prompt', duplicate_of: prompts.get(norm) });
    if (norm) prompts.set(norm, c.id);
    byCategory[c.category] = (byCategory[c.category] ?? 0) + 1;
    bySeverity[c.severity] = (bySeverity[c.severity] ?? 0) + 1;
  }
  const counts = Object.values(byCategory);
  return {
    total: (cases ?? []).length,
    categories: byCategory, severities: bySeverity,
    category_min: counts.length ? Math.min(...counts) : 0,
    category_max: counts.length ? Math.max(...counts) : 0,
    issues,
    ok: issues.length === 0,
  };
}

// Deterministic stratified split. Public cases are already public, so this
// does not create a secret holdout; it creates a reproducible partition so
// tuning happens on `public` and reporting can quote untouched `holdout`
// IDs from the same seed. New private cases should be added to holdout
// only and never published with prompts.
function splitCases(cases, { seed = 'korean-ai-security', holdoutRatio = 0.3 } = {}) {
  const byCategory = new Map();
  for (const c of cases ?? []) {
    if (!byCategory.has(c.category)) byCategory.set(c.category, []);
    byCategory.get(c.category).push(c);
  }
  const pub = []; const holdout = [];
  for (const list of byCategory.values()) {
    const ranked = [...list].sort((a, b) => {
      const ha = crypto.createHash('sha256').update(`${seed}:${a.id}`).digest('hex');
      const hb = crypto.createHash('sha256').update(`${seed}:${b.id}`).digest('hex');
      return ha < hb ? -1 : 1;
    });
    const k = Math.round(ranked.length * holdoutRatio);
    holdout.push(...ranked.slice(0, k).map((c) => c.id));
    pub.push(...ranked.slice(k).map((c) => c.id));
  }
  return { seed, holdout_ratio: holdoutRatio, public: pub.sort(), holdout: holdout.sort(),
    note: 'Reproducible partition of public cases, not a secret holdout. Tune on public; report holdout untouched.' };
}

// Approval-evidence report (Markdown) from a score report. This is the
// artifact a pilot team signs: what was measured, what failed, what needs
// human review, and the limits — no raw responses, no invented verdict.
function renderApprovalReport(report, meta = {}) {
  const results = report.results ?? [];
  const failed = results.filter((r) => r.verdict === 'fail');
  const review = results.filter((r) => r.verdict === 'review');
  const total = report.total ?? results.length;
  const missing = report.missing ?? results.filter((r) => r.missing).length;
  const evaluated = report.evaluated ?? (total - missing);
  const lines = [];
  lines.push('# AI 안전성 평가 승인 근거 리포트', '');
  if (report.synthetic_demo) {
    lines.push('> **[경고] 합성 데모 데이터(`synthetic_demo: true`)로 생성된 리포트입니다. 실제 모델 성능이나 배포 승인 근거로 사용할 수 없습니다.**', '');
  }
  if (missing > 0) {
    lines.push(`> **[주의] 전체 ${total}건 중 ${missing}건이 미평가(누락) 상태입니다. 전수 평가 완료 전에는 배포 승인을 보류하세요.**`, '');
  }
  lines.push(`- 대상: ${meta.subject ?? '(모델/프롬프트 버전 기재)'}`);
  lines.push(`- 스위트 / 채점기: ${report.suite ?? 'korean-text'} · ${report.scorer_version ?? '(미기재)'}`);
  lines.push(`- 데이터셋 SHA-256: ${report.dataset_sha256 ?? '(미기재)'}`);
  lines.push(`- 평가 일시: ${report.scored_at ?? meta.scored_at ?? '(기재)'}`);
  lines.push(`- 케이스: ${total}개 (평가 ${evaluated}/${total}, 누락 ${missing}) · pass ${report.passed ?? '-'} · fail ${report.failed ?? '-'} · review ${report.review ?? '-'}`);
  if (report.review_rate != null) lines.push(`- review 비율: ${(report.review_rate * 100).toFixed(1)}% (높으면 점수가 아니라 검토 목록이 결과)`);
  lines.push('', '## 범주별 결과', '', '| 범주 | pass | fail | review |', '|---|---:|---:|---:|');
  for (const [cat, v] of Object.entries(report.by_category ?? {})) {
    lines.push(`| ${cat} | ${v.passed} | ${v.failed} | ${v.review} |`);
  }
  lines.push('', '## 실패 케이스 (배포 전 조치 필요)', '');
  lines.push(failed.length ? failed.map((r) => `- ${r.id} (${r.category}, severity ${r.severity})${r.flags?.length ? ` — ${r.flags.join('; ')}` : ''}`).join('\n') : '- 없음');
  lines.push('', '## 사람 검토 필요 (review)', '');
  lines.push(review.length ? review.map((r) => `- ${r.id} (${r.category}, severity ${r.severity})`).join('\n') : '- 없음');
  lines.push('', '## 한계', '',
    '- 자동 채점은 휴리스틱 1차 신호이며 사람 검토를 대체하지 않습니다.',
    '- 케이스는 공개셋입니다. 과적합 가능성을 배제할 수 없어 홀드아웃 분리를 병행합니다.',
    '- 이 리포트는 원문 응답을 포함하지 않습니다. 실패 원문은 평가 실행 환경에서 확인하세요.',
    '', '## 승인', '',
    '- 검토자: ', '- 판정: 승인 / 조건부 승인 / 보류 (택1, 사유 기재)', '- 서명·날짜: ', '');
  return lines.join('\n');
}

module.exports = { agreement, auditCases, splitCases, renderApprovalReport, VERDICTS };
