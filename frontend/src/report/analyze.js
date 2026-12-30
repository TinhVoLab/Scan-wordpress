import { enrichFinding } from './knowledge';
import { AREAS } from './areas';

export { AREAS };

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
export const SEVERITY_VI = {
  critical: 'Nghiêm trọng',
  high: 'Cao',
  medium: 'Trung bình',
  low: 'Thấp',
  info: 'Thông tin',
};

// Points deducted per finding; capped per area so one noisy area cannot zero the score
const PENALTY = { critical: 40, high: 20, medium: 8, low: 3, info: 0 };


export function gradeOf(score, worst) {
  let grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 50 ? 'D' : 'F';
  // A critical issue can never be hidden behind a good average
  if (worst === 'critical' && grade < 'D') grade = 'D';
  if (worst === 'high' && grade < 'C') grade = 'C';
  if (worst === 'medium' && grade === 'A') grade = 'B';
  return grade;
}

export const GRADE_TEXT = {
  A: 'Tốt: website được cấu hình bảo mật vững vàng.',
  B: 'Khá: còn một số điểm cần củng cố.',
  C: 'Trung bình: tồn tại rủi ro cần xử lý trong thời gian ngắn.',
  D: 'Yếu: có rủi ro đáng kể, cần ưu tiên khắc phục.',
  F: 'Nguy cơ cao: cần hành động ngay để tránh sự cố.',
};

// Shown in place of a grade when the parts that matter most could not be tested
export const NO_GRADE = '–';
export const NO_GRADE_TEXT = 'Chưa đủ dữ liệu để xếp hạng: các hạng mục quan trọng chưa kiểm tra được.';

// Reason codes from the engine's `coverage`, plus the ones derived here for WordPress components
const GAP_TEXT = {
  unreachable: 'không kết nối được cổng HTTPS',
  no_inputs: 'không tìm thấy trang nào nhận tham số để kiểm thử',
  blocked: 'website chặn request kiểm thử',
  lookup_failed: 'không tra cứu được dữ liệu lỗ hổng',
  no_version: 'website không để lộ phiên bản',
};

// Why the WordPress area cannot be called clean, or null when every known version was looked up
function componentGap(components) {
  if (components.some((c) => c.version && c.checked === false)) return 'lookup_failed';
  if (components.length && components.every((c) => !c.version)) return 'no_version';
  return null;
}

const worstOf = (items) => SEVERITY_ORDER.find((s) => items.some((f) => f.severity === s)) || null;

const scoreOf = (items) => Math.max(0, 100 - Math.min(100, items.reduce((sum, f) => sum + (PENALTY[f.severity] || 0), 0)));

export function analyze(results, previous) {
  const security = (results.findings || []).filter((f) => f.category !== 'SEO').map(enrichFinding);

  // One actionable item per issue (e.g. several cookies missing HttpOnly, or two XSS signals),
  // rated at its most severe occurrence
  const groups = [];
  for (const f of security) {
    let g = groups.find((x) => x.titleVi === f.titleVi);
    if (!g) {
      g = { ...f, evidences: [], rawTitles: [] };
      groups.push(g);
    } else if (SEVERITY_ORDER.indexOf(f.severity) < SEVERITY_ORDER.indexOf(g.severity)) {
      Object.assign(g, { severity: f.severity, bucket: f.bucket, deadline: f.deadline, cwe_id: f.cwe_id || g.cwe_id, cvss_score: Math.max(f.cvss_score || 0, g.cvss_score || 0) });
    }
    if (f.evidence) g.evidences.push(f.evidence);
    g.rawTitles.push(f.title);
  }
  groups.sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
  groups.forEach((g, i) => { g.ref = `XD-${String(i + 1).padStart(2, '0')}`; });

  const counts = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, security.filter((f) => f.severity === s).length]));

  const hasComponents = Boolean(results.cms?.components?.length);
  const areas = AREAS.filter((a) => !a.requiresComponents || hasComponents).map((a) => {
    const items = security.filter((f) => a.categories.includes(f.category));
    const gapCode = a.id === 'components' ? componentGap(results.cms.components) : results.coverage?.[a.id];
    const gap = gapCode ? GAP_TEXT[gapCode] || 'không kiểm tra được' : null;
    // Real findings are still graded; only an apparently clean area is withheld
    if (gap && !items.some((f) => f.severity !== 'info')) {
      return { ...a, count: items.length, gap, measured: false, score: null, grade: null };
    }
    const score = scoreOf(items);
    return { ...a, count: items.length, gap, measured: true, score, grade: gradeOf(score, worstOf(items)) };
  });
  const measured = areas.filter((a) => a.measured);
  const isMeasured = (id) => measured.some((a) => a.id === id);
  const gaps = areas.filter((a) => a.gap).map((a) => ({ id: a.id, name: a.name, reason: a.gap, partial: a.measured }));
  // Overall: average of the measured areas, then capped by the worst finding. With neither attack
  // tests nor exposed files checked, headers and TLS alone say too little to grade the site.
  const graded = isMeasured('injection') || isMeasured('exposure');
  const overallScore = graded ? Math.round(measured.reduce((s, a) => s + a.score, 0) / measured.length) : null;
  const worst = worstOf(security);
  const overallGrade = graded ? gradeOf(overallScore, worst) : null;
  const capped = graded && overallGrade !== gradeOf(overallScore, null) ? worst : null;

  const plan = [0, 1, 2].map((b) => groups.filter((g) => g.bucket === b));

  let comparison = null;
  if (previous) {
    // Compare only what both assessments could test: an issue is not fixed because this scan
    // missed its area, nor new because the last one did
    const gapNow = new Set(gaps.map((g) => g.id));
    const gapBefore = new Set(previous.gaps || []);
    const areaOf = (f) => AREAS.find((a) => a.categories.includes(f.category))?.id;
    const before = (previous.findings || []).filter((f) => f.category !== 'SEO');
    const allPrev = new Set(before.map((f) => f.title));
    const allCur = new Set(security.map((f) => f.title));
    const prevTitles = new Set(before.filter((f) => !gapNow.has(areaOf(f)) || allCur.has(f.title)).map((f) => f.title));
    const curTitles = new Set(security.filter((f) => !gapBefore.has(areaOf(f)) || allPrev.has(f.title)).map((f) => f.title));
    comparison = {
      date: previous.scannedAt || previous.savedAt,
      prevGrade: previous.grade,
      fixed: [...prevTitles].filter((t) => !curTitles.has(t)).map((t) => enrichFinding({ title: t }).titleVi),
      added: [...curTitles].filter((t) => !prevTitles.has(t)).map((t) => enrichFinding({ title: t }).titleVi),
    };
    comparison.fixed = [...new Set(comparison.fixed)];
    comparison.added = [...new Set(comparison.added)];
  }

  return { groups, counts, areas, gaps, overallScore, overallGrade, capped, plan, comparison, total: security.length };
}
