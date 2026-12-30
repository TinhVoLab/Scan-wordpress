import { gradeOf, SEVERITY_ORDER } from './analyze';
import { SEVERITY_PLAN } from './knowledge';
import { SEO_KB } from './seoKnowledge';

const PENALTY = { critical: 40, high: 20, medium: 8, low: 3, info: 0 };

export const SEO_AREAS = [
  { id: 'performance', name: 'Tốc độ & Core Web Vitals' },
  { id: 'indexing', name: 'Khả năng được Google index' },
  { id: 'onpage', name: 'Nội dung & thẻ meta' },
  { id: 'links', name: 'Liên kết nội bộ' },
  { id: 'rich', name: 'Hiển thị trên Google & mạng xã hội' },
];

export const SEO_GRADE_TEXT = {
  A: 'Tốt: website được tối ưu tốt cho công cụ tìm kiếm.',
  B: 'Khá: nền tảng tốt, còn dư địa tăng thứ hạng.',
  C: 'Trung bình: một số vấn đề đang kìm hãm thứ hạng.',
  D: 'Yếu: nhiều vấn đề làm giảm đáng kể lượt truy cập từ Google.',
  F: 'Nguy cơ cao: website khó xuất hiện trên Google.',
};

// Google Core Web Vitals thresholds: [good, poor]
export const CWV = {
  score: { good: 90, poor: 50, higherIsBetter: true },
  lcp_ms: { good: 2500, poor: 4000 },
  cls: { good: 0.1, poor: 0.25 },
  tbt_ms: { good: 200, poor: 600 },
  inp: { good: 200, poor: 500 },
};

export function rate(metric, value) {
  const t = CWV[metric];
  if (value == null || !t) return 'na';
  if (t.higherIsBetter) return value >= t.good ? 'good' : value >= t.poor ? 'mid' : 'poor';
  return value <= t.good ? 'good' : value <= t.poor ? 'mid' : 'poor';
}

export function enrichSeoIssue(i) {
  const kb = SEO_KB[i.id] || {};
  const plan = SEVERITY_PLAN[i.severity] || SEVERITY_PLAN.info;
  return {
    ...i,
    titleVi: (typeof kb.title === 'function' ? kb.title(i) : kb.title) || i.title,
    impact: kb.impact || i.detail,
    fix: kb.fix || [i.detail],
    owner: kb.owner || 'Lập trình viên website',
    effort: kb.effort || 'Cần đánh giá',
    deadline: plan.label,
    bucket: plan.bucket,
    evidences: i.urls || [],
    rawTitles: [i.title],
    localized: Boolean(kb.title),
  };
}

export function analyzeSeo(seo, previous) {
  const issues = (seo?.issues || []).map(enrichSeoIssue);
  issues.sort((x, y) => SEVERITY_ORDER.indexOf(x.severity) - SEVERITY_ORDER.indexOf(y.severity));
  issues.forEach((g, n) => { g.ref = `SEO-${String(n + 1).padStart(2, '0')}`; });

  const worstOf = (items) => SEVERITY_ORDER.find((s) => items.some((f) => f.severity === s)) || null;
  // Performance is only scored when PageSpeed data exists
  const hasPsi = Boolean(seo?.pagespeed?.mobile && !seo.pagespeed.mobile.error);
  const areas = SEO_AREAS.filter((a) => a.id !== 'performance' || hasPsi).map((a) => {
    const items = issues.filter((g) => g.area === a.id);
    const score = Math.max(0, 100 - Math.min(100, items.reduce((s, g) => s + (PENALTY[g.severity] || 0), 0)));
    return { ...a, count: items.length, score, grade: gradeOf(score, worstOf(items)) };
  });
  const overallScore = Math.round(areas.reduce((s, a) => s + a.score, 0) / (areas.length || 1));
  const worst = worstOf(issues);
  const overallGrade = gradeOf(overallScore, worst);
  const capped = overallGrade !== gradeOf(overallScore, null) ? worst : null;
  const counts = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, issues.filter((g) => g.severity === s).length]));

  let comparison = null;
  if (previous) {
    // History stores { id, titleVi } so resolved items keep their original wording and numbers
    const prev = previous.issues || [];
    const prevIds = new Set(prev.map((p) => p.id));
    const cur = new Set(issues.map((g) => g.id));
    comparison = {
      date: previous.scannedAt || previous.savedAt,
      prevGrade: previous.grade,
      fixed: prev.filter((p) => !cur.has(p.id)).map((p) => p.titleVi),
      added: issues.filter((g) => !prevIds.has(g.id)).map((g) => g.titleVi),
    };
  }

  return {
    groups: issues,
    counts,
    areas,
    overallScore,
    overallGrade,
    capped,
    plan: [0, 1, 2].map((b) => issues.filter((g) => g.bucket === b)),
    comparison,
    total: issues.length,
    hasPsi,
  };
}
