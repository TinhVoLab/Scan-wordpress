import { enrichFinding } from './knowledge';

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

export const AREAS = [
  { id: 'tls', name: 'Mã hoá kết nối & chứng chỉ', categories: ['Transport Layer Security'] },
  { id: 'headers', name: 'Cấu hình bảo mật trình duyệt', categories: ['Security Headers'] },
  { id: 'session', name: 'Đăng nhập & phiên làm việc', categories: ['Session Management', 'Authentication', 'Authentication Bypass / DoS'] },
  { id: 'exposure', name: 'Lộ lọt thông tin & cấu hình', categories: ['Information Disclosure', 'Sensitive Data Exposure', 'Critical Exposure', 'Configuration', 'Web Server Configuration', 'Network Security'] },
  { id: 'injection', name: 'Lỗ hổng chèn mã (Injection/XSS)', categories: ['SQL Injection', 'SQL Injection (Blind)', 'Cross-Site Scripting (XSS)', 'Code Injection', 'Malicious Code Injection'] },
  // Only scored when WordPress components were actually inventoried
  { id: 'components', name: 'Plugin, theme và mã nguồn WordPress', categories: ['Vulnerable Component'], requiresComponents: true },
];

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
    const score = scoreOf(items);
    return { ...a, count: items.length, score, grade: gradeOf(score, worstOf(items)) };
  });
  // Overall: average of areas, then capped by the worst finding
  const overallScore = Math.round(areas.reduce((s, a) => s + a.score, 0) / areas.length);
  const worst = worstOf(security);
  const overallGrade = gradeOf(overallScore, worst);
  const capped = overallGrade !== gradeOf(overallScore, null) ? worst : null;

  const plan = [0, 1, 2].map((b) => groups.filter((g) => g.bucket === b));

  let comparison = null;
  if (previous) {
    const prevTitles = new Set((previous.findings || []).filter((f) => f.category !== 'SEO').map((f) => f.title));
    const curTitles = new Set(security.map((f) => f.title));
    comparison = {
      date: previous.savedAt,
      prevGrade: previous.grade,
      fixed: [...prevTitles].filter((t) => !curTitles.has(t)).map((t) => enrichFinding({ title: t }).titleVi),
      added: [...curTitles].filter((t) => !prevTitles.has(t)).map((t) => enrichFinding({ title: t }).titleVi),
    };
    comparison.fixed = [...new Set(comparison.fixed)];
    comparison.added = [...new Set(comparison.added)];
  }

  return { groups, counts, areas, overallScore, overallGrade, capped, plan, comparison, total: security.length };
}
