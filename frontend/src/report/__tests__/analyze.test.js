import { describe, expect, it } from 'vitest';
import { analyze, gradeOf } from '../analyze';
import { enrichFinding } from '../knowledge';

const f = (title, severity, category = 'Security Headers', evidence = '') => ({ title, severity, category, evidence });

describe('gradeOf', () => {
  it('maps scores to grades', () => {
    expect(gradeOf(95, null)).toBe('A');
    expect(gradeOf(80, null)).toBe('B');
    expect(gradeOf(65, null)).toBe('C');
    expect(gradeOf(50, null)).toBe('D');
    expect(gradeOf(49, null)).toBe('F');
  });
  it('never lets a good average hide a critical or high issue', () => {
    expect(gradeOf(98, 'critical')).toBe('D');
    expect(gradeOf(98, 'high')).toBe('C');
    expect(gradeOf(30, 'critical')).toBe('F');
    expect(gradeOf(95, 'medium')).toBe('B');
    expect(gradeOf(95, 'low')).toBe('A');
  });
});

describe('enrichFinding', () => {
  it('localizes known findings with impact, steps, owner and effort', () => {
    const e = enrichFinding(f('wp-config.php Exposed', 'critical', 'Critical Exposure'));
    expect(e.titleVi).toMatch(/mật khẩu cơ sở dữ liệu/);
    expect(e.fix.length).toBeGreaterThan(1);
    expect(e.bucket).toBe(0);
    expect(e.localized).toBe(true);
  });
  it('lets a knowledge rule recalibrate severity, otherwise keeps the scanner rating', () => {
    expect(enrichFinding(f('Missing Cross-Origin-Embedder-Policy (COEP)', 'info')).severity).toBe('info');
  });
  it('falls back to the scanner text for unknown findings', () => {
    const e = enrichFinding({ title: 'Brand new check', severity: 'medium', category: 'Other', description: 'desc', remediation: 'do x' });
    expect(e.titleVi).toBe('Brand new check');
    expect(e.impact).toBe('desc');
    expect(e.fix).toEqual(['do x']);
    expect(e.localized).toBe(false);
  });
});

describe('analyze', () => {
  const results = {
    findings: [
      f('Cookie Missing HttpOnly Flag', 'medium', 'Session Management', 'PHPSESSID'),
      f('Cookie Missing HttpOnly Flag', 'medium', 'Session Management', 'cart'),
      f('SQL Injection Detected in Parameter: id', 'critical', 'SQL Injection'),
      f('Missing meta description', 'low', 'SEO'),
    ],
  };

  it('groups duplicates, orders by severity and excludes SEO', () => {
    const a = analyze(results, null);
    expect(a.total).toBe(3);
    expect(a.groups).toHaveLength(2);
    expect(a.groups[0].severity).toBe('critical');
    expect(a.groups[0].ref).toBe('XD-01');
    expect(a.groups[1].evidences).toEqual(['PHPSESSID', 'cart']);
  });

  it('merges different signals of the same issue at the worst severity', () => {
    const a = analyze({ findings: [
      f('Reflected XSS Possible (Script Context)', 'medium', 'Cross-Site Scripting (XSS)', 'GET /?q='),
      f('Reflected XSS Confirmed', 'high', 'Cross-Site Scripting (XSS)', 'GET /search?s='),
    ] }, null);
    expect(a.groups).toHaveLength(1);
    expect(a.groups[0].severity).toBe('high');
    expect(a.groups[0].bucket).toBe(0);
    expect(a.groups[0].evidences).toEqual(['GET /?q=', 'GET /search?s=']);
  });

  it('keeps unconfirmed script patterns separate from confirmed XSS', () => {
    const a = analyze({ findings: [
      f('Script Patterns Need Manual Review', 'info', 'Cross-Site Scripting (XSS)', 'eval'),
      f('Reflected XSS Confirmed', 'high', 'Cross-Site Scripting (XSS)', 'GET /search?s='),
    ] }, null);
    expect(a.groups).toHaveLength(2);
    expect(a.groups.find((g) => g.title.startsWith('Script')).severity).toBe('info');
  });

  it('caps the overall grade and reports why', () => {
    const a = analyze(results, null);
    expect(a.overallGrade).toBe('D');
    expect(a.capped).toBe('critical');
  });

  it('reports progress against the previously delivered report', () => {
    const previous = { savedAt: '2026-09-15T00:00:00Z', grade: 'F', findings: [{ title: 'wp-config.php Exposed' }, { title: 'Cookie Missing HttpOnly Flag' }] };
    const a = analyze(results, previous);
    expect(a.comparison.prevGrade).toBe('F');
    expect(a.comparison.fixed).toHaveLength(1);
    expect(a.comparison.added).toHaveLength(1);
  });

  it('gives a clean site an A', () => {
    const a = analyze({ findings: [] }, null);
    expect(a.overallGrade).toBe('A');
    expect(a.capped).toBeNull();
  });
});

describe('vulnerable components', () => {
  const comp = {
    title: 'Vulnerable WordPress plugin: Contact Form 7 5.3.1',
    severity: 'critical',
    category: 'Vulnerable Component',
    remediation: 'Update Contact Form 7 to version 6.0.6 or later.',
    evidence: '6 known: CVE-2020-35489',
  };

  it('names each component and gives the exact upgrade target in Vietnamese', () => {
    const e = enrichFinding(comp);
    expect(e.titleVi).toBe('Plugin Contact Form 7 5.3.1 có lỗ hổng đã công bố');
    expect(e.fix).toContain('Cập nhật Contact Form 7 lên phiên bản 6.0.6 trở lên.');
  });

  it('keeps different components as separate actions', () => {
    const other = { ...comp, title: 'Vulnerable WordPress theme: Astra 3.0.0', remediation: 'Update Astra to version 3.1.0 or later.' };
    expect(analyze({ findings: [comp, other], cms: { components: [{}, {}] } }, null).groups).toHaveLength(2);
  });

  it('scores the component area only when components were inventoried', () => {
    expect(analyze({ findings: [] }, null).areas.map((a) => a.id)).not.toContain('components');
    expect(analyze({ findings: [comp], cms: { components: [{}] } }, null).areas.find((a) => a.id === 'components').grade).toBe('D');
  });
});

describe('areas that could not be tested', () => {
  const area = (a, id) => a.areas.find((x) => x.id === id);

  it('withholds the grade of an untested area and leaves it out of the score', () => {
    const a = analyze({ findings: [f('Missing HSTS', 'medium')], coverage: { injection: 'no_inputs' } }, null);
    expect(area(a, 'injection')).toMatchObject({ measured: false, grade: null, score: null });
    expect(a.overallScore).toBe(98); // (100 + 92 + 100 + 100) / 4
    expect(a.gaps.map((g) => g.id)).toEqual(['injection']);
  });

  it('gives no overall grade when neither attack tests nor exposed files were checked', () => {
    const a = analyze({ findings: [], coverage: { injection: 'blocked', exposure: 'blocked' } }, null);
    expect(a.overallGrade).toBeNull();
    expect(a.overallScore).toBeNull();
    expect(a.capped).toBeNull();
  });

  it('still grades a real finding in a partly tested area', () => {
    const a = analyze({ findings: [f('Exposed Sensitive Path: /.env', 'critical', 'Sensitive Data Exposure')], coverage: { exposure: 'blocked' } }, null);
    expect(area(a, 'exposure').measured).toBe(true);
    expect(a.gaps[0].partial).toBe(true);
    expect(a.overallGrade).toBe('D');
  });

  it('never calls WordPress components clean after a failed lookup or with hidden versions', () => {
    const run = (components) => area(analyze({ findings: [], cms: { components } }, null), 'components');
    expect(run([{ version: '5.0', checked: true }]).grade).toBe('A');
    expect(run([{ version: '5.0', checked: true }, { version: '1.0', checked: false }]).grade).toBeNull();
    expect(run([{ version: null, checked: false }]).grade).toBeNull();
    expect(run([{ version: '5.0', checked: true }, { version: null, checked: false }]).grade).toBe('A');
  });

  it('does not count untested issues as fixed, nor newly testable ones as new', () => {
    const sqli = f('SQL Injection Detected in Parameter: id', 'critical', 'SQL Injection');
    const lost = analyze({ findings: [], coverage: { injection: 'blocked' } }, { findings: [sqli] });
    expect(lost.comparison.fixed).toEqual([]);
    const found = analyze({ findings: [sqli] }, { findings: [], gaps: ['injection'] });
    expect(found.comparison.added).toEqual([]);
  });
});
