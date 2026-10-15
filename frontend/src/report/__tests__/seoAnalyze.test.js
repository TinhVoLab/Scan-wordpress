import { describe, expect, it } from 'vitest';
import { analyzeSeo, enrichSeoIssue, rate } from '../seoAnalyze';

const issue = (id, severity, area, title = id, urls = []) => ({ id, severity, area, title, detail: 'd', urls, count: urls.length });

describe('Core Web Vitals thresholds (Google)', () => {
  it('rates lab and field metrics', () => {
    expect(rate('lcp_ms', 2400)).toBe('good');
    expect(rate('lcp_ms', 3000)).toBe('mid');
    expect(rate('lcp_ms', 8274)).toBe('poor');
    expect(rate('cls', 0.05)).toBe('good');
    expect(rate('cls', 0.3)).toBe('poor');
    expect(rate('score', 92)).toBe('good');
    expect(rate('score', 59)).toBe('mid');
    expect(rate('score', 40)).toBe('poor');
    expect(rate('lcp_ms', null)).toBe('na');
  });
});

describe('enrichSeoIssue', () => {
  it('puts real numbers into Vietnamese titles', () => {
    expect(enrichSeoIssue(issue('lcp', 'high', 'performance', 'Slow main content load (LCP 8.3s)')).titleVi)
      .toBe('Nội dung chính hiển thị chậm (LCP 8.3 giây)');
    expect(enrichSeoIssue(issue('img_alt_missing', 'low', 'onpage', '94 images missing alt text')).titleVi)
      .toBe('94 hình ảnh thiếu mô tả (alt)');
  });
});

describe('analyzeSeo', () => {
  const seo = {
    issues: [issue('title_duplicate', 'medium', 'onpage', 't', ['/a', '/b']), issue('lcp', 'high', 'performance', 'Slow main content load (LCP 5.0s)')],
    pagespeed: { mobile: { score: 55 } },
  };

  it('orders by severity, numbers refs and caps the grade', () => {
    const a = analyzeSeo(seo, null);
    expect(a.groups.map((g) => g.ref)).toEqual(['SEO-01', 'SEO-02']);
    expect(a.groups[0].id).toBe('lcp');
    expect(a.groups[1].evidences).toEqual(['/a', '/b']);
    expect(a.overallGrade).toBe('C');
    expect(a.capped).toBe('high');
  });

  it('only scores performance when PageSpeed data exists', () => {
    expect(analyzeSeo({ issues: [], pagespeed: { mobile: { error: 'no key' } } }, null).areas.map((x) => x.id)).not.toContain('performance');
    expect(analyzeSeo(seo, null).areas.map((x) => x.id)).toContain('performance');
  });

  it('compares with the previous SEO report using stored titles', () => {
    const prev = { savedAt: '2026-09-01T00:00:00Z', grade: 'D', issues: [{ id: 'sitemap_missing', titleVi: 'Chưa có sơ đồ trang XML (sitemap)' }, { id: 'lcp', titleVi: 'old' }] };
    const c = analyzeSeo(seo, prev).comparison;
    expect(c.fixed).toEqual(['Chưa có sơ đồ trang XML (sitemap)']);
    expect(c.added).toEqual(['Nhiều trang trùng tiêu đề']);
  });
});
