/* eslint-disable react-refresh/only-export-components -- static PDF renderer, not hot-reloaded UI */
import { renderToStaticMarkup } from 'react-dom/server';
import { SEVERITY_ORDER, SEVERITY_VI } from './analyze';
import { ActionPlan, Closing, Cover, Findings, Section, Severity, wrapDocument } from './ReportDocument';
import { analyzeSeo, rate, SEO_GRADE_TEXT } from './seoAnalyze';
import { PSI_OPPORTUNITIES } from './seoKnowledge';

const SEO_CTA = {
  heading: 'Đặt lịch 30 phút tư vấn tăng trưởng SEO, miễn phí',
  lead: 'Chuyên gia X-DMAIC phân tích kết quả cùng bạn, ưu tiên những việc mang lại lượt truy cập và khách hàng nhanh nhất.',
  topic: 'seo-review',
  services: [
    ['SEO tổng thể', 'Nghiên cứu từ khoá, tối ưu kỹ thuật và nội dung, báo cáo thứ hạng hằng tháng.'],
    ['Tối ưu tốc độ website', 'Đạt chuẩn Core Web Vitals của Google, tăng chuyển đổi trên điện thoại.'],
    ['Nội dung chuẩn SEO', 'Viết và tối ưu trang dịch vụ, sản phẩm, bài viết theo ý định tìm kiếm của khách hàng.'],
  ],
};

const RATE_VI = { good: 'Tốt', mid: 'Cần cải thiện', poor: 'Kém', na: 'Không có dữ liệu' };
const sec = (ms) => (ms == null ? null : (ms / 1000).toFixed(1));
const path = (u) => { try { const x = new URL(u); return (x.pathname + x.search) || '/'; } catch { return u; } };

function Metric({ label, value, unit, rating, note }) {
  return (
    <div className={`cwv-item rate-${rating}`}>
      <div className="kicker">{label}</div>
      <div className="cwv-value">{value ?? 'N/A'}{value != null && unit ? <span>{unit}</span> : null}</div>
      <div className="cwv-rate">{RATE_VI[rating]}{note ? ` · ${note}` : ''}</div>
    </div>
  );
}

function SeoSummary({ a, seo }) {
  const m = seo.pagespeed?.mobile || {};
  const sevs = SEVERITY_ORDER.filter((s) => s !== 'info');
  const counted = sevs.reduce((n, s) => n + a.counts[s], 0);
  return (
    <Section no="01" title="Tóm tắt điều hành" breakBefore={false}>
      <div className="verdict">
        <div>
          <div className={`verdict-grade g-${a.overallGrade}`}>{a.overallGrade}</div>
          <div className="verdict-score">{a.overallScore}<span> / 100 điểm</span></div>
          <p className="verdict-text">{SEO_GRADE_TEXT[a.overallGrade]}</p>
          {a.capped && <p className="verdict-cap">Xếp hạng bị giới hạn ở mức {a.overallGrade} vì còn vấn đề mức {SEVERITY_VI[a.capped].toLowerCase()}.</p>}
        </div>
        <div>
          {a.hasPsi && (
            <>
              <div className="kicker">Core Web Vitals trên điện thoại (Google PageSpeed)</div>
              <div className="cwv">
                <Metric label="Điểm tốc độ" value={m.score} unit="/100" rating={rate('score', m.score)} />
                <Metric label="LCP" value={sec(m.lcp_ms)} unit=" giây" rating={rate('lcp_ms', m.lcp_ms)} />
                <Metric label="CLS" value={m.cls != null ? m.cls.toFixed(2) : null} rating={rate('cls', m.cls)} />
                <Metric label="TBT" value={m.tbt_ms != null ? Math.round(m.tbt_ms) : null} unit=" ms" rating={rate('tbt_ms', m.tbt_ms)} />
              </div>
            </>
          )}
          <div className="kicker">Phân bố {a.total} vấn đề theo mức độ</div>
          <div className="dist">
            {counted > 0 && sevs.filter((s) => a.counts[s]).map((s) => <span key={s} className={`d-${s}`} style={{ flexGrow: a.counts[s] }} />)}
          </div>
          <div className="legend">
            {sevs.map((s) => <span key={s}><Severity s={s} /><span className="count">{a.counts[s]}</span></span>)}
          </div>
          <div className="kicker">Điểm theo lĩnh vực</div>
          <table className="areas"><tbody>
            {a.areas.map((ar) => (
              <tr key={ar.id}>
                <td className="area-name">{ar.name}</td>
                <td className="area-track"><div className="track"><i className={`b-${ar.grade}`} style={{ width: `${Math.max(ar.score, 2)}%` }} /></div></td>
                <td className={`area-grade g-${ar.grade}`}>{ar.grade}</td>
              </tr>
            ))}
          </tbody></table>
        </div>
      </div>

      <h3 className="sub">Ba việc mang lại hiệu quả nhanh nhất</h3>
      {a.groups.length === 0 ? <p>Không phát hiện vấn đề SEO đáng kể trong phạm vi kiểm tra.</p> : (
        <div className="priorities">
          {a.groups.slice(0, 3).map((g, i) => (
            <div key={g.ref} className="priority">
              <div className="priority-no">0{i + 1}</div>
              <div>
                <Severity s={g.severity} /> <span className="ref">{g.ref}</span>
                <h4>{g.titleVi}</h4>
                <p>{g.impact}</p>
              </div>
            </div>
          ))}
        </div>
      )}
    </Section>
  );
}

function Speed({ seo }) {
  const ps = seo.pagespeed || {};
  const rows = [
    ['Điểm tốc độ (0–100)', (r) => r.score, 'score', (v) => `${v}/100`],
    ['LCP: nội dung chính hiển thị', (r) => r.lcp_ms, 'lcp_ms', (v) => `${sec(v)} giây`],
    ['FCP: nội dung đầu tiên hiển thị', (r) => r.fcp_ms, null, (v) => `${sec(v)} giây`],
    ['CLS: độ xô lệch bố cục', (r) => r.cls, 'cls', (v) => v.toFixed(2)],
    ['TBT: thời gian bị chặn tương tác', (r) => r.tbt_ms, 'tbt_ms', (v) => `${Math.round(v)} ms`],
  ];
  const ops = (ps.mobile?.opportunities || []).filter((o) => o.savings_ms >= 100);
  const field = ps.mobile?.field || {};
  return (
    <Section no="04" title="Tốc độ tải trang">
      <p className="lead">Đo bằng Google PageSpeed Insights (Lighthouse) cho trang chủ, mô phỏng điện thoại tầm trung trên mạng 4G và máy tính bàn. Ngưỡng đánh giá theo chuẩn Core Web Vitals của Google.</p>
      <table className="mini"><thead><tr><th>Chỉ số</th><th style={{ width: '24%' }}>Điện thoại</th><th style={{ width: '24%' }}>Máy tính</th></tr></thead><tbody>
        {rows.map(([label, get, metric, fmt]) => (
          <tr key={label}>
            <td>{label}</td>
            {['mobile', 'desktop'].map((k) => {
              const r = ps[k];
              const v = r && !r.error ? get(r) : null;
              const rt = metric ? rate(metric, v) : 'na';
              return <td key={k} className={rt === 'poor' ? 'no' : rt === 'good' ? 'yes' : ''}>{v == null ? 'Không có dữ liệu' : fmt(v)}</td>;
            })}
          </tr>
        ))}
      </tbody></table>
      {Object.keys(field).length > 0 && (
        <p className="muted" style={{ marginTop: '3mm' }}>
          Dữ liệu người dùng thật (Chrome UX Report, 28 ngày):
          {field.LARGEST_CONTENTFUL_PAINT_MS != null && ` LCP ${sec(field.LARGEST_CONTENTFUL_PAINT_MS)} giây;`}
          {field.INTERACTION_TO_NEXT_PAINT != null && ` INP ${field.INTERACTION_TO_NEXT_PAINT} ms;`}
          {field.CUMULATIVE_LAYOUT_SHIFT_SCORE != null && ` CLS ${(field.CUMULATIVE_LAYOUT_SHIFT_SCORE / 100).toFixed(2)}.`}
        </p>
      )}
      {ops.length > 0 && (
        <>
          <h3 className="sub">Cơ hội tăng tốc trên điện thoại</h3>
          <table className="mini"><thead><tr><th>Việc cần làm</th><th style={{ width: '28%' }}>Ước tính tiết kiệm</th></tr></thead><tbody>
            {ops.map((o) => <tr key={o.id}><td>{PSI_OPPORTUNITIES[o.id] || o.title}</td><td>{(o.savings_ms / 1000).toFixed(1)} giây</td></tr>)}
          </tbody></table>
        </>
      )}
      {!ps.mobile || ps.mobile.error ? <p className="muted">Không lấy được dữ liệu PageSpeed cho lần kiểm tra này.</p> : null}
    </Section>
  );
}

function Pages({ seo }) {
  const pages = seo.pages || [];
  return (
    <Section no="05" title="Các trang đã kiểm tra">
      <p className="lead">{seo.stats?.pages_crawled || pages.length} trang được thu thập như cách Google đọc website (tôn trọng robots.txt); {seo.stats?.links_checked || 0} liên kết nội bộ đã được kiểm tra trạng thái.</p>
      <table className="mini"><thead><tr><th>Trang</th><th style={{ width: '40%' }}>Tiêu đề</th><th style={{ width: '9%' }}>Số từ</th><th style={{ width: '13%' }}>Index</th></tr></thead><tbody>
        {pages.map((p) => (
          <tr key={p.url}>
            <td className="mono" style={{ wordBreak: 'break-all' }}>{path(p.url).slice(0, 60)}</td>
            <td>{p.title ? p.title.slice(0, 70) : <span className="no">Thiếu tiêu đề</span>}</td>
            <td className={p.words < 250 ? 'no' : ''}>{p.words}</td>
            <td className={p.noindex ? 'no' : 'yes'}>{p.noindex ? 'noindex' : 'Cho phép'}</td>
          </tr>
        ))}
      </tbody></table>
    </Section>
  );
}

function SeoScope({ results, meta, seo }) {
  return (
    <Section no="06" title="Phạm vi và phương pháp">
      <table className="kv"><tbody>
        <tr><th>Website</th><td>{results.target}</td></tr>
        <tr><th>Thời điểm</th><td>{meta.date.toLocaleString('vi-VN')}</td></tr>
        <tr><th>Phạm vi</th><td>{seo.stats?.pages_crawled || 0} trang, {seo.stats?.links_checked || 0} liên kết nội bộ, tốc độ trang chủ trên điện thoại và máy tính</td></tr>
      </tbody></table>
      <h3 className="sub">Hạng mục đã kiểm tra</h3>
      <ul className="checklist">
        <li>Tốc độ và Core Web Vitals (LCP, CLS, TBT/INP)</li>
        <li>robots.txt, sitemap XML, noindex, canonical, HTTPS</li>
        <li>Tiêu đề, mô tả, H1, độ dài và trùng lặp giữa các trang</li>
        <li>Độ dày nội dung, ảnh thiếu mô tả alt</li>
        <li>Liên kết nội bộ hỏng và chuyển hướng</li>
        <li>Dữ liệu có cấu trúc schema.org, Open Graph</li>
      </ul>
      <h3 className="sub">Cách xếp hạng</h3>
      <p>Mỗi lĩnh vực bắt đầu từ 100 điểm và bị trừ theo mức độ vấn đề: nghiêm trọng 40, cao 20, trung bình 8, thấp 3. Xếp hạng không vượt quá D khi còn vấn đề nghiêm trọng, không vượt quá C khi còn vấn đề cao và không đạt A khi còn vấn đề trung bình.</p>
      <h3 className="sub">Giới hạn</h3>
      <p className="muted">Báo cáo đánh giá yếu tố kỹ thuật và nội dung trên trang tại một thời điểm. Thứ hạng thực tế còn phụ thuộc mức độ cạnh tranh từ khoá, liên kết từ website khác và chất lượng nội dung, cần được phân tích thêm trong buổi tư vấn.</p>
    </Section>
  );
}

export function buildSeoReportHtml(results, meta, previous) {
  const seo = results.seo || {};
  const a = analyzeSeo(seo, previous);
  const body = renderToStaticMarkup(
    <main>
      <Cover results={results} a={a} meta={meta} eyebrow="Báo cáo đánh giá SEO website" kicker="Xếp hạng SEO tổng thể"
        scanType="SEO kỹ thuật và nội dung" gradeText={SEO_GRADE_TEXT} />
      <SeoSummary a={a} seo={seo} />
      <ActionPlan a={a} />
      <Findings a={a} evidenceLabel="Trang bị ảnh hưởng" />
      <Speed seo={seo} />
      <Pages seo={seo} />
      <SeoScope results={results} meta={meta} seo={seo} />
      <Closing results={results} meta={meta} cta={SEO_CTA} />
    </main>
  );
  const { html, title } = wrapDocument(body, results.domain, meta.id, { file: 'Bao-cao-SEO', footer: 'Báo cáo SEO' });
  return { html, analysis: a, title };
}
