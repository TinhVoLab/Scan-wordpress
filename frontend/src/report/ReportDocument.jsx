/* eslint-disable react-refresh/only-export-components -- static PDF renderer, not hot-reloaded UI */
import { renderToStaticMarkup } from 'react-dom/server';
import logo from '../assets/xdmaic-logo.webp?inline';
import { analyze, GRADE_TEXT, SEVERITY_ORDER, SEVERITY_VI } from './analyze';
import { PLAN_BUCKETS } from './knowledge';
import { REPORT_CSS } from './reportStyles';

export const COMPANY = {
  name: 'X-DMAIC',
  website: 'x-dmaic.com',
  email: 'info@x-dmaic.com',
  phones: ['+84 394 877 577', '+84 967 896 567'],
};

const fmtDate = (d) => d.toLocaleDateString('vi-VN', { day: '2-digit', month: '2-digit', year: 'numeric' });

export function reportId(domain, date) {
  const ymd = date.toISOString().slice(0, 10).replace(/-/g, '');
  let h = 0;
  for (const ch of `${domain}${date.getTime()}`) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return `XDS-${ymd}-${h.toString(36).toUpperCase().slice(0, 5)}`;
}

const SeverityBadge = ({ s }) => <span className={`sev sev-${s}`}>{SEVERITY_VI[s] || s}</span>;
const GradeBadge = ({ g, size = 'lg' }) => <span className={`grade grade-${g} grade-${size}`}>{g}</span>;

function Section({ no, title, children, breakBefore = true }) {
  return (
    <section className={breakBefore ? 'page-break' : ''}>
      <h2 className="section-title"><span className="section-no">{no}</span>{title}</h2>
      {children}
    </section>
  );
}

function Cover({ results, a, meta }) {
  return (
    <div className="cover">
      <div className="cover-top">
        <img className="cover-logo" src={logo} alt="X-DMAIC" />
        <div className="confidential">TÀI LIỆU MẬT</div>
      </div>
      <div className="cover-main">
        <div className="eyebrow">Báo cáo đánh giá bảo mật website</div>
        <h1 className="cover-domain">{results.domain}</h1>
        {meta.client && <div className="cover-client">Khách hàng: <strong>{meta.client}</strong></div>}
        <div className="cover-grade">
          <GradeBadge g={a.overallGrade} />
          <div>
            <div className="cover-grade-label">Xếp hạng bảo mật tổng thể</div>
            <div className="cover-grade-text">{GRADE_TEXT[a.overallGrade]}</div>
          </div>
        </div>
      </div>
      <table className="cover-meta">
        <tbody>
          <tr><th>Mã báo cáo</th><td>{meta.id}</td><th>Ngày đánh giá</th><td>{fmtDate(meta.date)}</td></tr>
          <tr><th>Phạm vi</th><td>{results.target}</td><th>Loại đánh giá</th><td>{results.scan_mode === 'passive' ? 'Thụ động (không xâm nhập)' : 'Toàn diện (có ủy quyền)'}</td></tr>
          <tr><th>Thực hiện bởi</th><td>{meta.preparedBy || COMPANY.name}</td><th>Phiên bản</th><td>1.0</td></tr>
        </tbody>
      </table>
      <div className="cover-foot">
        Tài liệu chỉ dành cho {meta.client || 'chủ sở hữu website'}. Không chia sẻ cho bên thứ ba khi chưa có sự đồng ý.
      </div>
    </div>
  );
}

function ExecutiveSummary({ a }) {
  const top = a.groups.slice(0, 3);
  return (
    <Section no="01" title="Tóm tắt điều hành" breakBefore={false}>
      <div className="summary-grid">
        <div className="summary-grade">
          <GradeBadge g={a.overallGrade} />
          <div className="summary-score">{a.overallScore}<span>/100</span></div>
          <p>{GRADE_TEXT[a.overallGrade]}</p>
          {a.capped && <p className="capped">Xếp hạng bị giới hạn ở mức {a.overallGrade} do còn lỗi mức {SEVERITY_VI[a.capped]}.</p>}
        </div>
        <div>
          <div className="sev-row">
            {SEVERITY_ORDER.filter((s) => s !== 'info').map((s) => (
              <div key={s} className={`sev-tile sev-tile-${s}`}>
                <div className="sev-num">{a.counts[s]}</div>
                <div className="sev-label">{SEVERITY_VI[s]}</div>
              </div>
            ))}
          </div>
          <table className="areas">
            <tbody>
              {a.areas.map((ar) => (
                <tr key={ar.id}>
                  <td className="area-name">{ar.name}</td>
                  <td className="area-bar"><div className={`bar bar-${ar.grade}`} style={{ width: `${ar.score}%` }} /></td>
                  <td className="area-grade"><GradeBadge g={ar.grade} size="sm" /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <h3 className="sub">Ba việc cần làm trước tiên</h3>
      {top.length === 0 ? (
        <p>Không phát hiện vấn đề bảo mật đáng kể trong phạm vi đánh giá.</p>
      ) : (
        <ol className="top-actions">
          {top.map((g) => (
            <li key={g.ref}>
              <div className="top-head"><SeverityBadge s={g.severity} /> <strong>{g.titleVi}</strong> <span className="ref">{g.ref}</span></div>
              <div className="muted">{g.impact}</div>
            </li>
          ))}
        </ol>
      )}
      {a.comparison && (
        <div className="callout callout-progress">
          <h3>Tiến độ so với lần đánh giá {a.comparison.date ? `ngày ${fmtDate(new Date(a.comparison.date))}` : 'trước'}</h3>
          <div className="progress-cols">
            <div>
              <div className="progress-num ok">{a.comparison.fixed.length}</div>
              <div>vấn đề đã khắc phục</div>
              <ul>
                {a.comparison.fixed.slice(0, 3).map((t) => <li key={t}>{t}</li>)}
                {a.comparison.fixed.length > 3 && <li>… và {a.comparison.fixed.length - 3} mục khác</li>}
              </ul>
            </div>
            <div>
              <div className="progress-num warn">{a.comparison.added.length}</div>
              <div>vấn đề mới phát sinh</div>
              <ul>
                {a.comparison.added.slice(0, 3).map((t) => <li key={t}>{t}</li>)}
                {a.comparison.added.length > 3 && <li>… và {a.comparison.added.length - 3} mục khác</li>}
              </ul>
            </div>
            {a.comparison.prevGrade && (
              <div>
                <div className="progress-grade">
                  <GradeBadge g={a.comparison.prevGrade} size="sm" /> → <GradeBadge g={a.overallGrade} size="sm" />
                </div>
                <div>xếp hạng thay đổi</div>
              </div>
            )}
          </div>
        </div>
      )}

    </Section>
  );
}

function ActionPlan({ a }) {
  return (
    <Section no="02" title="Kế hoạch hành động">
      <p className="lead">Các vấn đề được sắp theo mức độ ưu tiên, kèm người phụ trách và thời gian ước tính để đội ngũ của bạn có thể triển khai ngay. Cột cuối dùng để theo dõi tiến độ.</p>
      {a.plan.map((items, b) => items.length > 0 && (
        <div key={b} className="plan-block">
          <h3 className={`plan-title plan-${b}`}>{PLAN_BUCKETS[b].title}<span>{PLAN_BUCKETS[b].note}</span></h3>
          <table className="plan">
            <thead><tr><th>Mã</th><th>Vấn đề</th><th>Phụ trách</th><th>Ước tính</th><th>Thời hạn</th><th>Xong</th></tr></thead>
            <tbody>
              {items.map((g) => (
                <tr key={g.ref}>
                  <td className="ref">{g.ref}</td>
                  <td><SeverityBadge s={g.severity} /> {g.titleVi}{g.evidences.length > 1 ? ` (${g.evidences.length} vị trí)` : ''}</td>
                  <td>{g.owner}</td>
                  <td className="nowrap">{g.effort}</td>
                  <td>{g.deadline}</td>
                  <td className="check">☐</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}
    </Section>
  );
}

function Findings({ a }) {
  return (
    <Section no="03" title="Chi tiết phát hiện">
      {a.groups.map((g) => (
        <article key={g.ref} className={`finding finding-${g.severity}`}>
          <header>
            <span className="ref">{g.ref}</span>
            <SeverityBadge s={g.severity} />
            <h3>{g.titleVi}</h3>
          </header>
          <div className="finding-body">
            <div className="kv"><div className="k">Ảnh hưởng</div><div className="v">{g.impact}</div></div>
            <div className="kv">
              <div className="k">Cách khắc phục</div>
              <div className="v"><ol>{g.fix.map((s, i) => <li key={i}>{s}</li>)}</ol></div>
            </div>
            {g.evidences.length > 0 && (
              <div className="kv">
                <div className="k">Bằng chứng</div>
                <div className="v">
                  {g.evidences.slice(0, 5).map((e, i) => <code key={i} className="evidence">{String(e).slice(0, 240)}</code>)}
                  {g.evidences.length > 5 && <div className="muted">… và {g.evidences.length - 5} vị trí khác.</div>}
                </div>
              </div>
            )}
            <div className="finding-meta">
              <span><b>Phụ trách:</b> {g.owner}</span>
              <span><b>Ước tính:</b> {g.effort}</span>
              <span><b>Thời hạn:</b> {g.deadline}</span>
              {g.cwe_id && <span><b>Tham chiếu:</b> {g.cwe_id}</span>}
              {g.cvss_score > 0 && <span><b>CVSS:</b> {g.cvss_score}</span>}
            </div>
            {g.localized && g.rawTitles[0] !== g.titleVi && (
              <div className="tech-note">Tên kỹ thuật: {[...new Set(g.rawTitles)].slice(0, 3).join(' · ')}</div>
            )}
          </div>
        </article>
      ))}
      {a.groups.length === 0 && <p>Không có phát hiện nào trong phạm vi đánh giá.</p>}
    </Section>
  );
}

function TechnicalProfile({ results }) {
  const ssl = results.ssl || {};
  const h = results.headers || {};
  const tech = results.recon?.technology_stack || [];
  const cookies = results.cookies || [];
  const roadmap = (results.cms?.improvement_roadmap || []).filter((r) => r.status === 'FAIL');
  return (
    <Section no="04" title="Hồ sơ kỹ thuật">
      <div className="two-col">
        <div>
          <h3 className="sub">Mã hoá kết nối (TLS)</h3>
          <table className="kvtable"><tbody>
            <tr><th>Chứng chỉ hợp lệ</th><td>{ssl.certificate_valid ? 'Có' : 'Không'}</td></tr>
            <tr><th>Giao thức</th><td>{ssl.protocol_version || '—'}</td></tr>
            <tr><th>Bộ mã hoá</th><td className="mono">{ssl.cipher_suite || '—'}</td></tr>
            <tr><th>Hết hạn</th><td>{ssl.not_after || '—'}{ssl.days_remaining ? ` (còn ${ssl.days_remaining} ngày)` : ''}</td></tr>
          </tbody></table>
        </div>
        <div>
          <h3 className="sub">Công nghệ nhận diện</h3>
          <p>{tech.length ? tech.join(' · ') : 'Không nhận diện được.'}</p>
          <h3 className="sub">Cookie ({cookies.length})</h3>
          <table className="mini"><thead><tr><th>Tên</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th></tr></thead><tbody>
            {cookies.slice(0, 8).map((c, i) => (
              <tr key={i}><td className="mono">{String(c.raw || '').split('=')[0].slice(0, 28)}</td><td>{c.has_secure ? '✓' : '✗'}</td><td>{c.has_httponly ? '✓' : '✗'}</td><td>{c.samesite_value || (c.has_samesite ? '✓' : '✗')}</td></tr>
            ))}
          </tbody></table>
        </div>
      </div>
      <h3 className="sub">Header bảo mật ({h.header_score || 0}/{h.max_score || 0})</h3>
      <table className="mini"><thead><tr><th>Header</th><th>Trạng thái</th></tr></thead><tbody>
        {Object.keys(h.headers_present || {}).map((k) => <tr key={k}><td className="mono">{k}</td><td className="ok">Có</td></tr>)}
        {(h.headers_missing || []).map((k) => <tr key={k}><td className="mono">{k}</td><td className="bad">Thiếu</td></tr>)}
      </tbody></table>
      {roadmap.length > 0 && (
        <>
          <h3 className="sub">Đánh giá WordPress — hạng mục cần cải thiện</h3>
          <table className="mini"><thead><tr><th>Ưu tiên</th><th>Hạng mục</th><th>Khuyến nghị</th></tr></thead><tbody>
            {roadmap.map((r, i) => <tr key={i}><td><SeverityBadge s={String(r.priority).toLowerCase()} /></td><td>{r.title}</td><td>{r.remediation}</td></tr>)}
          </tbody></table>
        </>
      )}
    </Section>
  );
}

function Scope({ results, meta }) {
  const full = results.scan_mode !== 'passive';
  return (
    <Section no="05" title="Phạm vi, phương pháp & ủy quyền">
      <table className="kvtable"><tbody>
        <tr><th>Mục tiêu</th><td>{results.target}</td></tr>
        <tr><th>Thời điểm</th><td>{meta.date.toLocaleString('vi-VN')}</td></tr>
        <tr><th>Ủy quyền</th><td>{meta.authorization || 'Theo yêu cầu kiểm tra của chủ sở hữu website.'}</td></tr>
        <tr><th>Loại đánh giá</th><td>{full ? 'Toàn diện: thụ động + kiểm thử chủ động có kiểm soát' : 'Thụ động: chỉ phân tích thông tin công khai'}</td></tr>
      </tbody></table>
      <h3 className="sub">Hạng mục đã kiểm tra</h3>
      <ul className="checklist">
        <li>Chứng chỉ SSL/TLS, giao thức và bộ mã hoá</li>
        <li>Header bảo mật trình duyệt (HSTS, CSP, X-Frame-Options…)</li>
        <li>Thuộc tính bảo mật của cookie và phiên đăng nhập</li>
        <li>Lộ thông tin máy chủ, công nghệ, khoá API trong mã JavaScript</li>
        {full && <li>Kiểm thử SQL Injection và Cross-Site Scripting có kiểm soát</li>}
        {full && <li>Dò tệp/đường dẫn nhạy cảm, cổng dịch vụ, phương thức HTTP</li>}
        {full && <li>Đánh giá cấu hình bảo mật WordPress (nếu có)</li>}
      </ul>
      <h3 className="sub">Cách xếp hạng</h3>
      <p>Mỗi lĩnh vực bắt đầu từ 100 điểm và bị trừ theo mức độ phát hiện (Nghiêm trọng −40, Cao −20, Trung bình −8, Thấp −3). Xếp hạng tổng thể không vượt quá D nếu có lỗi Nghiêm trọng và không vượt quá C nếu có lỗi Cao. A ≥ 90 · B ≥ 80 · C ≥ 65 · D ≥ 50 · F &lt; 50.</p>
      <h3 className="sub">Giới hạn</h3>
      <p className="muted">Đánh giá tự động kết hợp rà soát chuyên gia tại một thời điểm, không thay thế kiểm thử xâm nhập thủ công toàn diện hay đánh giá quy trình nội bộ. Kết quả có thể thay đổi khi website được cập nhật. Các ánh xạ ISO 27001/SOC 2 (nếu có) chỉ mang tính tham khảo, không phải chứng nhận tuân thủ.</p>
    </Section>
  );
}

function Contact() {
  return (
    <section className="page-break contact">
      <img className="contact-logo" src={logo} alt="X-DMAIC" />
      <h2>Đồng hành cùng bạn sau báo cáo</h2>
      <div className="services">
        <div><h3>Khắc phục trọn gói</h3><p>Đội ngũ X-DMAIC xử lý toàn bộ kế hoạch hành động và nghiệm thu bằng một lần đánh giá lại.</p></div>
        <div><h3>Giám sát định kỳ</h3><p>Đánh giá hằng tháng, theo dõi tiến độ và cảnh báo sớm khi phát sinh rủi ro mới.</p></div>
        <div><h3>Tư vấn chuyên sâu</h3><p>Kiểm thử xâm nhập thủ công, tăng cường bảo mật WordPress, chuẩn bị đánh giá tuân thủ.</p></div>
      </div>
      <div className="contact-box">
        <div><b>Website</b> {COMPANY.website}</div>
        <div><b>Email</b> {COMPANY.email}</div>
        <div><b>Hotline</b> {COMPANY.phones.join(' · ')}</div>
      </div>
    </section>
  );
}

export function buildReportHtml(results, meta, previous) {
  const a = analyze(results, previous);
  const body = renderToStaticMarkup(
    <main>
      <Cover results={results} a={a} meta={meta} />
      <ExecutiveSummary a={a} />
      <ActionPlan a={a} />
      <Findings a={a} />
      <TechnicalProfile results={results} />
      <Scope results={results} meta={meta} />
      <Contact />
    </main>
  );
  // Domain comes from scan data: restrict it before using it in a CSS string or file name
  const safeDomain = String(results.domain || 'website').toLowerCase().replace(/[^a-z0-9.-]/g, '');
  const title = `Bao-cao-bao-mat-${safeDomain}-${meta.id}`;
  const pageCss = `
@page {
  @bottom-left { font-family: -apple-system, "Segoe UI", Roboto, Arial, sans-serif; content: "X-DMAIC  ·  Báo cáo bảo mật ${safeDomain}  ·  Tài liệu mật"; font-size: 7.5pt; color: #868e96; }
  @bottom-right { font-family: -apple-system, "Segoe UI", Roboto, Arial, sans-serif; content: "Trang " counter(page) " / " counter(pages); font-size: 7.5pt; color: #868e96; }
}
@page :first { @bottom-left { content: none; } @bottom-right { content: none; } }`;
  const html = `<!doctype html><html lang="vi"><head><meta charset="utf-8"><title>${title}</title><style>${REPORT_CSS}${pageCss}</style></head><body>${body}</body></html>`;
  return { html, analysis: a, title };
}
