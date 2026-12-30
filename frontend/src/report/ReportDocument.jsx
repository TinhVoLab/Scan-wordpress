/* eslint-disable react-refresh/only-export-components -- static PDF renderer, not hot-reloaded UI */
import { renderToStaticMarkup } from 'react-dom/server';
import logoWhite from '../assets/xdmaic-logo-white.webp?inline';
import { analyze, GRADE_TEXT, NO_GRADE, NO_GRADE_TEXT, SEVERITY_ORDER, SEVERITY_VI } from './analyze';
import { BrandMark, QrCode } from './brand';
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

export const Severity = ({ s }) => <span className={`sev sev-${s}`}>{SEVERITY_VI[s] || s}</span>;

export function Section({ no, title, children, breakBefore = true }) {
  return (
    <section className={breakBefore ? 'page-break' : ''}>
      <header className="section-head">
        <span className="section-no">{no}</span>
        <h2 className="section-title">{title}</h2>
      </header>
      {children}
    </section>
  );
}

const COUNT_LABELS = [['critical', 'nghiêm trọng'], ['high', 'cao'], ['medium', 'trung bình'], ['low', 'thấp']];

export function Cover({ results, a, meta, eyebrow = 'Báo cáo đánh giá bảo mật website', kicker = 'Xếp hạng bảo mật tổng thể', scanType, gradeText = GRADE_TEXT }) {
  const full = results.scan_mode !== 'passive';
  const counts = COUNT_LABELS.filter(([s]) => a.counts[s]).map(([s, label]) => `${a.counts[s]} ${label}`).join('  ·  ');
  return (
    <div className="cover">
      <BrandMark className="cover-mark" />
      <div className="cover-top">
        <img className="cover-logo" src={logoWhite} alt="X-DMAIC" />
        <span className="cover-flag">Tài liệu mật</span>
      </div>
      <div className="cover-main">
        <div className="cover-eyebrow">{eyebrow}</div>
        <h1 className="cover-domain">{results.domain}</h1>
        {(meta.client || meta.clientLogo) && (
          <div className="cover-client-row">
            {meta.clientLogo && <span className="cover-client-logo"><img src={meta.clientLogo} alt="" /></span>}
            {meta.client && <div className="cover-client">Chuẩn bị cho <strong>{meta.client}</strong></div>}
          </div>
        )}
      </div>
      <div className="cover-bottom">
        <div className="cover-verdict">
          <div className={`cover-grade g-${a.overallGrade}`}>{a.overallGrade || NO_GRADE}</div>
          <div>
            <div className="cover-kicker">{kicker}{a.overallGrade ? `  ·  ${a.overallScore} / 100` : ''}</div>
            <div className="cover-verdict-text">{a.overallGrade ? gradeText[a.overallGrade] : NO_GRADE_TEXT}</div>
            <div className="cover-counts">{counts || 'Không phát hiện vấn đề đáng kể trong phần đã kiểm tra'}</div>
          </div>
        </div>
        <dl className="cover-meta">
          <div><dt>Mã báo cáo</dt><dd>{meta.id}</dd></div>
          <div><dt>Ngày đánh giá</dt><dd>{fmtDate(meta.date)}</dd></div>
          <div><dt>Loại đánh giá</dt><dd>{scanType || (full ? 'Toàn diện, có ủy quyền' : 'Thụ động, không xâm nhập')}</dd></div>
          <div><dt>Phạm vi</dt><dd>{results.target}</dd></div>
          <div><dt>Thực hiện bởi</dt><dd>{meta.preparedBy || COMPANY.name}</dd></div>
          <div><dt>Phiên bản</dt><dd>1.0</dd></div>
        </dl>
        <p className="cover-note">
          Tài liệu chỉ dành cho {meta.client || 'chủ sở hữu website'}. Không chia sẻ cho bên thứ ba khi chưa có sự đồng ý.
        </p>
      </div>
    </div>
  );
}

function ExecutiveSummary({ a }) {
  const sevs = SEVERITY_ORDER.filter((s) => s !== 'info');
  const counted = sevs.reduce((n, s) => n + a.counts[s], 0);
  return (
    <Section no="01" title="Tóm tắt điều hành" breakBefore={false}>
      <div className="verdict">
        <div>
          <div className={`verdict-grade g-${a.overallGrade}`}>{a.overallGrade || NO_GRADE}</div>
          {a.overallGrade && <div className="verdict-score">{a.overallScore}<span> / 100 điểm</span></div>}
          <p className="verdict-text">{a.overallGrade ? GRADE_TEXT[a.overallGrade] : NO_GRADE_TEXT}</p>
          {a.capped && <p className="verdict-cap">Xếp hạng bị giới hạn ở mức {a.overallGrade} vì còn lỗi mức {SEVERITY_VI[a.capped].toLowerCase()}.</p>}
        </div>
        <div>
          <div className="kicker">Phân bố {a.total} phát hiện theo mức độ</div>
          <div className="dist">
            {counted > 0 && sevs.filter((s) => a.counts[s]).map((s) => (
              <span key={s} className={`d-${s}`} style={{ flexGrow: a.counts[s] }} />
            ))}
          </div>
          <div className="legend">
            {sevs.map((s) => <span key={s}><Severity s={s} /><span className="count">{a.counts[s]}</span></span>)}
          </div>
          <div className="kicker">Điểm theo lĩnh vực</div>
          <table className="areas">
            <tbody>
              {a.areas.map((ar) => (
                <tr key={ar.id}>
                  <td className="area-name">{ar.name}</td>
                  {ar.measured ? (
                    <>
                      <td className="area-track"><div className="track"><i className={`b-${ar.grade}`} style={{ width: `${Math.max(ar.score, 2)}%` }} /></div></td>
                      <td className={`area-grade g-${ar.grade}`}>{ar.grade}</td>
                    </>
                  ) : <td className="area-gap" colSpan={2}>Chưa đánh giá được</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {a.gaps.length > 0 && (
        <div className="gaps">
          <h4>Hạng mục chưa đánh giá đầy đủ</h4>
          <p>Các mục sau không nên hiểu là an toàn:</p>
          <ul>{a.gaps.map((g) => <li key={g.id}><strong>{g.name}:</strong> {g.reason}{g.partial ? ' (chỉ kiểm tra được một phần)' : ''}.</li>)}</ul>
        </div>
      )}

      <h3 className="sub">Ba việc cần làm trước tiên</h3>
      {a.groups.length === 0 ? (
        <p>Không phát hiện vấn đề bảo mật đáng kể trong phạm vi đánh giá.</p>
      ) : (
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

export function ActionPlan({ a, no = '02' }) {
  return (
    <Section no={no} title="Kế hoạch hành động">
      {a.comparison && (
        <div className="progress">
          <h4>Tiến độ so với lần đánh giá {a.comparison.date ? `ngày ${fmtDate(new Date(a.comparison.date))}` : 'trước'}</h4>
          <div>
            <div className="progress-num ok">{a.comparison.fixed.length}<small>đã khắc phục</small></div>
            <ul>
              {a.comparison.fixed.slice(0, 3).map((t) => <li key={t}>{t}</li>)}
              {a.comparison.fixed.length > 3 && <li>và {a.comparison.fixed.length - 3} mục khác</li>}
            </ul>
          </div>
          <div>
            <div className="progress-num warn">{a.comparison.added.length}<small>phát sinh mới</small></div>
            <ul>
              {a.comparison.added.slice(0, 3).map((t) => <li key={t}>{t}</li>)}
              {a.comparison.added.length > 3 && <li>và {a.comparison.added.length - 3} mục khác</li>}
            </ul>
          </div>
          {a.comparison.prevGrade && a.overallGrade && (
            <div>
              <div className="progress-grades">
                <span className={`g-${a.comparison.prevGrade}`}>{a.comparison.prevGrade}</span>
                <span className="arrow">→</span>
                <span className={`g-${a.overallGrade}`}>{a.overallGrade}</span>
              </div>
              <ul style={{ listStyle: 'none', padding: 0 }}><li>Xếp hạng thay đổi</li></ul>
            </div>
          )}
        </div>
      )}
      <p className="lead">Các việc được sắp theo mức ưu tiên, kèm người phụ trách và thời gian ước tính để đội ngũ của bạn triển khai ngay. Cột cuối dùng để đánh dấu khi hoàn thành.</p>
      {a.plan.map((items, b) => items.length > 0 && (
        <div key={b} className="plan-block">
          <div className="plan-head">
            <span className={`plan-tag p${b + 1}`}>P{b + 1}</span>
            <h3>{PLAN_BUCKETS[b].title}</h3>
            <span className="muted">{PLAN_BUCKETS[b].note}</span>
          </div>
          <table className="plan">
            <thead><tr><th style={{ width: '9%' }}>Mã</th><th>Vấn đề</th><th style={{ width: '20%' }}>Phụ trách</th><th style={{ width: '11%' }}>Ước tính</th><th style={{ width: '15%' }}>Thời hạn</th><th style={{ width: '6%' }}>Xong</th></tr></thead>
            <tbody>
              {items.map((g) => (
                <tr key={g.ref}>
                  <td><span className="ref">{g.ref}</span></td>
                  <td className="issue"><Severity s={g.severity} />{g.titleVi}{g.evidences.length > 1 ? ` (${g.evidences.length} vị trí)` : ''}</td>
                  <td>{g.owner}</td>
                  <td>{g.effort}</td>
                  <td>{g.deadline}</td>
                  <td><span className="box" /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ))}
    </Section>
  );
}

export function Findings({ a, no = '03', evidenceLabel = 'Bằng chứng' }) {
  return (
    <Section no={no} title="Chi tiết phát hiện">
      {a.groups.map((g) => (
        <article key={g.ref} className="finding">
          <aside className="finding-aside">
            <span className="ref">{g.ref}</span>
            <Severity s={g.severity} />
            <dl>
              <dt>Phụ trách</dt><dd>{g.owner}</dd>
              <dt>Ước tính</dt><dd>{g.effort}</dd>
              <dt>Thời hạn</dt><dd>{g.deadline}</dd>
              {g.cwe_id && <><dt>Tham chiếu</dt><dd>{g.cwe_id}{g.cvss_score > 0 ? ` · CVSS ${g.cvss_score}` : ''}</dd></>}
            </dl>
          </aside>
          <div className="finding-main">
            <h3>{g.titleVi}</h3>
            <p>{g.impact}</p>
            <h4>Cách khắc phục</h4>
            <ol>{g.fix.map((s, i) => <li key={i}>{s}</li>)}</ol>
            {g.evidences.length > 0 && (
              <>
                <h4>{evidenceLabel}</h4>
                {g.evidences.slice(0, 5).map((e, i) => <code key={i} className="evidence">{String(e).slice(0, 240)}</code>)}
                {g.evidences.length > 5 && <p className="muted">Và {g.evidences.length - 5} vị trí khác.</p>}
              </>
            )}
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
  const components = results.cms?.components || [];
  const KIND_VI = { core: 'Mã nguồn', plugin: 'Plugin', theme: 'Theme' };
  return (
    <Section no="04" title="Hồ sơ kỹ thuật">
      <div className="two-col">
        <div>
          <h3 className="sub" style={{ marginTop: 0 }}>Mã hoá kết nối (TLS)</h3>
          <table className="kv"><tbody>
            <tr><th>Chứng chỉ hợp lệ</th><td>{ssl.certificate_valid ? 'Có' : results.coverage?.tls ? 'Không xác định' : 'Không'}</td></tr>
            <tr><th>Giao thức</th><td>{ssl.protocol_version || 'Không xác định'}</td></tr>
            <tr><th>Bộ mã hoá</th><td className="mono">{ssl.cipher_suite || 'Không xác định'}</td></tr>
            <tr><th>Hết hạn</th><td>{ssl.not_after || 'Không xác định'}{ssl.days_remaining ? ` (còn ${ssl.days_remaining} ngày)` : ''}</td></tr>
            {ssl.protocols && (
              <tr><th>Phiên bản hỗ trợ</th><td>
                {Object.entries(ssl.protocols).map(([label, on]) => {
                  const legacy = label === 'TLS 1.0' || label === 'TLS 1.1';
                  const cls = on == null ? '' : (on === legacy ? 'no' : 'yes');
                  return <div key={label} className={cls}>{label}: {on == null ? 'không xác định' : on ? 'bật' : 'tắt'}</div>;
                })}
              </td></tr>
            )}
          </tbody></table>
        </div>
        <div>
          <h3 className="sub" style={{ marginTop: 0 }}>Công nghệ nhận diện</h3>
          <p>{tech.length ? tech.join(' · ') : 'Không nhận diện được.'}</p>
          {cookies.length > 0 && (
            <>
              <h3 className="sub">Cookie</h3>
              <table className="mini"><thead><tr><th>Tên</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th></tr></thead><tbody>
                {cookies.slice(0, 8).map((c, i) => (
                  <tr key={i}>
                    <td className="mono">{String(c.raw || '').split('=')[0].slice(0, 28)}</td>
                    <td className={c.has_secure ? 'yes' : 'no'}>{c.has_secure ? 'Có' : 'Không'}</td>
                    <td className={c.has_httponly ? 'yes' : 'no'}>{c.has_httponly ? 'Có' : 'Không'}</td>
                    <td className={c.has_samesite ? 'yes' : 'no'}>{c.samesite_value || (c.has_samesite ? 'Có' : 'Không')}</td>
                  </tr>
                ))}
              </tbody></table>
            </>
          )}
        </div>
      </div>
      <h3 className="sub">Header bảo mật: {h.header_score || 0} / {h.max_score || 0} đạt</h3>
      <table className="mini"><thead><tr><th>Header</th><th style={{ width: '20%' }}>Trạng thái</th></tr></thead><tbody>
        {Object.keys(h.headers_present || {}).map((k) => <tr key={k}><td className="mono">{k}</td><td className="yes">Đã cấu hình</td></tr>)}
        {(h.headers_missing || []).map((k) => <tr key={k}><td className="mono">{k}</td><td className="no">Thiếu</td></tr>)}
      </tbody></table>
      {components.length > 0 && (
        <>
          <h3 className="sub">Kiểm kê thành phần WordPress</h3>
          <table className="mini"><thead><tr><th style={{ width: '14%' }}>Loại</th><th>Thành phần</th><th style={{ width: '16%' }}>Phiên bản</th><th style={{ width: '34%' }}>Đối chiếu lỗ hổng đã công bố</th></tr></thead><tbody>
            {components.map((c) => (
              <tr key={`${c.kind}-${c.slug}`}>
                <td>{KIND_VI[c.kind] || c.kind}</td>
                <td>{c.name}</td>
                <td className="mono">{c.version || 'Không công khai'}</td>
                <td className={c.vulnerabilities?.length ? 'no' : (c.version && c.checked !== false ? 'yes' : '')}>
                  {!c.version ? 'Chưa đối chiếu được (ẩn phiên bản)'
                    : c.vulnerabilities?.length ? `${c.vulnerabilities.length} lỗ hổng${c.fixed_in ? `, sửa ở bản ${c.fixed_in}` : ''}`
                    : c.checked === false ? 'Chưa tra cứu được dữ liệu lỗ hổng'
                    : 'Không có lỗ hổng đã biết'}
                </td>
              </tr>
            ))}
          </tbody></table>
        </>
      )}
      {roadmap.length > 0 && (
        <>
          <h3 className="sub">WordPress: hạng mục cần cải thiện</h3>
          <table className="mini"><thead><tr><th style={{ width: '18%' }}>Ưu tiên</th><th style={{ width: '32%' }}>Hạng mục</th><th>Khuyến nghị</th></tr></thead><tbody>
            {roadmap.map((r, i) => <tr key={i}><td><Severity s={String(r.priority).toLowerCase()} /></td><td>{r.title}</td><td>{r.remediation}</td></tr>)}
          </tbody></table>
        </>
      )}
    </Section>
  );
}

function Scope({ results, meta, a }) {
  const full = results.scan_mode !== 'passive';
  return (
    <Section no="05" title="Phạm vi, phương pháp và ủy quyền">
      <table className="kv"><tbody>
        <tr><th>Mục tiêu</th><td>{results.target}</td></tr>
        <tr><th>Thời điểm</th><td>{meta.date.toLocaleString('vi-VN')}</td></tr>
        <tr><th>Căn cứ ủy quyền</th><td>{meta.authorization || 'Theo yêu cầu kiểm tra của chủ sở hữu website.'}</td></tr>
        <tr><th>Loại đánh giá</th><td>{full ? 'Toàn diện: phân tích thụ động và kiểm thử chủ động có kiểm soát' : 'Thụ động: chỉ phân tích thông tin công khai'}</td></tr>
      </tbody></table>
      <h3 className="sub">Hạng mục thuộc phạm vi kiểm tra</h3>
      <ul className="checklist">
        <li>Chứng chỉ SSL/TLS, giao thức và bộ mã hoá</li>
        <li>Header bảo mật trình duyệt (HSTS, CSP, X-Frame-Options)</li>
        <li>Thuộc tính bảo mật của cookie và phiên đăng nhập</li>
        <li>Lộ thông tin máy chủ, công nghệ, khoá API trong JavaScript</li>
        {full && <li>Kiểm thử SQL Injection và Cross-Site Scripting có kiểm soát</li>}
        {full && <li>Tệp và đường dẫn nhạy cảm, cổng dịch vụ, phương thức HTTP</li>}
        {full && <li>Cấu hình bảo mật WordPress (nếu có)</li>}
      </ul>
      {a.gaps.length > 0 && <p>Chưa đánh giá đầy đủ: {a.gaps.map((g) => `${g.name} (${g.reason})`).join('; ')}.</p>}
      <h3 className="sub">Cách xếp hạng</h3>
      <p>Mỗi lĩnh vực bắt đầu từ 100 điểm và bị trừ theo mức độ phát hiện: nghiêm trọng 40, cao 20, trung bình 8, thấp 3. Xếp hạng không vượt quá D khi còn lỗi nghiêm trọng, không vượt quá C khi còn lỗi cao và không đạt A khi còn lỗi trung bình. Ngưỡng: A từ 90, B từ 80, C từ 65, D từ 50, F dưới 50. Lĩnh vực chưa đánh giá được không tính vào điểm.</p>
      <h3 className="sub">Giới hạn</h3>
      <p className="muted">Đánh giá tự động kết hợp rà soát chuyên gia tại một thời điểm, không thay thế kiểm thử xâm nhập thủ công toàn diện hay đánh giá quy trình nội bộ. Kết quả có thể thay đổi khi website được cập nhật. Các ánh xạ ISO 27001 và SOC 2 (nếu có) chỉ mang tính tham khảo, không phải chứng nhận tuân thủ.</p>
    </Section>
  );
}

// Booking QR goes to the existing x-dmaic.com register form; ref=xdscan pre-fills the
// website and tags the CRM lead with the report id (ASCII keeps the QR small).
export const bookingUrl = (results, meta, topic = 'review') => {
  const url = new URL('https://x-dmaic.com/register/');
  url.searchParams.set('ref', 'xdscan');
  url.searchParams.set('website', results.target || '');
  url.searchParams.set('ctx', `Booking ${topic} of report ${meta.id}`);
  return url.toString();
};

const SECURITY_CTA = {
  heading: 'Đặt lịch 30 phút trao đổi kết quả, miễn phí',
  lead: 'Chuyên gia X-DMAIC cùng đội ngũ của bạn đi qua từng phát hiện và thống nhất lộ trình khắc phục phù hợp ngân sách.',
  topic: 'review',
  services: [
    ['Khắc phục trọn gói', 'Đội ngũ X-DMAIC xử lý toàn bộ kế hoạch hành động và nghiệm thu bằng một lần đánh giá lại.'],
    ['Giám sát định kỳ', 'Đánh giá hằng tháng, theo dõi tiến độ và cảnh báo sớm khi phát sinh rủi ro mới.'],
    ['Tư vấn chuyên sâu', 'Kiểm thử xâm nhập thủ công, tăng cường bảo mật WordPress, chuẩn bị đánh giá tuân thủ.'],
  ],
};

export function Closing({ results, meta, cta = SECURITY_CTA }) {
  const { services } = cta;
  return (
    <section className="closing">
      <BrandMark className="closing-mark" mirrored />
      <img className="closing-logo" src={logoWhite} alt="X-DMAIC" />
      <div className="closing-body">
        <div>
          <div className="cover-eyebrow">Bước tiếp theo</div>
          <h2>{cta.heading}</h2>
          <p className="closing-lead">{cta.lead}</p>
          <div className="cta">
            <QrCode className="qr" text={bookingUrl(results, meta, cta.topic)} />
            <div>
              <div className="cta-title">Quét mã để đặt lịch</div>
              <div className="cta-sub">hoặc gọi {COMPANY.phones[0]}</div>
              <div className="cta-ref">Mã báo cáo {meta.id}</div>
            </div>
          </div>
        </div>
        <ol className="services">
          {services.map(([t, d], i) => (
            <li key={t}><span className="n">0{i + 1}</span><div><h3>{t}</h3><p>{d}</p></div></li>
          ))}
        </ol>
      </div>
      <div className="closing-foot">
        <div className="consultant">
          <div className="sign-line" />
          <div className="consultant-name">{meta.preparedBy || 'Đội ngũ X-DMAIC'}</div>
          <div className="consultant-title">{meta.preparedTitle || 'Chuyên gia tư vấn bảo mật'}, X-DMAIC</div>
        </div>
        <dl className="closing-contact">
          <div><dt>Website</dt><dd>{COMPANY.website}</dd></div>
          <div><dt>Email</dt><dd>{COMPANY.email}</dd></div>
          <div><dt>Hotline</dt><dd>{COMPANY.phones.map((ph) => <div key={ph}>{ph}</div>)}</dd></div>
        </dl>
      </div>
    </section>
  );
}

export function wrapDocument(body, domain, id, label) {
  // Domain comes from scan data: restrict it before using it in a CSS string or file name
  const safeDomain = String(domain || 'website').toLowerCase().replace(/[^a-z0-9.-]/g, '');
  const title = `${label.file}-${safeDomain}-${id}`;
  const footer = '"Be Vietnam Pro", -apple-system, Arial, sans-serif';
  const pageCss = `
@page {
  @bottom-left { font-family: ${footer}; content: "X-DMAIC  ·  ${label.footer} ${safeDomain}  ·  Tài liệu mật"; font-size: 7pt; color: oklch(0.62 0.015 262); }
  @bottom-right { font-family: ${footer}; content: counter(page) " / " counter(pages); font-size: 7pt; color: oklch(0.62 0.015 262); }
}
@page cover { @bottom-left { content: none; } @bottom-right { content: none; } }
@page closing { @bottom-left { content: none; } @bottom-right { content: none; } }`;
  const html = `<!doctype html><html lang="vi"><head><meta charset="utf-8"><title>${title}</title><style>${REPORT_CSS}${pageCss}</style></head><body>${body}</body></html>`;
  return { html, title };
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
      <Scope results={results} meta={meta} a={a} />
      <Closing results={results} meta={meta} />
    </main>
  );
  const { html, title } = wrapDocument(body, results.domain, meta.id, { file: 'Bao-cao-bao-mat', footer: 'Báo cáo bảo mật' });
  return { html, analysis: a, title };
}
