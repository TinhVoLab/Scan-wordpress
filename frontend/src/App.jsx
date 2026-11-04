import { useState, useEffect, useRef } from 'react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { Terminal, FileText, ChevronLeft, Download } from 'lucide-react';
import { areaNameOf } from './report/areas';
import './index.css';

// Visitors who want the full report register on x-dmaic.com; the register page reads
// ?ref=xdscan&website=&ctx= and attaches the scan summary to the CRM lead (wa_crm_context).
const LEAD_URL = import.meta.env.VITE_LEAD_URL || 'https://x-dmaic.com/register/';
const SEVERITY_COLORS = {
  critical: 'var(--terminal-red)',
  high: 'var(--terminal-red)',
  medium: 'var(--terminal-yellow)',
  low: 'var(--terminal-green)',
  info: '#888',
};

const buildLeadUrl = (r) => {
  const c = r.severity_counts || {};
  const ctx = [
    `XD-Scan ${new Date().toISOString().slice(0, 10)}`,
    r.domain,
    `Risk ${r.risk_rating}`,
    `${c.critical || 0} critical/${c.high || 0} high/${c.medium || 0} medium/${c.low || 0} low`,
    `SEO ${r.seo_score ?? '-'}/100${r.seo_grade ? ` (${r.seo_grade})` : ''}`,
    `Headers ${r.header_score}`,
    ...(r.top_areas || []).map((a) => `${areaNameOf(a.category)} (${a.count})`),
  ].join(' | ').slice(0, 480);
  const url = new URL(LEAD_URL);
  url.searchParams.set('ref', 'xdscan');
  url.searchParams.set('website', r.target || '');
  url.searchParams.set('ctx', ctx);
  return url.toString();
};

function LeadTeaser({ results }) {
  const c = results.severity_counts || {};
  return (
    <div className="results-grid">
      <div className="stat-card">
        <span className="stat-title">Mức rủi ro bảo mật</span>
        <div style={{ fontSize: '18px', color: SEVERITY_COLORS[results.risk_rating?.toLowerCase()] || 'var(--terminal-green)' }}>
          {results.risk_rating}
        </div>
        <div style={{ fontSize: '12px', color: '#888' }}>
          {c.critical || 0} nghiêm trọng · {c.high || 0} cao · {c.medium || 0} trung bình · {c.low || 0} thấp
        </div>
      </div>
      <div className="stat-card">
        <span className="stat-title">Chỉ số nhanh</span>
        <div style={{ fontSize: '13px', lineHeight: '1.8' }}>
          SSL/TLS: {results.tls_valid ? 'Hợp lệ' : 'Có vấn đề'}<br />
          Security headers: {results.header_score}<br />
          SEO: {results.seo_score ?? '-'}/100{results.seo_grade ? ` (hạng ${results.seo_grade})` : ''}
        </div>
      </div>
      <div className="stat-card">
        <span className="stat-title">Nhóm cần chú ý</span>
        {(results.top_areas || []).map((a, i) => (
          <div key={i} style={{ fontSize: '12px', margin: '4px 0' }}>
            <span style={{ color: SEVERITY_COLORS[a.severity] || '#888' }}>[{(a.severity || '').toUpperCase()}]</span> {areaNameOf(a.category)}: {a.count} vấn đề
          </div>
        ))}
        {results.total_findings > 0 && (
          <div style={{ fontSize: '12px', color: '#888' }}>
            Chi tiết từng lỗi chỉ gửi cho chủ website sau khi xác minh.
          </div>
        )}
      </div>
      <div className="stat-card">
        <span className="stat-title">Báo cáo đầy đủ</span>
        <div style={{ fontSize: '12px', color: '#888', marginBottom: '8px' }}>
          Chi tiết từng lỗi, mức độ ảnh hưởng và hướng dẫn khắc phục, do chuyên gia X-DMAIC gửi bạn miễn phí.
        </div>
        <a className="action-btn" href={buildLeadUrl(results)} target="_blank" rel="noopener noreferrer">
          NHẬN BÁO CÁO & TƯ VẤN MIỄN PHÍ
        </a>
        <div style={{ fontSize: '11px', color: '#666', marginTop: '8px' }}>
          Kiểm tra thụ động: chỉ phân tích thông tin công khai, không tấn công thử website.
        </div>
      </div>
    </div>
  );
}

function App() {
  const [logs, setLogs] = useState([
    { type: 'INFO', message: 'XD-Scan Industrial Terminal v2.1.0' },
    { type: 'INFO', message: 'Ready for Authorized Security & SEO Audit.' }
  ]);
  const [input, setInput] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [results, setResults] = useState(null);
  const [view, setView] = useState('terminal'); // 'terminal', 'security', 'seo', 'full', 'inventory', 'compliance'
  const scrollRef = useRef(null);
  const fullResults = results && !results.summary_only;
  const [exportForm, setExportForm] = useState(null); // null = dialog closed
  const [exporting, setExporting] = useState(false);
  // Scan waiting for the operator's authorization reference (full) or the visitor's consent (passive)
  const [pending, setPending] = useState(null);
  const lastAuthorization = useRef('');
  const ws = useRef(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [logs, view]);

  const addLog = (level, message) => {
    setLogs(prev => [...prev, { type: level, message }]);
  };

  const connectWS = (url, config, consent, retries = 3) => {
    return new Promise((resolve, reject) => {
      const attempt = (n) => {
        const sock = new WebSocket(config.wsUrl);
        const timeout = setTimeout(() => {
          sock.close();
          if (n > 0) {
            addLog('WARN', `Connecting to backend... (${retries - n + 1}/${retries})`);
            setTimeout(() => attempt(n - 1), 1000);
          } else {
            addLog('CRIT', 'WebSocket connection failed. Ensure backend is running.');
            reject(new Error('Connection failed'));
          }
        }, 4000);
        sock.onopen = () => {
          clearTimeout(timeout);
          sock.send(JSON.stringify({
            url,
            mode: config.mode,
            token: config.token,
            id_token: config.idToken,
            app_check: config.appCheck,
            ...consent,
          }));
          resolve(sock);
        };
        sock.onerror = () => {
          clearTimeout(timeout);
          sock.close();
          if (n > 0) {
            setTimeout(() => attempt(n - 1), 1000);
          } else {
            addLog('CRIT', 'WebSocket connection failed. Ensure backend is running.');
            reject(new Error('Connection failed'));
          }
        };
      };
      attempt(retries);
    });
  };

  // Web users sign in with Google (`/login`); the backend verifies the Firebase ID token.
  // `/key <value>` remains as an operator fallback, kept only for this tab session.
  // Never hardcode keys: anything in the bundle is public.
  // Firebase is loaded lazily so the desktop build never pulls it in.
  const firebase = () => import('./firebase');
  const KEY_STORAGE = 'xdscan_access_key';
  const getStoredKey = () => {
    try { return sessionStorage.getItem(KEY_STORAGE) || ''; } catch { return ''; }
  };
  const storeKey = (value) => {
    try { sessionStorage.setItem(KEY_STORAGE, value); } catch { /* storage unavailable */ }
  };

  const getConfig = async () => ({ ...(await getEndpoint()), ...(await getCredentials()) });

  const getCredentials = async () => {
    // Desktop: the endpoint config already carries the per-launch token
    if (window.backend) return { mode: 'full' };
    const token = getStoredKey();
    let idToken = '';
    let appCheck = '';
    try {
      const fb = await firebase();
      idToken = await fb.getIdToken().catch(() => '');
      appCheck = await fb.getAppCheckToken().catch(() => '');
    } catch { /* Firebase SDK unreachable */ }
    // Team (key or sign-in) gets the full scan; visitors get the free passive scan
    return { token, idToken, appCheck, mode: token || idToken ? 'full' : 'passive' };
  };

  const getEndpoint = async () => {
    // 1. Electron Desktop Environment (random per-launch token from main process)
    if (window.backend) {
      return window.backend.getConfig();
    }

    const host = window.location.host;

    // 2. Local Vite Development (localhost / 127.0.0.1)
    if (host.includes('localhost') || host.includes('127.0.0.1')) {
      return { wsUrl: 'ws://127.0.0.1:8000/ws/scan' };
    }

    // 3. Cloud Production (Direct to Cloud Run URL or fallback to host)
    const envBackend = import.meta.env.VITE_BACKEND_URL || window.BACKEND_URL;
    if (envBackend) {
      const cleanUrl = envBackend.replace(/^http/, 'ws').replace(/\/+$/, '');
      const wsUrl = cleanUrl.endsWith('/ws/scan') ? cleanUrl : `${cleanUrl}/ws/scan`;
      return { wsUrl };
    }

    const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    return { wsUrl: `${wsProto}//${host}/ws/scan` };
  };

  // Nothing is sent to the target before the operator gives an authorization reference
  // (full scan) or the visitor confirms they may check the site (free passive check)
  const requestScan = async (url) => {
    if (!url) return;
    const config = await getConfig();
    if (config.mode === 'full') {
      setPending({ url, config, step: 'authorization' });
      addLog('WARN', `Quét đầy đủ gửi request kiểm thử tới ${url}. Nhập căn cứ ủy quyền bằng văn bản của chủ website (mã phiếu đăng ký, số hợp đồng), hoặc "huỷ".`);
    } else {
      setPending({ url, config, step: 'consent' });
      addLog('WARN', `Bạn là chủ sở hữu hoặc được ủy quyền kiểm tra ${url}? Gõ "c" để xác nhận, "k" để huỷ.`);
    }
  };

  const answerPending = (answer) => {
    const { url, config, step } = pending;
    const value = answer.trim();
    if (/^(huỷ|hủy|huy|cancel|k|không|khong|n|no)$/i.test(value)) {
      setPending(null);
      addLog('INFO', 'Đã huỷ lượt quét.');
      return;
    }
    if (step === 'authorization') {
      if (value.length < 3 || value.length > 200) {
        addLog('WARN', 'Căn cứ ủy quyền cần từ 3 đến 200 ký tự.');
        return;
      }
      setPending(null);
      lastAuthorization.current = value;
      addLog('PASS', `Căn cứ ủy quyền: ${value}`);
      startScan(url, config, { authorization: { confirmed: true, reference: value } });
    } else if (/^(c|có|co|y|yes)$/i.test(value)) {
      setPending(null);
      startScan(url, config, { consent: true });
    } else {
      addLog('WARN', 'Gõ "c" để xác nhận hoặc "k" để huỷ.');
    }
  };

  const startScan = async (url, config, consent) => {
    setIsScanning(true);
    setScanProgress(0);
    setResults(null);
    setView('terminal');
    addLog('SCAN', config.mode === 'passive'
      ? `Initiating free passive security check for: ${url}...`
      : `Initiating full security scan for: ${url}...`);

    try {
      ws.current = await connectWS(url, config, consent);
      let finished = false;

      ws.current.onmessage = (event) => {
        const data = JSON.parse(event.data);
        
        if (data.type === 'log') {
          addLog(data.level, data.message);
          const match = data.message.match(/Phase (\d+)\/12/);
          if (match) {
            setScanProgress((parseInt(match[1]) / 12) * 100);
          }
        } else if (data.type === 'done') {
          addLog('PASS', 'Full Security & SEO Audit Completed.');
          setScanProgress(100);
          setResults(data.results);
          setIsScanning(false);
          finished = true;
          ws.current.close();
        } else if (data.type === 'error') {
          addLog('CRIT', `Error: ${data.message}`);
          setIsScanning(false);
          finished = true;
          ws.current.close();
        }
      };

      // A server restart or proxy timeout closes the socket without an error frame
      ws.current.onclose = () => {
        if (finished) return;
        finished = true;
        addLog('CRIT', 'WebSocket connection lost during scan.');
        setIsScanning(false);
      };
    } catch {
      setIsScanning(false);
    }
  };

  const handleKeyDown = (e) => {
    if (e.key === 'Enter' && !isScanning && pending) {
      addLog('INFO', `> ${input}`);
      answerPending(input);
      setInput('');
      return;
    }
    if (e.key === 'Enter' && !isScanning) {
      const url = input.trim();
      if (url === '/login') {
        setInput('');
        firebase()
          .then(({ login }) => login())
          .then((user) => addLog('PASS', `Signed in as ${user.email}`))
          .catch((err) => addLog('CRIT', `Sign-in failed: ${err.code || err.message}`));
        return;
      }
      if (url.startsWith('/pagespeed')) {
        const key = url.slice(10).trim();
        setInput('');
        if (!window.backend?.setSetting) {
          addLog('WARN', 'Lệnh /pagespeed chỉ dùng trong ứng dụng desktop.');
        } else if (!key) {
          addLog('WARN', 'Cách dùng: /pagespeed <Google PageSpeed API key>');
        } else {
          window.backend.setSetting('pagespeedApiKey', key)
            .then(() => addLog('PASS', 'Đã lưu PageSpeed API key. Lần quét tới sẽ đo Core Web Vitals.'))
            .catch(() => addLog('CRIT', 'Không lưu được PageSpeed API key.'));
        }
        return;
      }
      if (url === '/logout') {
        setInput('');
        storeKey('');
        firebase()
          .then(({ logout }) => logout())
          .then(() => addLog('INFO', 'Signed out.'))
          .catch(() => addLog('WARN', 'Sign-out failed.'));
        return;
      }
      if (url.startsWith('/key')) {
        const key = url.slice(4).trim();
        if (key) {
          storeKey(key);
          addLog('PASS', 'Access key saved for this session.');
        } else {
          addLog('WARN', 'Usage: /key <your-access-key>');
        }
        setInput('');
        return;
      }
      if (url) {
        requestScan(url);
        setInput('');
      }
    }
  };

  const getLogClass = (type) => {
    switch (type) {
      case 'INFO': return 'log-info';
      case 'PASS': return 'log-pass';
      case 'WARN': return 'log-warn';
      case 'CRIT': return 'log-crit';
      case 'SCAN': return 'log-scan';
      default: return '';
    }
  };

  const downloadReport = (type = 'security') => {
    if (!results) return;
    const reportKey = `report_${type.toLowerCase()}`;
    const content = results[reportKey];
    if (!content) return;
    
    const element = document.createElement("a");
    const file = new Blob([content], {type: 'text/markdown'});
    element.href = URL.createObjectURL(file);
    element.download = `websec_report_${results.domain}_${type.toUpperCase()}.md`;
    document.body.appendChild(element);
    element.click();
  };

  const openExport = (kind = 'security') => {
    let preparedBy = '';
    let preparedTitle = '';
    try {
      preparedBy = localStorage.getItem('xdscan_prepared_by') || '';
      preparedTitle = localStorage.getItem('xdscan_prepared_title') || '';
    } catch { /* storage unavailable */ }
    setExportForm({ kind, client: '', authorization: lastAuthorization.current, preparedBy, preparedTitle, clientLogo: '' });
  };

  // Client logo for the cover: raster formats only (no SVG), small enough to embed
  const loadClientLogo = (file) => {
    if (!file) return;
    if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type) || file.size > 1024 * 1024) {
      addLog('WARN', 'Logo khách hàng cần là PNG, JPG hoặc WebP, tối đa 1 MB.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => setExportForm((f) => ({ ...f, clientLogo: String(reader.result) }));
    reader.readAsDataURL(file);
  };

  const exportPdf = async () => {
    setExporting(true);
    try {
      // Loaded on demand: react-dom/server and the report stylesheet are only needed here
      const seoReport = exportForm.kind === 'seo';
      const { buildReportHtml, reportId } = await import('./report/ReportDocument');
      const build = seoReport ? (await import('./report/SeoReportDocument')).buildSeoReportHtml : buildReportHtml;
      const date = new Date();
      const meta = { ...exportForm, date, id: reportId(results.domain, date) };
      try {
        localStorage.setItem('xdscan_prepared_by', exportForm.preparedBy);
        localStorage.setItem('xdscan_prepared_title', exportForm.preparedTitle);
      } catch { /* storage unavailable */ }
      const previous = window.backend?.getLastScan ? await window.backend.getLastScan(results.domain, exportForm.kind) : null;
      const { html, analysis, title } = build(results, meta, previous);

      if (window.backend?.exportPdf) {
        const res = await window.backend.exportPdf(html, title);
        if (res.saved) {
          // The delivered report becomes the baseline for the next assessment's progress section
          await window.backend.saveScan(results.domain, {
            kind: exportForm.kind,
            savedAt: date.toISOString(),
            reportId: meta.id,
            client: meta.client,
            grade: analysis.overallGrade,
            ...(seoReport
              ? { issues: analysis.groups.map((g) => ({ id: g.id, titleVi: g.titleVi })) }
              : { findings: results.findings.map((f) => ({ title: f.title, severity: f.severity, category: f.category })) }),
          });
          addLog('PASS', `Đã xuất báo cáo ${meta.id} (xếp hạng ${analysis.overallGrade}): ${res.filePath}`);
        }
      } else {
        const w = window.open('', '_blank');
        w.document.write(html);
        w.document.close();
        w.print();
      }
      setExportForm(null);
    } catch (err) {
      addLog('CRIT', `Xuất báo cáo thất bại: ${err.message}`);
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="terminal-container">
      {exportForm && (
        <div className="modal-backdrop" onClick={() => !exporting && setExportForm(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h3>Xuất báo cáo PDF cho khách hàng</h3>
            <label>
              Loại báo cáo
              <select value={exportForm.kind} onChange={(e) => setExportForm({ ...exportForm, kind: e.target.value })}>
                <option value="security">Đánh giá bảo mật</option>
                <option value="seo">Đánh giá SEO</option>
              </select>
            </label>
            <label>
              Khách hàng
              <input autoFocus value={exportForm.client} placeholder="Công ty TNHH ABC"
                onChange={(e) => setExportForm({ ...exportForm, client: e.target.value })} />
            </label>
            <label>
              Căn cứ ủy quyền kiểm tra
              <input value={exportForm.authorization} placeholder="Phiếu đăng ký x-dmaic.com ngày 16/10/2026"
                onChange={(e) => setExportForm({ ...exportForm, authorization: e.target.value })} />
            </label>
            <label>
              Người thực hiện
              <input value={exportForm.preparedBy} placeholder="Nguyễn Văn A"
                onChange={(e) => setExportForm({ ...exportForm, preparedBy: e.target.value })} />
            </label>
            <label>
              Chức danh
              <input value={exportForm.preparedTitle} placeholder="Chuyên gia tư vấn bảo mật"
                onChange={(e) => setExportForm({ ...exportForm, preparedTitle: e.target.value })} />
            </label>
            <label>
              Logo khách hàng (tuỳ chọn)
              <input type="file" accept="image/png,image/jpeg,image/webp"
                onChange={(e) => loadClientLogo(e.target.files?.[0])} />
            </label>
            <div className="modal-actions">
              <button className="action-btn" disabled={exporting} onClick={() => setExportForm(null)}>HUỶ</button>
              <button className="action-btn primary" disabled={exporting} onClick={exportPdf}>
                <Download size={12} /> {exporting ? 'ĐANG TẠO…' : 'XUẤT PDF'}
              </button>
            </div>
          </div>
        </div>
      )}
      <header className="terminal-header">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <pre style={{ fontSize: '10px', lineHeight: '1', color: 'var(--terminal-green)', margin: 0 }}>
{`
 ██╗  ██╗██████╗      ███████╗ ██████╗ █████╗ ███╗   ██╗
 ╚██╗██╔╝██╔══██╗     ██╔════╝██╔════╝██╔══██╗████╗  ██║
  ╚███╔╝ ██║  ██║     ███████╗██║     ███████║██╔██╗ ██║
  ██╔██╗ ██║  ██║     ╚════██║██║     ██╔══██║██║╚██╗██║
 ██╔╝ ██╗██████╔╝     ███████║╚██████╗██║  ██║██║ ╚████║
 ╚═╝  ╚═╝╚═════╝      ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
 Security Assessment Terminal v2.0 | Developed by Tinh Vo Digital
`}
          </pre>
          <div className="status-badge">
            <span className="pulse"></span> ONLINE
          </div>
        </div>
      </header>

      <nav className="terminal-nav">
        <button 
          className={`nav-btn ${view === 'terminal' ? 'active' : ''}`}
          onClick={() => setView('terminal')}
        >
          <Terminal size={14} /> TERMINAL
        </button>
        {fullResults && (
          <button 
            className={`nav-btn ${view === 'security' ? 'active' : ''}`}
            onClick={() => setView('security')}
          >
            <FileText size={14} /> SECURITY AUDIT
          </button>
        )}
        {fullResults && (
          <button 
            className={`nav-btn ${view === 'compliance' ? 'active' : ''}`}
            onClick={() => setView('compliance')}
          >
            <FileText size={14} /> COMPLIANCE
          </button>
        )}
        {fullResults && (
          <button 
            className={`nav-btn ${view === 'inventory' ? 'active' : ''}`}
            onClick={() => setView('inventory')}
          >
            <FileText size={14} /> ASSETS
          </button>
        )}
        {fullResults && (
          <button 
            className={`nav-btn ${view === 'seo' ? 'active' : ''}`}
            onClick={() => setView('seo')}
          >
            <FileText size={14} /> SEO AUDIT
          </button>
        )}
        {fullResults && (
          <button 
            className={`nav-btn ${view === 'full' ? 'active' : ''}`}
            onClick={() => { setView('full'); }}
          >
            <FileText size={14} /> FULL REPORT
          </button>
        )}
      </nav>

      <main className="terminal-content" ref={scrollRef}>
        {view === 'terminal' ? (
          <div className="terminal-output">
            {logs.map((log, i) => (
              <div key={i} className={`log-entry ${getLogClass(log.type)}`}>
                <span className="timestamp">[{new Date().toLocaleTimeString()}]</span>{' '}
                <span className="level">[{log.type}]</span> {log.message}
              </div>
            ))}
            
            {results?.summary_only && <LeadTeaser results={results} />}

            {fullResults && (
              <div className="results-grid">
                <div className="stat-card">
                  <span className="stat-title">Security Risk</span>
                  <div style={{ fontSize: '18px', color: results.findings.length > 5 ? 'var(--terminal-red)' : 'var(--terminal-green)' }}>
                    {results.findings.length > 5 ? 'HIGH' : 'LOW'}
                  </div>
                  <button className="action-btn" onClick={() => setView('terminal')}>
                     {results.findings.length} Findings
                  </button>
                </div>
                <div className="stat-card">
                  <span className="stat-title">SEO Score</span>
                  <div style={{ fontSize: '18px', color: ['D', 'F'].includes(results.seo.grade) ? 'var(--terminal-red)' : (results.seo.grade === 'C' ? 'var(--terminal-yellow)' : 'var(--terminal-green)') }}>
                    {results.seo.score}/100{results.seo.grade ? ` · ${results.seo.grade}` : ''}
                  </div>
                  <button className="action-btn" onClick={() => setView('seo')}>
                    VIEW SEO DETAILS
                  </button>
                </div>
                <div className="stat-card">
                  <span className="stat-title">Action Center</span>
                  <button className="action-btn primary" onClick={() => openExport('security')}>
                    <FileText size={12} /> PDF BẢO MẬT
                  </button>
                  <button className="action-btn primary" onClick={() => openExport('seo')}>
                    <FileText size={12} /> PDF SEO
                  </button>
                  <button className="action-btn" onClick={() => downloadReport('full')}>
                    <Download size={12} /> ALL REPORTS (MD)
                  </button>
                  <button className="action-btn" onClick={() => setLogs([])}>
                    CLEAR
                  </button>
                </div>
              </div>
            )}
          </div>
        ) : view === 'compliance' ? (
          <div className="report-view">
            <div className="report-actions">
               <button className="action-btn" onClick={() => setView('terminal')}>
                <ChevronLeft size={14} /> BACK
              </button>
              <button className="action-btn" onClick={() => downloadReport('compliance')}>
                <Download size={14} /> DOWNLOAD COMPLIANCE REPORT
              </button>
            </div>
            <div className="markdown-body">
              <ReactMarkdown remarkPlugins={[remarkGfm]}>
                {results.report_compliance}
              </ReactMarkdown>
            </div>
          </div>
        ) : view === 'full' ? (
          <div className="report-view">
            <div className="report-actions">
               <button className="action-btn" onClick={() => setView('terminal')}>
                <ChevronLeft size={14} /> BACK
              </button>
              <button className="action-btn" onClick={() => downloadReport('full')}>
                <Download size={14} /> DOWNLOAD FULL REPORT
              </button>
            </div>
            <div className="markdown-body">
              <ReactMarkdown remarkPlugins={[remarkGfm]}>
                {results.report_full}
              </ReactMarkdown>
            </div>
          </div>
        ) : view === 'inventory' ? (
          <div className="report-view">
            <div className="report-actions">
               <button className="action-btn" onClick={() => setView('terminal')}>
                <ChevronLeft size={14} /> BACK
              </button>
            </div>
             <div className="seo-header">
                <h2 style={{ color: 'var(--terminal-green)', borderBottom: '1px solid var(--terminal-dim)' }}>
                  Asset Inventory & Network Architecture
                </h2>
                <div style={{ fontSize: '14px', margin: '10px 0', color: '#888' }}>
                  Deep discovery mapped {results.asset_map.pages.length} pages and {results.asset_map.scripts.length + results.asset_map.external.length} technical assets.
                </div>
             </div>
             <table className="seo-table">
                <thead>
                  <tr>
                    <th>Asset Category</th>
                    <th>Count</th>
                    <th>Security Insight</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td>Internal Pages</td>
                    <td>{results.asset_map.pages.length}</td>
                    <td>Structure discovery completed.</td>
                  </tr>
                  <tr>
                    <td>Javascript Files</td>
                    <td>{results.asset_map.scripts.length}</td>
                    <td style={{ color: results.asset_map.scripts.some(s => s.type === 'EXTERNAL_JS') ? 'var(--terminal-yellow)' : 'var(--terminal-green)' }}>
                      {results.asset_map.scripts.filter(s => s.type === 'EXTERNAL_JS').length} External Scripts detected.
                    </td>
                  </tr>
                  <tr>
                    <td>External Domains</td>
                    <td>{results.asset_map.external.length}</td>
                    <td>Active connections to outside infrastructure.</td>
                  </tr>
                  <tr>
                    <td>Broken Links</td>
                    <td style={{ color: results.asset_map.broken.length > 0 ? 'var(--terminal-red)' : 'var(--terminal-green)' }}>
                      {results.asset_map.broken.length}
                    </td>
                    <td>{results.asset_map.broken.length > 0 ? 'Urgent: Fix 404 links to prevent SEO leak.' : 'No dead links found.'}</td>
                  </tr>
                </tbody>
             </table>
             
             <div style={{ marginTop: '20px' }}>
                <h3 style={{ color: 'var(--terminal-blue)' }}>Discovered Scripts</h3>
                <div style={{ maxHeight: '200px', overflowY: 'auto', background: '#000', padding: '10px', fontSize: '12px' }}>
                   {results.asset_map.scripts.map((s, i) => (
                     <div key={i} style={{ marginBottom: '4px', color: s.type === 'EXTERNAL_JS' ? 'var(--terminal-yellow)' : '#ccc' }}>
                        [{s.type}] {s.url}
                     </div>
                   ))}
                </div>
             </div>
          </div>
        ) : view === 'seo' ? (
          <div className="report-view">
             <div className="report-actions">
               <button className="action-btn" onClick={() => setView('terminal')}>
                <ChevronLeft size={14} /> BACK
              </button>
              <button className="action-btn primary" onClick={() => openExport('seo')}>
                <FileText size={14} /> XUẤT PDF SEO
              </button>
              <button className="action-btn" onClick={() => downloadReport('seo')}>
                <Download size={14} /> DOWNLOAD SEO REPORT
              </button>
            </div>
             <div className="seo-header">
                <h2 style={{ color: 'var(--terminal-green)', borderBottom: '1px solid var(--terminal-dim)' }}>
                  WP SEO Assessment: {results.domain}
                </h2>
                <div style={{ fontSize: '24px', margin: '20px 0' }}>
                  Total Score: <span style={{ color: 'var(--terminal-blue)' }}>{results.seo.score}/100{results.seo.grade ? ` · grade ${results.seo.grade}` : ''}</span>
                </div>
             </div>
             <table className="seo-table">
                <thead>
                  <tr>
                    <th>Audit Point</th>
                    <th>Status</th>
                    <th>Impact</th>
                    <th>Recommendation</th>
                  </tr>
                </thead>
                <tbody>
                  {results.seo.findings.map((f, i) => (
                    <tr key={i}>
                      <td>{f.title}</td>
                      <td style={{ color: f.status === 'PASS' ? 'var(--terminal-green)' : (f.status === 'WARN' ? 'var(--terminal-yellow)' : 'var(--terminal-red)') }}>
                        {f.status}
                      </td>
                      <td>{f.impact}</td>
                      <td>{f.description}</td>
                    </tr>
                  ))}
                </tbody>
             </table>
          </div>
        ) : view === 'security' ? (
          <div className="report-view">
            <div className="report-actions">
               <button className="action-btn" onClick={() => setView('terminal')}>
                <ChevronLeft size={14} /> BACK
              </button>
              <button className="action-btn primary" onClick={() => openExport('security')}>
                <FileText size={14} /> XUẤT PDF BẢO MẬT
              </button>
              <button className="action-btn" onClick={() => downloadReport('security')}>
                <Download size={14} /> DOWNLOAD SECURITY REPORT
              </button>
            </div>
            <div className="markdown-body">
              <ReactMarkdown remarkPlugins={[remarkGfm]}>
                {results.report_security}
              </ReactMarkdown>
            </div>
          </div>
        ) : null}
      </main>

      {view === 'terminal' && (
        <div className="terminal-input-area">
          <span className="prompt">guest@xd-scan:~#</span>
          <input
            type="text"
            className="terminal-input"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={handleKeyDown}
            disabled={isScanning}
            autoFocus
            aria-label="Lệnh hoặc tên miền cần kiểm tra"
            placeholder={isScanning ? "Scanning in progress..."
              : pending?.step === 'authorization' ? 'Căn cứ ủy quyền (vd: Phiếu đăng ký #4521) hoặc "huỷ"'
              : pending ? 'c = xác nhận, k = huỷ'
              : "Enter domain (e.g. google.com)"}
          />
          {!isScanning && <span className="blinking-cursor"></span>}
        </div>
      )}

      {isScanning && (
        <div className="terminal-progress-wrapper">
          <div className="progress-text">
             <span className="progress-label">SYSTEM SCAN PROGRESS...</span>
             <span className="progress-percentage">{Math.round(scanProgress)}%</span>
          </div>
          <div className="progress-container">
            <div className="progress-bar" style={{ width: `${scanProgress}%` }}></div>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
