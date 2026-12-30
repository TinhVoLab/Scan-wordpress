import { useState, useEffect, useMemo, useRef } from 'react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { Terminal, FileText, ChevronLeft, Download, History } from 'lucide-react';
import { analyze, NO_GRADE } from './report/analyze';
import ScanHistory from './ScanHistory';
import './index.css';

const OPERATOR_KEY = 'xdscan_operator';
const GRADE_COLOR = { A: 'green', B: 'green', C: 'yellow', D: 'red', F: 'red' };

function App() {
  const [logs, setLogs] = useState([
    { type: 'INFO', message: `XD-Scan Industrial Terminal v${__APP_VERSION__}` },
    { type: 'INFO', message: 'Ready for Authorized Security & SEO Audit.' }
  ]);
  const [input, setInput] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [results, setResults] = useState(null);
  const [view, setView] = useState('terminal'); // 'terminal', 'security', 'seo', 'full', 'inventory', 'compliance'
  const scrollRef = useRef(null);
  const [exportForm, setExportForm] = useState(null); // null = dialog closed
  const [exporting, setExporting] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [operator, setOperator] = useState(() => {
    try { return localStorage.getItem(OPERATOR_KEY) || ''; } catch { return ''; }
  });
  const analysis = useMemo(() => (results ? analyze(results, null) : null), [results]);
  // Scan waiting for the operator's name (first use) and the written authorization reference
  const [pending, setPending] = useState(null);
  // When, by whom and on what authorization the results on screen were made; `id` once stored
  const [scan, setScan] = useState(null);
  const ws = useRef(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [logs, view]);

  const addLog = (level, message) => {
    setLogs(prev => [...prev, { type: level, message }]);
  };

  const connectWS = (url, config, extra, retries = 3) => {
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
            ...extra,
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

  // Desktop only: the Electron main process hands over the local backend URL and a per-launch
  // token. `npm run dev` in a browser talks to a locally started backend (VITE_SCAN_API_KEY).
  const getConfig = async () => {
    if (window.backend) return { ...(await window.backend.getConfig()), mode: 'full' };
    if (import.meta.env.DEV) {
      return { wsUrl: 'ws://127.0.0.1:8000/ws/scan', token: import.meta.env.VITE_SCAN_API_KEY || '', mode: 'full' };
    }
    throw new Error('XD-Scan chỉ chạy trong ứng dụng desktop.');
  };

  // Nothing is sent to the target before the operator gives the site owner's written authorization
  const requestScan = async (url) => {
    if (!url) return;
    let config;
    try {
      config = await getConfig();
    } catch (err) {
      addLog('CRIT', err.message);
      return;
    }
    setPending({ url, config });
    if (operator) askAuthorization(url, operator);
    else addLog('WARN', 'Nhập họ tên người thực hiện để ghi vào nhật ký quét, hoặc "huỷ".');
  };

  const askAuthorization = (url, name) => {
    addLog('INFO', `Người thực hiện: ${name}. Không đúng? Nhập "huỷ" rồi dùng lệnh /nguoiquet <họ tên>.`);
    addLog('WARN', `Quét đầy đủ gửi request kiểm thử tới ${url}. Nhập căn cứ ủy quyền bằng văn bản của chủ website (mã phiếu đăng ký, số hợp đồng), hoặc "huỷ".`);
  };

  const saveOperator = (value) => {
    const name = value.trim().replace(/\s+/g, ' ');
    if (name.length < 2 || name.length > 100) {
      addLog('WARN', 'Họ tên cần từ 2 đến 100 ký tự.');
      return null;
    }
    setOperator(name);
    try { localStorage.setItem(OPERATOR_KEY, name); } catch { /* storage unavailable */ }
    return name;
  };

  const answerPending = (answer) => {
    const { url, config } = pending;
    const value = answer.trim();
    if (/^(huỷ|hủy|huy|cancel)$/i.test(value)) {
      setPending(null);
      addLog('INFO', 'Đã huỷ lượt quét.');
      return;
    }
    if (!operator) {
      const name = saveOperator(value);
      if (name) askAuthorization(url, name);
      return;
    }
    if (value.length < 3 || value.length > 200) {
      addLog('WARN', 'Căn cứ ủy quyền cần từ 3 đến 200 ký tự.');
      return;
    }
    setPending(null);
    addLog('PASS', `Căn cứ ủy quyền: ${value}`);
    startScan(url, config, { operator, authorization: { confirmed: true, reference: value } });
  };

  // Every completed scan is kept, so its PDF can be exported later without scanning again
  const storeScan = async (done, { operator: by, authorization }) => {
    const info = { operator: by, authorization: authorization.reference };
    setScan({ id: null, scannedAt: new Date().toISOString(), ...info });
    if (!window.backend?.storeScan) return;
    try {
      const { overallGrade, total } = analyze(done, null);
      setScan(await window.backend.storeScan(done, { ...info, grade: overallGrade, findings: total }));
      addLog('INFO', 'Đã lưu kết quả vào Lịch sử quét.');
    } catch {
      addLog('CRIT', 'Không lưu được kết quả vào Lịch sử quét. Hãy xuất PDF trước khi đóng ứng dụng.');
    }
  };

  const openStored = async (id) => {
    try {
      const { meta, results: stored } = await window.backend.loadScan(id);
      setResults(stored);
      setScan(meta);
      setView('terminal');
      addLog('PASS', `Đã mở lượt quét ${meta.domain} ngày ${new Date(meta.scannedAt).toLocaleString('vi-VN')}, thực hiện bởi ${meta.operator || 'không rõ'}.`);
    } catch {
      setView('terminal');
      addLog('CRIT', 'Không mở được lượt quét này: tệp đã bị xoá hoặc hỏng.');
    }
  };

  const startScan = async (url, config, extra) => {
    setIsScanning(true);
    setStopping(false);
    setScanProgress(0);
    setResults(null);
    setScan(null);
    setView('terminal');
    addLog('SCAN', `Initiating full security scan for: ${url}...`);

    try {
      ws.current = await connectWS(url, config, extra);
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
          storeScan(data.results, extra);
          setIsScanning(false);
          finished = true;
          ws.current.close();
        } else if (data.type === 'cancelled') {
          addLog('WARN', 'Đã dừng quét. Không gửi thêm request nào tới website.');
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

  const stopScan = () => {
    if (ws.current?.readyState !== WebSocket.OPEN) return;
    setStopping(true);
    ws.current.send(JSON.stringify({ type: 'cancel' }));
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
      if (url.startsWith('/nguoiquet')) {
        const name = saveOperator(url.slice(10));
        setInput('');
        if (name) addLog('PASS', `Người thực hiện: ${name}`);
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
    let preparedBy = operator;
    let preparedTitle = '';
    try {
      preparedBy = localStorage.getItem('xdscan_prepared_by') || scan?.operator || operator;
      preparedTitle = localStorage.getItem('xdscan_prepared_title') || '';
    } catch { /* storage unavailable */ }
    setExportForm({ kind, client: '', authorization: scan?.authorization || '', preparedBy, preparedTitle, clientLogo: '' });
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
      // The report is dated by its scan, so exporting it again gives the same date and report id
      const date = new Date(scan.scannedAt);
      const meta = { ...exportForm, date, id: reportId(`${results.domain}/${exportForm.kind}`, date) };
      try {
        localStorage.setItem('xdscan_prepared_by', exportForm.preparedBy);
        localStorage.setItem('xdscan_prepared_title', exportForm.preparedTitle);
      } catch { /* storage unavailable */ }
      const previous = window.backend?.previousReport
        ? await window.backend.previousReport(results.domain, exportForm.kind, { scanId: scan.id, scannedAt: scan.scannedAt }) : null;
      const { html, analysis, title } = build(results, meta, previous);

      if (window.backend?.exportPdf) {
        const res = await window.backend.exportPdf(html, title);
        if (res.saved) {
          // The delivered report becomes the baseline for the next assessment's progress section
          await window.backend.saveReport(results.domain, {
            kind: exportForm.kind,
            scanId: scan.id,
            scannedAt: scan.scannedAt,
            savedAt: new Date().toISOString(),
            reportId: meta.id,
            client: meta.client,
            grade: analysis.overallGrade,
            ...(seoReport
              ? { issues: analysis.groups.map((g) => ({ id: g.id, titleVi: g.titleVi })) }
              : { findings: results.findings.map((f) => ({ title: f.title, severity: f.severity, category: f.category })), gaps: analysis.gaps.map((g) => g.id) }),
          });
          addLog('PASS', `Đã xuất báo cáo ${meta.id} (xếp hạng ${analysis.overallGrade || 'chưa đủ dữ liệu'}): ${res.filePath}`);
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
 Security Assessment Terminal v${__APP_VERSION__} | Developed by Tinh Vo Digital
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
        {window.backend?.listScans && (
          <button className={`nav-btn ${view === 'history' ? 'active' : ''}`} onClick={() => setView('history')}>
            <History size={14} /> LỊCH SỬ
          </button>
        )}
        {results && (
          <button 
            className={`nav-btn ${view === 'security' ? 'active' : ''}`}
            onClick={() => setView('security')}
          >
            <FileText size={14} /> SECURITY AUDIT
          </button>
        )}
        {results && (
          <button 
            className={`nav-btn ${view === 'compliance' ? 'active' : ''}`}
            onClick={() => setView('compliance')}
          >
            <FileText size={14} /> COMPLIANCE
          </button>
        )}
        {results && (
          <button 
            className={`nav-btn ${view === 'inventory' ? 'active' : ''}`}
            onClick={() => setView('inventory')}
          >
            <FileText size={14} /> ASSETS
          </button>
        )}
        {results && (
          <button 
            className={`nav-btn ${view === 'seo' ? 'active' : ''}`}
            onClick={() => setView('seo')}
          >
            <FileText size={14} /> SEO AUDIT
          </button>
        )}
        {results && (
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
            

            {results && (
              <div className="results-grid">
                <div className="stat-card">
                  <span className="stat-title">Bảo mật</span>
                  <div style={{ fontSize: '18px', color: `var(--terminal-${GRADE_COLOR[analysis.overallGrade] || 'yellow'})` }}>
                    {analysis.overallGrade ? `${analysis.overallScore}/100 · ${analysis.overallGrade}` : `${NO_GRADE} Chưa đủ dữ liệu`}
                  </div>
                  {analysis.gaps.length > 0 && (
                    <div style={{ fontSize: '12px', color: 'var(--terminal-yellow)' }}>
                      Chưa đánh giá đầy đủ: {analysis.gaps.map((g) => g.name).join(', ')}
                    </div>
                  )}
                  <button className="action-btn" onClick={() => setView('security')}>
                     {analysis.total} phát hiện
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
        ) : view === 'history' ? (
          <ScanHistory disabled={isScanning} onOpen={openStored} onBack={() => setView('terminal')} />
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
              : pending && !operator ? 'Họ tên người thực hiện hoặc "huỷ"'
              : pending ? 'Căn cứ ủy quyền (vd: Phiếu đăng ký #4521) hoặc "huỷ"'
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
             <button className="action-btn primary" style={{ margin: 0 }} disabled={stopping} onClick={stopScan}>{stopping ? 'ĐANG DỪNG…' : 'DỪNG QUÉT'}</button>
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
