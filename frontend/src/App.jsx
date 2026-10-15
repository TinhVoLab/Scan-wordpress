import React, { useState, useEffect, useRef } from 'react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { Terminal, FileText, ChevronLeft, Download } from 'lucide-react';
import './index.css';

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
  const [reportView, setReportView] = useState('security'); // Sub-view for markdown reports
  const scrollRef = useRef(null);
  const ws = useRef(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [logs, view]);

  const addLog = (level, message) => {
    setLogs(prev => [...prev, { type: level, message }]);
  };

  const connectWS = (url, config, retries = 3) => {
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

  const startScan = async (url) => {
    if (!url) return;
    
    const config = await getConfig();
    setIsScanning(true);
    setScanProgress(0);
    setResults(null);
    setView('terminal');
    addLog('SCAN', config.mode === 'passive'
      ? `Initiating free passive security check for: ${url}...`
      : `Initiating full security scan for: ${url}...`);

    try {
      ws.current = await connectWS(url, config);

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
          ws.current.close();
        } else if (data.type === 'error') {
          addLog('CRIT', `Error: ${data.message}`);
          setIsScanning(false);
          ws.current.close();
        }
      };

      ws.current.onerror = () => {
        addLog('CRIT', 'WebSocket connection lost during scan.');
        setIsScanning(false);
      };
    } catch {
      setIsScanning(false);
    }
  };

  const handleKeyDown = (e) => {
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
        startScan(url);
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

  return (
    <div className="terminal-container">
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
        {results && (
          <button 
            className={`nav-btn ${view === 'security' ? 'active' : ''}`}
            onClick={() => { setView('security'); setReportView('security'); }}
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
                  <div style={{ fontSize: '18px', color: results.seo.score < 50 ? 'var(--terminal-red)' : (results.seo.score < 80 ? 'var(--terminal-yellow)' : 'var(--terminal-green)') }}>
                    {results.seo.score}/100
                  </div>
                  <button className="action-btn" onClick={() => setView('seo')}>
                    VIEW SEO DETAILS
                  </button>
                </div>
                <div className="stat-card">
                  <span className="stat-title">Action Center</span>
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
              <button className="action-btn" onClick={() => downloadReport('seo')}>
                <Download size={14} /> DOWNLOAD SEO REPORT
              </button>
            </div>
             <div className="seo-header">
                <h2 style={{ color: 'var(--terminal-green)', borderBottom: '1px solid var(--terminal-dim)' }}>
                  WP SEO Assessment: {results.domain}
                </h2>
                <div style={{ fontSize: '24px', margin: '20px 0' }}>
                  Total Score: <span style={{ color: 'var(--terminal-blue)' }}>{results.seo.score}/100</span>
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
            placeholder={isScanning ? "Scanning in progress..." : "Enter domain (e.g. google.com)"}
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
