const { app, BrowserWindow, ipcMain, dialog, shell } = require('electron');
const path = require('path');
const { spawn } = require('child_process');
const fs = require('fs');
const http = require('http');
const os = require('os');
const net = require('net');
const { pathToFileURL } = require('url');

const crypto = require('crypto');

// Chosen at startup (free random port); a fixed port lets another program impersonate the backend
let BACKEND_PORT = 0;
const settingsFile = () => path.join(app.getPath('userData'), 'settings.json');
const BACKEND_TOKEN = process.env.SCAN_API_KEY || crypto.randomBytes(16).toString('hex');
// The backend echoes this id on "/", proving the process on the port is the one we spawned
const INSTANCE_ID = crypto.randomBytes(16).toString('hex');
const FRONTEND_INDEX = path.join(__dirname, 'frontend-dist', 'index.html');
const FRONTEND_URL = pathToFileURL(FRONTEND_INDEX).href;
// A one-file PyInstaller engine unpacks itself on first launch, which can take over 15s
const MAX_WAIT_SECONDS = 40;

let mainWindow;
let backendProcess;
let quitting = false;

function getBackendPath() {
    const packagedPath = path.join(process.resourcesPath, 'xdscan-engine');
    const devPath = path.join(__dirname, '..', 'dist', 'xdscan-engine');
    if (fs.existsSync(packagedPath)) return packagedPath;
    return devPath;
}

function freePort() {
    return new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.unref();
        srv.on('error', reject);
        srv.listen(0, '127.0.0.1', () => {
            const { port } = srv.address();
            srv.close(() => resolve(port));
        });
    });
}

function waitForHTTP(host, port, timeoutMs) {
    return new Promise((resolve) => {
        const start = Date.now();
        const check = () => {
            const req = http.get(`http://${host}:${port}/`, (res) => {
                let body = '';
                res.setEncoding('utf8');
                res.on('data', (chunk) => { if (body.length < 4096) body += chunk; });
                res.on('end', () => {
                    let instance = '';
                    try { instance = JSON.parse(body).instance; } catch { /* not our backend */ }
                    if (res.statusCode === 200 && instance === INSTANCE_ID) return resolve(true);
                    if (Date.now() - start >= timeoutMs) return resolve(false);
                    setTimeout(check, 500);
                });
            });
            req.on('error', () => {
                if (Date.now() - start >= timeoutMs) return resolve(false);
                setTimeout(check, 500);
            });
            req.setTimeout(2000, () => { req.destroy(); setTimeout(check, 500); });
        };
        check();
    });
}

function createWindow() {
    mainWindow = new BrowserWindow({
        width: 1200,
        height: 800,
        title: "XD-Scan Industrial Security Auditor",
        backgroundColor: '#0a0a0a',
        webPreferences: {
            nodeIntegration: false,
            contextIsolation: true,
            sandbox: true,
            webSecurity: true,
            preload: path.join(__dirname, 'preload.js'),
        }
    });
    if (!app.isPackaged) {
        mainWindow.webContents.openDevTools();
    }
    mainWindow.loadFile(FRONTEND_INDEX);
    mainWindow.on('closed', () => { mainWindow = null; });
}

const osUser = () => { try { return os.userInfo().username; } catch { return ''; } };

function startBackend() {
    const backendPath = getBackendPath();
    console.log(`Starting backend at: ${backendPath}`);
    const child = spawn(backendPath, [], {
        env: {
            ...process.env,
            SCAN_API_KEY: BACKEND_TOKEN,
            PORT: String(BACKEND_PORT),
            HOST: '127.0.0.1',
            XDSCAN_INSTANCE_ID: INSTANCE_ID,
            // Electron's loadFile() page sends "file://" (some versions "null"); the token is still required
            ALLOWED_ORIGINS: 'file://,null',
            RATE_LIMIT_PER_HOUR: '1000',
            XDSCAN_SETTINGS: settingsFile(),
            XDSCAN_VERSION: app.getVersion(),
            XDSCAN_OS_USER: osUser(),
            AUDIT_LOG_FILE: path.join(app.getPath('userData'), 'scan-audit.jsonl'),
        },
        shell: false,
        stdio: ['ignore', 'pipe', 'pipe'],
    });
    backendProcess = child;
    child.stdout.on('data', (data) => { console.log(`Backend: ${data}`); });
    child.stderr.on('data', (data) => { console.error(`Backend Error: ${data}`); });
    const gone = (reason) => {
        console.log(`Backend stopped: ${reason}`);
        if (backendProcess === child) backendProcess = null;
    };
    child.on('error', (err) => gone(err.message));
    // 'exit', not 'close': a leftover child of the engine can hold the output pipes open
    child.on('exit', (code) => gone(`exit code ${code}`));
}

// Opens the window with a running engine behind it. On macOS the app outlives its window, so
// this also runs when the window is reopened, and restarts an engine that has died meanwhile.
let opening = null;
function openApp() {
    opening ??= (async () => {
        if (!backendProcess) {
            // A new port each time: the previous one may still be held by a dying engine
            BACKEND_PORT = Number(process.env.PORT) || await freePort();
            startBackend();
        }
        const ready = await waitForHTTP('127.0.0.1', BACKEND_PORT, MAX_WAIT_SECONDS * 1000);
        if (!ready) console.error(`Backend did not start on port ${BACKEND_PORT} within ${MAX_WAIT_SECONDS}s`);
        if (quitting) return;
        if (BrowserWindow.getAllWindows().length === 0) createWindow();
    })().finally(() => { opening = null; });
    return opening;
}

// --- Navigation lockdown ---
// The UI renders content scraped from scanned sites (Markdown links, page titles). No window may
// leave the bundled app or open a new window: either would expose the preload bridge (and the
// backend token) to a remote page. Web links open in the system browser instead.
const isAppUrl = (url) => {
    try { return new URL(url).href.split('#')[0] === FRONTEND_URL; } catch { return false; }
};
const openExternally = (url) => {
    try {
        if (['https:', 'http:'].includes(new URL(url).protocol)) shell.openExternal(url);
    } catch { /* invalid URL */ }
};

app.on('web-contents-created', (_event, contents) => {
    contents.setWindowOpenHandler(({ url }) => {
        openExternally(url);
        return { action: 'deny' };
    });
    contents.on('will-navigate', (event, url) => {
        if (!isAppUrl(url)) {
            event.preventDefault();
            openExternally(url);
        }
    });
    contents.on('will-redirect', (event, url) => {
        if (!isAppUrl(url)) event.preventDefault();
    });
    contents.on('will-attach-webview', (event) => event.preventDefault());
});

// Every IPC call must come from the bundled UI's top frame
const trusted = (handler) => (event, ...args) => {
    const frame = event.senderFrame;
    if (!frame || frame.parent || !isAppUrl(frame.url)) throw new Error('Untrusted sender');
    return handler(event, ...args);
};

ipcMain.handle('get-config', trusted(() => ({
    wsUrl: `ws://127.0.0.1:${BACKEND_PORT}/ws/scan`,
    token: BACKEND_TOKEN,
})));

ipcMain.handle('is-packaged', trusted(() => app.isPackaged));

// --- Client PDF report ---
// The report embeds content scraped from the scanned site, so it is rendered in a hidden,
// sandboxed window with JavaScript disabled and no preload.
ipcMain.handle('export-pdf', trusted(async (_event, html, suggestedName) => {
    if (typeof html !== 'string' || html.length > 20 * 1024 * 1024) throw new Error('Invalid report');
    const safeName = String(suggestedName || 'bao-cao-bao-mat').replace(/[^\w.-]+/g, '-').slice(0, 120);
    const tmpFile = path.join(app.getPath('temp'), `xdscan-${crypto.randomBytes(8).toString('hex')}.html`);
    fs.writeFileSync(tmpFile, html, { encoding: 'utf8', mode: 0o600 });
    const win = new BrowserWindow({
        show: false,
        webPreferences: { javascript: false, sandbox: true, contextIsolation: true, nodeIntegration: false },
    });
    try {
        await win.loadFile(tmpFile);
        const pdf = await win.webContents.printToPDF({ printBackground: true, preferCSSPageSize: true });
        const { canceled, filePath } = await dialog.showSaveDialog(mainWindow, {
            defaultPath: path.join(app.getPath('documents'), `${safeName}.pdf`),
            filters: [{ name: 'PDF', extensions: ['pdf'] }],
        });
        if (canceled || !filePath) return { saved: false };
        fs.writeFileSync(filePath, pdf);
        shell.showItemInFolder(filePath);
        return { saved: true, filePath };
    } finally {
        win.destroy();
        fs.rmSync(tmpFile, { force: true });
    }
}));

// --- Delivered-report history (local only), used to show progress between assessments ---
const historyFile = (domain) => {
    const dir = path.join(app.getPath('userData'), 'scan-history');
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    return path.join(dir, `${String(domain).toLowerCase().replace(/[^a-z0-9.-]/g, '_').slice(0, 200)}.json`);
};
const readHistory = (domain) => {
    try { return JSON.parse(fs.readFileSync(historyFile(domain), 'utf8')); } catch { return []; }
};

// kind: 'security' | 'seo' (entries saved before reports had kinds are security reports)
ipcMain.handle('get-last-scan', trusted((_event, domain, kind = 'security') => {
    const history = readHistory(domain).filter((e) => (e.kind || 'security') === kind);
    return history.length ? history[history.length - 1] : null;
}));

// Local settings (e.g. Google PageSpeed API key); the backend re-reads the file on each use
ipcMain.handle('set-setting', trusted((_event, key, value) => {
    if (!['pagespeedApiKey'].includes(key) || typeof value !== 'string' || value.length > 200) throw new Error('Invalid setting');
    let settings = {};
    try { settings = JSON.parse(fs.readFileSync(settingsFile(), 'utf8')); } catch { /* first write */ }
    settings[key] = value.trim();
    fs.writeFileSync(settingsFile(), JSON.stringify(settings), { encoding: 'utf8', mode: 0o600 });
    return true;
}));

ipcMain.handle('save-scan', trusted((_event, domain, entry) => {
    const history = readHistory(domain).concat([entry]).slice(-20);
    fs.writeFileSync(historyFile(domain), JSON.stringify(history), { encoding: 'utf8', mode: 0o600 });
    return true;
}));

app.whenReady().then(() => {
    openApp();
    app.on('activate', () => {
        if (BrowserWindow.getAllWindows().length === 0) openApp();
    });
});

// On macOS the engine keeps running with the app; closing the window still stops a running scan,
// because the engine cancels it when the window's connection drops
app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit();
});

app.on('before-quit', () => { quitting = true; });

app.on('will-quit', () => {
    if (backendProcess) { backendProcess.kill(); }
});
