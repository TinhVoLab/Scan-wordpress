const { app, BrowserWindow, ipcMain, dialog, shell } = require('electron');
const path = require('path');
const { spawn } = require('child_process');
const fs = require('fs');
const http = require('http');

const crypto = require('crypto');

const BACKEND_PORT = process.env.PORT || 8000;
const settingsFile = () => path.join(app.getPath('userData'), 'settings.json');
const BACKEND_TOKEN = process.env.SCAN_API_KEY || crypto.randomBytes(16).toString('hex');
const MAX_WAIT_SECONDS = 15;

let mainWindow;
let backendProcess;

function getBackendPath() {
    const packagedPath = path.join(process.resourcesPath, 'xdscan-engine');
    const devPath = path.join(__dirname, '..', 'dist', 'xdscan-engine');
    if (fs.existsSync(packagedPath)) return packagedPath;
    return devPath;
}

function waitForHTTP(host, port, timeoutMs) {
    return new Promise((resolve) => {
        const start = Date.now();
        const check = () => {
            const req = http.get(`http://${host}:${port}/`, (res) => {
                res.resume();
                if (res.statusCode === 200) return resolve(true);
                if (Date.now() - start >= timeoutMs) return resolve(false);
                setTimeout(check, 500);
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
            preload: path.join(__dirname, 'preload.js'),
        }
    });
    if (!app.isPackaged) {
        mainWindow.webContents.openDevTools();
    }
    const frontendPath = path.join(__dirname, 'frontend-dist', 'index.html');
    mainWindow.loadFile(frontendPath);
    mainWindow.on('closed', () => { mainWindow = null; });
}

function startBackend() {
    const backendPath = getBackendPath();
    console.log(`Starting backend at: ${backendPath}`);
    backendProcess = spawn(backendPath, [], {
        env: { ...process.env, SCAN_API_KEY: BACKEND_TOKEN, PORT: String(BACKEND_PORT), RATE_LIMIT_PER_HOUR: '1000', XDSCAN_SETTINGS: settingsFile() },
        shell: false,
        stdio: ['ignore', 'pipe', 'pipe'],
    });
    backendProcess.stdout.on('data', (data) => { console.log(`Backend: ${data}`); });
    backendProcess.stderr.on('data', (data) => { console.error(`Backend Error: ${data}`); });
    backendProcess.on('close', (code) => { console.log(`Backend process exited with code ${code}`); });
}

ipcMain.handle('get-config', () => ({
    wsUrl: `ws://127.0.0.1:${BACKEND_PORT}/ws/scan`,
    token: BACKEND_TOKEN,
}));

ipcMain.handle('is-packaged', () => app.isPackaged);

// --- Client PDF report ---
// The report embeds content scraped from the scanned site, so it is rendered in a hidden,
// sandboxed window with JavaScript disabled and no preload.
ipcMain.handle('export-pdf', async (_event, html, suggestedName) => {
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
});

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
ipcMain.handle('get-last-scan', (_event, domain, kind = 'security') => {
    const history = readHistory(domain).filter((e) => (e.kind || 'security') === kind);
    return history.length ? history[history.length - 1] : null;
});

// Local settings (e.g. Google PageSpeed API key); the backend re-reads the file on each use
ipcMain.handle('set-setting', (_event, key, value) => {
    if (!['pagespeedApiKey'].includes(key) || typeof value !== 'string' || value.length > 200) throw new Error('Invalid setting');
    let settings = {};
    try { settings = JSON.parse(fs.readFileSync(settingsFile(), 'utf8')); } catch { /* first write */ }
    settings[key] = value.trim();
    fs.writeFileSync(settingsFile(), JSON.stringify(settings), { encoding: 'utf8', mode: 0o600 });
    return true;
});

ipcMain.handle('save-scan', (_event, domain, entry) => {
    const history = readHistory(domain).concat([entry]).slice(-20);
    fs.writeFileSync(historyFile(domain), JSON.stringify(history), { encoding: 'utf8', mode: 0o600 });
    return true;
});

app.whenReady().then(async () => {
    startBackend();
    const ready = await waitForHTTP('127.0.0.1', BACKEND_PORT, MAX_WAIT_SECONDS * 1000);
    if (!ready) {
        console.error(`Backend did not start on port ${BACKEND_PORT} within ${MAX_WAIT_SECONDS}s`);
    }
    createWindow();
    if (ready && mainWindow) {
        mainWindow.webContents.send('backend-ready');
    }
    app.on('activate', () => {
        if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
});

app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit();
    if (backendProcess) { backendProcess.kill(); }
});

app.on('will-quit', () => {
    if (backendProcess) { backendProcess.kill(); }
});
