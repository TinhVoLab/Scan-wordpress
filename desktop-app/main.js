const { app, BrowserWindow, ipcMain } = require('electron');
const path = require('path');
const { spawn } = require('child_process');
const fs = require('fs');
const http = require('http');

const crypto = require('crypto');

const BACKEND_PORT = process.env.PORT || 8000;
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
        env: { ...process.env, SCAN_API_KEY: BACKEND_TOKEN, PORT: String(BACKEND_PORT), RATE_LIMIT_PER_HOUR: '1000' },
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
