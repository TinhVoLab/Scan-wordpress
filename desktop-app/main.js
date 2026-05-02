const { app, BrowserWindow } = require('electron');
const path = require('path');
const { spawn } = require('child_process');
const fs = require('fs');

let mainWindow;
let backendProcess;

function getBackendPath() {
    // Path when packaged
    const packagedPath = path.join(process.resourcesPath, 'xdscan-engine');
    // Path during development
    const devPath = path.join(__dirname, '..', 'dist', 'xdscan-engine');
    
    if (fs.existsSync(packagedPath)) return packagedPath;
    return devPath;
}

function createWindow() {
    mainWindow = new BrowserWindow({
        width: 1200,
        height: 800,
        title: "XD-Scan Industrial Security Auditor",
        backgroundColor: '#0a0a0a',
        webPreferences: {
            nodeIntegration: false,
            contextIsolation: true
        }
    });

    // Open DevTools automatically for debugging
    mainWindow.webContents.openDevTools();

    // Load the local index.html from the built frontend
    const frontendPath = path.join(__dirname, 'frontend-dist', 'index.html');
    mainWindow.loadFile(frontendPath);

    mainWindow.on('closed', () => {
        mainWindow = null;
    });
}

function startBackend() {
    const backendPath = getBackendPath();
    console.log(`Starting backend at: ${backendPath}`);

    backendProcess = spawn(backendPath, [], {
        env: { ...process.env, SCAN_API_KEY: 'tinhvo_premium_2026' },
        shell: false
    });

    backendProcess.stdout.on('data', (data) => {
        console.log(`Backend: ${data}`);
    });

    backendProcess.stderr.on('data', (data) => {
        console.error(`Backend Error: ${data}`);
    });

    backendProcess.on('close', (code) => {
        console.log(`Backend process exited with code ${code}`);
    });
}

app.whenReady().then(() => {
    startBackend();
    // Wait a bit for backend to start before showing window (or check port 8000)
    setTimeout(createWindow, 2000);

    app.on('activate', () => {
        if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
});

app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit();
    
    // Kill backend process when app closes
    if (backendProcess) {
        backendProcess.kill();
    }
});

app.on('will-quit', () => {
    if (backendProcess) {
        backendProcess.kill();
    }
});
