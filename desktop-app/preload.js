const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('backend', {
  getConfig: () => ipcRenderer.invoke('get-config'),
  onBackendReady: (cb) => ipcRenderer.on('backend-ready', () => cb()),
  isPackaged: () => ipcRenderer.invoke('is-packaged'),
  exportPdf: (html, name) => ipcRenderer.invoke('export-pdf', html, name),
  getLastScan: (domain, kind) => ipcRenderer.invoke('get-last-scan', domain, kind),
  setSetting: (key, value) => ipcRenderer.invoke('set-setting', key, value),
  saveScan: (domain, entry) => ipcRenderer.invoke('save-scan', domain, entry),
});
