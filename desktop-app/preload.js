const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('backend', {
  getConfig: () => ipcRenderer.invoke('get-config'),
  isPackaged: () => ipcRenderer.invoke('is-packaged'),
  exportPdf: (html, name) => ipcRenderer.invoke('export-pdf', html, name),
  setSetting: (key, value) => ipcRenderer.invoke('set-setting', key, value),
  storeScan: (results, info) => ipcRenderer.invoke('store-scan', results, info),
  listScans: () => ipcRenderer.invoke('list-scans'),
  loadScan: (id) => ipcRenderer.invoke('load-scan', id),
  deleteScan: (id) => ipcRenderer.invoke('delete-scan', id),
  previousReport: (domain, kind, scan) => ipcRenderer.invoke('previous-report', domain, kind, scan),
  saveReport: (domain, entry) => ipcRenderer.invoke('save-report', domain, entry),
});
