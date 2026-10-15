const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('backend', {
  getConfig: () => ipcRenderer.invoke('get-config'),
  onBackendReady: (cb) => ipcRenderer.on('backend-ready', () => cb()),
  isPackaged: () => ipcRenderer.invoke('is-packaged'),
});
