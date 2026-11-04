// Renders banner.html to banner.png at 2x for the README.
// Usage (from the repo root): desktop-app/node_modules/.bin/electron docs/brand/render-banner.js
const { app, BrowserWindow } = require('electron');
const fs = require('fs');
const path = require('path');

const SCALE = 2;

app.whenReady().then(async () => {
  const win = new BrowserWindow({ width: 1280 * SCALE, height: 400 * SCALE, show: false, useContentSize: true,
    webPreferences: { sandbox: true, javascript: false } });
  await win.loadFile(path.join(__dirname, 'banner.html'));
  win.webContents.setZoomFactor(SCALE);
  await new Promise((r) => setTimeout(r, 800)); // web fonts
  const img = await win.webContents.capturePage();
  fs.writeFileSync(path.join(__dirname, 'banner.png'), img.toPNG());
  console.log('banner.png', img.getSize());
  app.quit();
});
