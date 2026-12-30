import { readFileSync } from 'node:fs'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// One product version, shared by the installer, the engine and the UI
const { version } = JSON.parse(readFileSync(new URL('../desktop-app/package.json', import.meta.url), 'utf8'))

// Desktop build (`npm run build:desktop`): the page is loaded from file://, where no server can
// send a CSP header, so the policy goes in a meta tag. Only the local backend is reachable.
const DESKTOP_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "connect-src ws://127.0.0.1:*",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join('; ')

const desktopCsp = (mode) => ({
  name: 'desktop-csp',
  transformIndexHtml: (html) => mode === 'desktop'
    ? html.replace('<meta charset="UTF-8" />', `<meta charset="UTF-8" />\n    <meta http-equiv="Content-Security-Policy" content="${DESKTOP_CSP}" />`)
    : html,
})

// https://vite.dev/config/
export default defineConfig(({ mode }) => ({
  plugins: [react(), desktopCsp(mode)],
  base: './',
  define: { __APP_VERSION__: JSON.stringify(version) },
}))
