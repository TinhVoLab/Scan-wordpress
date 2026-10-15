// Fonts embedded as data URIs: the PDF is rendered offline from a temp file, and every
// client must see the same typography. Be Vietnam Pro (OFL) is drawn for Vietnamese
// diacritics; JetBrains Mono (OFL) is used only for literal evidence strings.
import vi400 from '@fontsource/be-vietnam-pro/files/be-vietnam-pro-vietnamese-400-normal.woff2?inline';
import la400 from '@fontsource/be-vietnam-pro/files/be-vietnam-pro-latin-400-normal.woff2?inline';
import vi500 from '@fontsource/be-vietnam-pro/files/be-vietnam-pro-vietnamese-500-normal.woff2?inline';
import la500 from '@fontsource/be-vietnam-pro/files/be-vietnam-pro-latin-500-normal.woff2?inline';
import vi600 from '@fontsource/be-vietnam-pro/files/be-vietnam-pro-vietnamese-600-normal.woff2?inline';
import la600 from '@fontsource/be-vietnam-pro/files/be-vietnam-pro-latin-600-normal.woff2?inline';
import vi700 from '@fontsource/be-vietnam-pro/files/be-vietnam-pro-vietnamese-700-normal.woff2?inline';
import la700 from '@fontsource/be-vietnam-pro/files/be-vietnam-pro-latin-700-normal.woff2?inline';
import vi800 from '@fontsource/be-vietnam-pro/files/be-vietnam-pro-vietnamese-800-normal.woff2?inline';
import la800 from '@fontsource/be-vietnam-pro/files/be-vietnam-pro-latin-800-normal.woff2?inline';
import mono400 from '@fontsource/jetbrains-mono/files/jetbrains-mono-latin-400-normal.woff2?inline';

const VIETNAMESE = 'U+0102-0103,U+0110-0111,U+0128-0129,U+0168-0169,U+01A0-01A1,U+01AF-01B0,U+0300-0301,U+0303-0304,U+0308-0309,U+0323,U+0329,U+1EA0-1EF9,U+20AB';
const LATIN = 'U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD';

const face = (family, weight, src, range) =>
  `@font-face{font-family:"${family}";font-style:normal;font-weight:${weight};font-display:block;src:url(${src}) format("woff2");unicode-range:${range};}`;

export const FONT_CSS = [
  [400, vi400, la400], [500, vi500, la500], [600, vi600, la600], [700, vi700, la700], [800, vi800, la800],
].map(([w, vi, la]) => face('Be Vietnam Pro', w, vi, VIETNAMESE) + face('Be Vietnam Pro', w, la, LATIN)).join('')
  + face('JetBrains Mono', 400, mono400, LATIN);
