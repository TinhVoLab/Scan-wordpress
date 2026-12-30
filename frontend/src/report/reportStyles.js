// Print stylesheet for the client PDF (A4). Direction: audit-grade Swiss document.
// Restrained interior (tinted neutrals, brand blue as the only accent, severity color as
// data only); the cover and closing page are drenched in X-DMAIC navy as brand moments.
import { FONT_CSS } from './fonts';

export const REPORT_CSS = `${FONT_CSS}
:root {
  --navy: oklch(0.23 0.07 262);
  --blue: oklch(0.55 0.23 262);
  --lime: oklch(0.92 0.21 125);
  --paper: oklch(0.995 0.002 262);
  --tint: oklch(0.972 0.006 262);
  --rule: oklch(0.905 0.008 262);
  --ink: oklch(0.25 0.03 262);
  --ink-2: oklch(0.46 0.02 262);
  --ink-3: oklch(0.62 0.015 262);
  --on-navy: oklch(0.97 0.01 262);
  --on-navy-2: oklch(0.78 0.03 262);
  --on-navy-rule: oklch(0.97 0.01 262 / .18);
  --sev-critical: oklch(0.52 0.19 25);
  --sev-high: oklch(0.64 0.17 48);
  --sev-medium: oklch(0.76 0.14 82);
  --sev-low: oklch(0.62 0.12 152);
  --sev-info: oklch(0.66 0.02 262);
  --grade-b: oklch(0.68 0.14 128);
  --mono: "JetBrains Mono", "SF Mono", Menlo, monospace;
}

@page { size: A4; margin: 18mm 18mm 20mm; }
@page cover { margin: 0; }
@page closing { margin: 0; }
.cover { page: cover; }
.closing { page: closing; }

* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  font-family: "Be Vietnam Pro", -apple-system, "Segoe UI", Roboto, Arial, sans-serif;
  color: var(--ink); font-size: 9.75pt; line-height: 1.6; font-weight: 400;
  -webkit-print-color-adjust: exact; print-color-adjust: exact;
  font-variant-numeric: tabular-nums;
}
h1, h2, h3, h4 { margin: 0; color: var(--navy); line-height: 1.2; font-weight: 700; }
p { margin: 0 0 2.5mm; max-width: 165mm; }
.page-break { break-before: page; }
.muted { color: var(--ink-2); }
.mono { font-family: var(--mono); font-size: 8pt; }

/* ---------- Cover (drenched navy, brand X motif) ---------- */
.cover { height: 297mm; padding: 20mm 22mm 17mm; background: var(--navy); color: var(--on-navy);
  display: grid; grid-template-rows: auto 1fr auto; position: relative; overflow: hidden; }
.cover > *:not(.cover-mark) { position: relative; }
.cover-mark { position: absolute; right: -34mm; top: 30mm; height: 190mm; fill: oklch(0.275 0.08 262); }
.cover-top { display: flex; justify-content: space-between; align-items: center; }
.cover-logo { height: 13mm; }
.cover-flag { font-size: 7.5pt; font-weight: 600; letter-spacing: .2em; text-transform: uppercase; color: var(--on-navy-2);
  border: 1px solid oklch(0.97 0.01 262 / .35); padding: 1.6mm 3.5mm; border-radius: 1mm; }
.cover-main { align-self: center; padding-bottom: 6mm; }
.cover-eyebrow { color: var(--lime); font-size: 9pt; font-weight: 600; letter-spacing: .16em; text-transform: uppercase; }
.cover-domain { color: var(--on-navy); font-size: 42pt; font-weight: 800; letter-spacing: -.025em; line-height: 1.04;
  margin: 6mm 0 6mm; max-width: 150mm; word-break: break-word; }
.cover-client-row { display: flex; align-items: center; gap: 5mm; }
.cover-client-logo { display: inline-flex; align-items: center; justify-content: center; height: 13mm; padding: 2mm 3.5mm;
  background: var(--paper); border-radius: 1.5mm; }
.cover-client-logo img { max-height: 9mm; max-width: 38mm; }
.cover-client { font-size: 12pt; color: var(--on-navy-2); }
.cover-client strong { color: var(--on-navy); font-weight: 600; }
.cover-verdict { display: grid; grid-template-columns: 30mm 1fr; gap: 7mm; align-items: center; padding: 8mm 0; }
.cover-grade { font-size: 96pt; font-weight: 800; line-height: .78; letter-spacing: -.05em; }
.cover-kicker { font-size: 7.5pt; font-weight: 600; letter-spacing: .14em; text-transform: uppercase; color: var(--on-navy-2); }
.cover-verdict-text { font-size: 15pt; font-weight: 600; color: var(--on-navy); margin-top: 1.5mm; line-height: 1.3; }
.cover-counts { margin-top: 2mm; font-size: 9pt; color: var(--on-navy-2); font-weight: 500; }
.cover-meta { display: grid; grid-template-columns: repeat(3, 1fr); gap: 0 8mm; margin: 0; }
.cover-meta div { padding: 3mm 0; border-top: 1px solid var(--on-navy-rule); }
.cover-meta dt { font-size: 7pt; letter-spacing: .14em; text-transform: uppercase; color: var(--on-navy-2); font-weight: 600; }
.cover-meta dd { margin: 1mm 0 0; font-size: 9pt; color: var(--on-navy); font-weight: 500; word-break: break-all; }
.cover-note { margin-top: 6mm; font-size: 7.5pt; color: var(--on-navy-2); }

/* Grade colors (text); lighter variants on navy */
.g-A { color: var(--sev-low); } .g-B { color: var(--grade-b); } .g-C { color: var(--sev-medium); }
.g-D { color: var(--sev-high); } .g-F { color: var(--sev-critical); }
.cover .g-A { color: oklch(0.80 0.15 150); } .cover .g-B { color: oklch(0.84 0.16 128); }
.cover .g-C { color: oklch(0.85 0.14 85); } .cover .g-D { color: oklch(0.77 0.16 52); } .cover .g-F { color: oklch(0.70 0.18 28); }

/* ---------- Section heads ---------- */
.section-head { display: grid; grid-template-columns: 14mm 1fr; align-items: baseline; margin-bottom: 8mm;
  padding-bottom: 4mm; border-bottom: 1px solid var(--rule); }
.section-no { font-size: 9pt; font-weight: 700; color: var(--blue); letter-spacing: .06em; }
.section-title { font-size: 21pt; font-weight: 800; letter-spacing: -.015em; }
h3.sub { font-size: 11.5pt; font-weight: 700; margin: 9mm 0 3.5mm; }
.lead { font-size: 10.5pt; color: var(--ink-2); max-width: 150mm; margin-bottom: 7mm; }

/* ---------- Severity label: dot + text, color as data ---------- */
.sev { display: inline-flex; align-items: center; gap: 1.6mm; font-size: 8pt; font-weight: 600; color: var(--ink); white-space: nowrap; }
.sev::before { content: ""; width: 2.2mm; height: 2.2mm; border-radius: 50%; background: var(--sev-info); flex: none; }
.sev-critical::before { background: var(--sev-critical); } .sev-high::before { background: var(--sev-high); }
.sev-medium::before { background: var(--sev-medium); } .sev-low::before { background: var(--sev-low); }

/* ---------- Executive summary ---------- */
.verdict { display: grid; grid-template-columns: 46mm 1fr; gap: 12mm; align-items: start; }
.verdict-grade { font-size: 84pt; font-weight: 800; line-height: .85; letter-spacing: -.04em; }
.verdict-score { margin-top: 4mm; font-size: 15pt; font-weight: 700; color: var(--navy); }
.verdict-score span { font-size: 9pt; color: var(--ink-3); font-weight: 500; }
.verdict-text { margin-top: 2mm; font-size: 9pt; color: var(--ink-2); }
.verdict-cap { margin-top: 2mm; font-size: 8pt; font-weight: 600; color: var(--sev-high); }
.kicker { font-size: 7pt; font-weight: 600; letter-spacing: .14em; text-transform: uppercase; color: var(--ink-3); }
.dist { display: flex; height: 2.6mm; border-radius: 2mm; overflow: hidden; background: var(--tint); gap: .6mm; margin: 2.5mm 0 3mm; }
.dist span { display: block; }
.dist .d-critical { background: var(--sev-critical); } .dist .d-high { background: var(--sev-high); }
.dist .d-medium { background: var(--sev-medium); } .dist .d-low { background: var(--sev-low); }
.legend { display: flex; gap: 6mm; flex-wrap: wrap; margin-bottom: 8mm; }
.legend .count { font-weight: 700; color: var(--navy); margin-left: 1mm; }
.areas { width: 100%; border-collapse: collapse; margin-top: 2.5mm; }
.areas td { padding: 2.4mm 0; border-top: 1px solid var(--rule); vertical-align: middle; }
.areas tr:last-child td { border-bottom: 1px solid var(--rule); }
.area-name { width: 50%; font-weight: 500; }
.area-track { padding-right: 6mm !important; }
.track { height: 1.6mm; border-radius: 1mm; background: var(--tint); }
.track i { display: block; height: 100%; border-radius: 1mm; }
.track .b-A { background: var(--sev-low); } .track .b-B { background: var(--grade-b); } .track .b-C { background: var(--sev-medium); }
.track .b-D { background: var(--sev-high); } .track .b-F { background: var(--sev-critical); }
.area-gap { text-align: right; font-size: 9pt; font-weight: 600; color: var(--ink-2); }
.gaps { margin-top: 5mm; padding: 4mm 5mm; border: 1px solid var(--rule); break-inside: avoid; }
.gaps h4 { margin: 0 0 1mm; } .gaps p { margin: 0 0 1mm; } .gaps ul { margin: 0; padding-left: 5mm; }
.area-grade { width: 8mm; text-align: right; font-weight: 800; font-size: 11pt; }

.priorities { display: grid; gap: 5mm; }
.priority { display: grid; grid-template-columns: 14mm 1fr; break-inside: avoid; }
.priority-no { font-size: 18pt; font-weight: 800; color: var(--blue); line-height: 1; letter-spacing: -.02em; }
.priority h4 { font-size: 11pt; margin: 1.2mm 0 1.2mm; }
.priority p { font-size: 9pt; color: var(--ink-2); margin: 0; }

.progress { margin: 0 0 10mm; background: var(--tint); border-radius: 2.5mm; padding: 6mm; break-inside: avoid;
  display: grid; grid-template-columns: 1fr 1fr 34mm; gap: 7mm; }
.progress h4 { grid-column: 1 / -1; font-size: 10.5pt; }
.progress-num { font-size: 20pt; font-weight: 800; line-height: 1; color: var(--navy); }
.progress-num small { font-size: 8.5pt; font-weight: 600; color: var(--ink-2); margin-left: 1.5mm; letter-spacing: 0; }
.progress ul { margin: 2.5mm 0 0; padding-left: 4mm; font-size: 8.5pt; color: var(--ink-2); line-height: 1.45; }
.progress-grades { font-size: 20pt; font-weight: 800; line-height: 1; letter-spacing: -.02em; }
.progress-grades .arrow { color: var(--ink-3); font-weight: 400; margin: 0 1.5mm; }
.ok { color: var(--sev-low); } .warn { color: var(--sev-high); }

/* ---------- Action plan ---------- */
.plan-block { margin-bottom: 9mm; break-inside: avoid; }
.plan-head { break-after: avoid; }
.plan-head { display: grid; grid-template-columns: 10mm 1fr auto; align-items: baseline; gap: 3mm; margin-bottom: 2.5mm; }
.plan-tag { font-size: 7.5pt; font-weight: 700; color: var(--paper); background: var(--navy); border-radius: 1mm; text-align: center; padding: .7mm 0; }
.plan-tag.p1 { background: var(--sev-critical); } .plan-tag.p3 { background: var(--blue); }
.plan-head h3 { font-size: 12pt; }
.plan-head .muted { font-size: 8.5pt; }
table.plan { width: 100%; border-collapse: collapse; font-size: 8.75pt; }
table.plan th { text-align: left; font-size: 7pt; letter-spacing: .12em; text-transform: uppercase; color: var(--ink-3);
  font-weight: 600; padding: 2mm 2.5mm 2mm 0; border-bottom: 1px solid var(--navy); }
table.plan td { padding: 2.8mm 2.5mm 2.8mm 0; border-bottom: 1px solid var(--rule); vertical-align: top; }
table.plan tr { break-inside: avoid; }
table.plan .issue { font-weight: 500; color: var(--ink); }
table.plan .issue .sev { display: flex; margin-bottom: .8mm; }
.ref { font-family: var(--mono); font-size: 7.5pt; color: var(--blue); white-space: nowrap; }
.box { display: inline-block; width: 3.6mm; height: 3.6mm; border: 1px solid var(--ink-3); border-radius: .6mm; }

/* ---------- Findings: dossier layout (meta column + content), hairline separated ---------- */
.finding { display: grid; grid-template-columns: 36mm 1fr; gap: 8mm; padding: 7mm 0; border-top: 1px solid var(--rule); break-inside: avoid; }
.finding:first-of-type { border-top: 0; padding-top: 0; }
.finding-aside { font-size: 8pt; color: var(--ink-2); }
.finding-aside .ref { display: block; font-size: 8.5pt; margin-bottom: 2mm; }
.finding-aside dl { margin: 4mm 0 0; }
.finding-aside dt { font-size: 6.75pt; letter-spacing: .14em; text-transform: uppercase; color: var(--ink-3); font-weight: 600; margin-top: 2.5mm; }
.finding-aside dd { margin: .5mm 0 0; color: var(--ink); font-weight: 500; }
.finding-main h3 { font-size: 13pt; font-weight: 700; letter-spacing: -.005em; margin-bottom: 2.5mm; }
.finding-main h4 { font-size: 7pt; letter-spacing: .14em; text-transform: uppercase; color: var(--ink-3); font-weight: 600; margin: 4mm 0 1.5mm; }
.finding-main ol { margin: 0; padding-left: 5mm; }
.finding-main li { margin-bottom: 1mm; }
.evidence { display: block; font-family: var(--mono); font-size: 7.75pt; line-height: 1.5; color: var(--ink); background: var(--tint);
  border-radius: 1.5mm; padding: 2mm 3mm; margin-bottom: 1.5mm; white-space: pre-wrap; word-break: break-all; }
.tech-note { font-size: 7.5pt; color: var(--ink-3); margin-top: 3mm; }

/* ---------- Technical profile & scope ---------- */
.two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 12mm; }
table.kv, table.mini { width: 100%; border-collapse: collapse; font-size: 8.75pt; }
table.kv th { text-align: left; width: 36%; color: var(--ink-2); font-weight: 500; padding: 2.2mm 3mm 2.2mm 0; vertical-align: top; border-top: 1px solid var(--rule); }
table.kv td { padding: 2.2mm 0; border-top: 1px solid var(--rule); word-break: break-word; }
table.kv tr:last-child th, table.kv tr:last-child td { border-bottom: 1px solid var(--rule); }
table.mini th { text-align: left; font-size: 7pt; letter-spacing: .12em; text-transform: uppercase; color: var(--ink-3);
  font-weight: 600; padding: 1.8mm 2.5mm 1.8mm 0; border-bottom: 1px solid var(--navy); }
table.mini td { padding: 2mm 2.5mm 2mm 0; border-bottom: 1px solid var(--rule); vertical-align: top; }
table.mini tr { break-inside: avoid; }
.yes { color: var(--sev-low); font-weight: 600; } .no { color: var(--sev-critical); font-weight: 600; }
.checklist { margin: 0; padding-left: 4.5mm; columns: 2; column-gap: 10mm; }
.checklist li { margin-bottom: 1.2mm; break-inside: avoid; }

/* ---------- Closing page (drenched navy, mirrored motif, single call to action) ---------- */
.closing { height: 297mm; background: var(--navy); color: var(--on-navy); padding: 20mm 22mm 17mm;
  display: grid; grid-template-rows: auto 1fr auto; position: relative; overflow: hidden; }
.closing > *:not(.closing-mark) { position: relative; }
.closing-mark { position: absolute; left: -52mm; top: 62mm; height: 180mm; fill: oklch(0.275 0.08 262); }
.closing-logo { height: 12mm; }
.closing-body { align-self: center; display: grid; grid-template-columns: 1.1fr 1fr; gap: 14mm; align-items: start; }
.closing h2 { color: var(--on-navy); font-size: 25pt; font-weight: 800; letter-spacing: -.02em; line-height: 1.14; margin-top: 5mm; }
.closing-lead { color: var(--on-navy-2); font-size: 10pt; margin-top: 5mm; }
.cta { display: grid; grid-template-columns: 30mm 1fr; gap: 5mm; align-items: center; margin-top: 8mm; }
.qr { width: 30mm; height: 30mm; display: block; border-radius: 1.5mm; }
.qr .qr-bg { fill: var(--paper); } .qr .qr-fg { fill: var(--navy); }
.cta-title { font-size: 11pt; font-weight: 700; color: var(--lime); }
.cta-sub { font-size: 9.5pt; color: var(--on-navy); margin-top: 1mm; }
.cta-ref { white-space: nowrap; font-family: var(--mono); font-size: 7pt; color: var(--on-navy-2); margin-top: 2.5mm; }
.services { list-style: none; margin: 0; padding: 0; }
.services li { display: grid; grid-template-columns: 11mm 1fr; padding: 5mm 0; border-top: 1px solid var(--on-navy-rule); }
.services li:last-child { border-bottom: 1px solid var(--on-navy-rule); }
.services .n { color: var(--lime); font-weight: 700; font-size: 9pt; }
.services h3 { color: var(--on-navy); font-size: 11.5pt; margin-bottom: 1.2mm; }
.services p { color: var(--on-navy-2); font-size: 9pt; margin: 0; }
.closing-foot { display: grid; grid-template-columns: 1.1fr 1fr; gap: 14mm; align-items: end; }
.sign-line { width: 55mm; height: 14mm; border-bottom: 1px solid oklch(0.97 0.01 262 / .5); margin-bottom: 2.5mm; }
.consultant-name { font-size: 11pt; font-weight: 700; color: var(--on-navy); }
.consultant-title { font-size: 8.5pt; color: var(--on-navy-2); margin-top: .5mm; }
.closing-contact { display: grid; gap: 2.5mm; margin: 0; }
.closing-contact div { display: grid; grid-template-columns: 20mm 1fr; align-items: baseline; }
.closing-contact dt { font-size: 7pt; letter-spacing: .14em; text-transform: uppercase; color: var(--lime); font-weight: 600; }
.closing-contact dd { margin: 0; white-space: nowrap; font-size: 10pt; color: var(--on-navy); font-weight: 500; }

/* ---------- SEO: Core Web Vitals tiles ---------- */
.cwv { display: grid; grid-template-columns: repeat(4, 1fr); gap: 4mm; margin: 2.5mm 0 7mm; }
.cwv-item { border-top: 2px solid var(--rule); padding-top: 2mm; }
.cwv-item.rate-good { border-top-color: var(--sev-low); } .cwv-item.rate-mid { border-top-color: var(--sev-medium); }
.cwv-item.rate-poor { border-top-color: var(--sev-critical); }
.cwv-value { font-size: 17pt; font-weight: 800; color: var(--navy); line-height: 1.15; margin-top: 1mm; letter-spacing: -.01em; }
.cwv-value span { font-size: 8pt; font-weight: 500; color: var(--ink-3); }
.cwv-rate { font-size: 7.5pt; font-weight: 600; margin-top: .5mm; color: var(--ink-2); }
.rate-good .cwv-rate { color: var(--sev-low); } .rate-poor .cwv-rate { color: var(--sev-critical); } .rate-mid .cwv-rate { color: oklch(0.6 0.13 75); }
`;
