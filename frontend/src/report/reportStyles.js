// Print stylesheet for the client PDF (A4). X-DMAIC brand: navy #0b1a3a, blue #005eff, lime #beff01.
export const REPORT_CSS = `
:root {
  --navy: #0b1a3a; --blue: #005eff; --lime: #beff01; --ink: #1f2733; --muted: #5b6472;
  --line: #e3e7ee; --soft: #f4f6fa;
  --critical: #b4232c; --high: #e8590c; --medium: #e0a100; --low: #2f9e44; --info: #868e96;
}
@page { size: A4; margin: 16mm 15mm 18mm; }
@page :first { margin: 0; }
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  font-family: "Montserrat", "Inter", -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  color: var(--ink); font-size: 10.5pt; line-height: 1.55;
  -webkit-print-color-adjust: exact; print-color-adjust: exact;
}
.page-break { break-before: page; }
h1, h2, h3 { color: var(--navy); line-height: 1.25; margin: 0; }
p { margin: 0 0 8px; }
.muted { color: var(--muted); }
.mono, code { font-family: "SF Mono", Menlo, Consolas, monospace; font-size: 8.5pt; }
.nowrap { white-space: nowrap; }

/* Cover */
.cover { height: 297mm; display: flex; flex-direction: column; padding: 22mm 20mm 16mm; position: relative; overflow: hidden;
  background: linear-gradient(160deg, #ffffff 0%, #ffffff 58%, var(--soft) 58%); }
.cover::before { content: ""; position: absolute; right: -40mm; top: -40mm; width: 140mm; height: 140mm; border-radius: 50%;
  background: radial-gradient(circle, rgba(0,94,255,.10), rgba(0,94,255,0) 70%); }
.cover-top { display: flex; justify-content: space-between; align-items: center; position: relative; }
.cover-logo { height: 15mm; }
.confidential { font-size: 8pt; letter-spacing: .2em; font-weight: 700; color: var(--navy); border: 1.5px solid var(--navy); padding: 4px 10px; }
.cover-main { margin-top: 48mm; position: relative; }
.eyebrow { text-transform: uppercase; letter-spacing: .18em; font-size: 9.5pt; font-weight: 700; color: var(--blue); }
.eyebrow::after { content: ""; display: block; width: 18mm; height: 3px; background: var(--lime); margin-top: 8px; }
.cover-domain { font-size: 34pt; font-weight: 800; margin: 12mm 0 4mm; word-break: break-all; }
.cover-client { font-size: 13pt; color: var(--muted); }
.cover-grade { display: flex; align-items: center; gap: 8mm; margin-top: 18mm; }
.cover-grade-label { text-transform: uppercase; letter-spacing: .12em; font-size: 8.5pt; color: var(--muted); font-weight: 700; }
.cover-grade-text { font-size: 14pt; font-weight: 600; color: var(--navy); max-width: 110mm; }
.cover-meta { margin-top: auto; width: 100%; border-collapse: collapse; font-size: 9pt; position: relative; }
.cover-meta th { text-align: left; color: var(--muted); font-weight: 600; padding: 6px 8px 6px 0; width: 22%; }
.cover-meta td { padding: 6px 12px 6px 0; border-bottom: 1px solid var(--line); color: var(--navy); font-weight: 600; word-break: break-all; }
.cover-foot { margin-top: 8mm; font-size: 8pt; color: var(--muted); border-top: 3px solid var(--navy); padding-top: 4mm; }

/* Grade badges */
.grade { display: inline-flex; align-items: center; justify-content: center; font-weight: 800; color: #fff; border-radius: 50%; }
.grade-lg { width: 30mm; height: 30mm; font-size: 46pt; box-shadow: 0 0 0 4px #fff, 0 0 0 6px var(--line); }
.grade-sm { width: 8mm; height: 8mm; font-size: 10pt; }
.grade-A { background: #2f9e44; } .grade-B { background: #66a80f; } .grade-C { background: #e0a100; }
.grade-D { background: #e8590c; } .grade-F { background: #b4232c; }

/* Sections */
.section-title { font-size: 18pt; font-weight: 800; margin-bottom: 6mm; padding-bottom: 3mm; border-bottom: 2px solid var(--navy); display: flex; align-items: baseline; gap: 4mm; }
.section-no { color: var(--blue); font-size: 12pt; font-weight: 800; }
h3.sub { font-size: 11.5pt; margin: 7mm 0 3mm; }
.lead { color: var(--muted); }

/* Severity */
.sev { display: inline-block; font-size: 7.5pt; font-weight: 700; text-transform: uppercase; letter-spacing: .04em; padding: 1px 7px; border-radius: 10px; color: #fff; white-space: nowrap; vertical-align: middle; }
.sev-critical { background: var(--critical); } .sev-high { background: var(--high); } .sev-medium { background: var(--medium); }
.sev-low { background: var(--low); } .sev-info { background: var(--info); }

/* Executive summary */
.summary-grid { display: grid; grid-template-columns: 52mm 1fr; gap: 8mm; align-items: start; }
.summary-grade { text-align: center; background: var(--soft); border-radius: 4mm; padding: 6mm 4mm; }
.summary-grade p { font-size: 9pt; color: var(--muted); margin-top: 3mm; }
.summary-grade p.capped { font-size: 8pt; color: var(--high); margin-top: 1mm; font-weight: 600; }
.summary-score { font-size: 22pt; font-weight: 800; color: var(--navy); margin-top: 4mm; }
.summary-score span { font-size: 11pt; color: var(--muted); }
.sev-row { display: grid; grid-template-columns: repeat(4, 1fr); gap: 3mm; margin-bottom: 5mm; }
.sev-tile { border-radius: 3mm; padding: 3mm; color: #fff; }
.sev-tile-critical { background: var(--critical); } .sev-tile-high { background: var(--high); }
.sev-tile-medium { background: var(--medium); } .sev-tile-low { background: var(--low); }
.sev-num { font-size: 20pt; font-weight: 800; line-height: 1; }
.sev-label { font-size: 8pt; text-transform: uppercase; letter-spacing: .05em; margin-top: 2mm; }
.areas { width: 100%; border-collapse: collapse; }
.areas td { padding: 2.2mm 0; border-bottom: 1px solid var(--line); vertical-align: middle; }
.area-name { width: 52%; font-weight: 600; font-size: 9.5pt; }
.area-bar { padding-right: 4mm !important; }
.area-bar .bar { height: 3mm; border-radius: 2mm; min-width: 2mm; }
.bar-A { background: #2f9e44; } .bar-B { background: #66a80f; } .bar-C { background: #e0a100; } .bar-D { background: #e8590c; } .bar-F { background: #b4232c; }
.area-grade { width: 10mm; text-align: right; }
.callout { border-radius: 3mm; padding: 4mm 5mm; margin-top: 6mm; break-inside: avoid; }
.callout h3 { font-size: 11pt; margin-bottom: 3mm; }
.callout-progress { background: #eef4ff; border-left: 4px solid var(--blue); }
.progress-cols { display: grid; grid-template-columns: 1fr 1fr 0.55fr; gap: 6mm; font-size: 9pt; }
.progress-cols ul { margin: 1.5mm 0 0; padding-left: 4mm; color: var(--muted); font-size: 8.5pt; line-height: 1.4; }
.progress-num { font-size: 18pt; font-weight: 800; line-height: 1.1; }
.progress-num.ok { color: var(--low); } .progress-num.warn { color: var(--high); }
.progress-grade { display: flex; align-items: center; gap: 2mm; font-weight: 700; margin-bottom: 1mm; }
.top-actions { padding-left: 5mm; margin: 0; }
.top-actions li { margin-bottom: 3.5mm; break-inside: avoid; }
.top-actions .muted { font-size: 9.5pt; }
.top-head { margin-bottom: 1mm; }
.ref { white-space: nowrap; font-family: "SF Mono", Menlo, Consolas, monospace; font-size: 8pt; color: var(--blue); font-weight: 700; }

/* Action plan */
.plan-block { break-inside: auto; margin-bottom: 6mm; }
.plan-title { font-size: 11pt; padding: 2.5mm 4mm; color: #fff; border-radius: 2mm 2mm 0 0; display: flex; justify-content: space-between; align-items: baseline; }
.plan-title span { font-size: 8.5pt; font-weight: 500; opacity: .9; }
.plan-0 { background: var(--critical); } .plan-1 { background: var(--navy); } .plan-2 { background: var(--blue); }
table.plan { width: 100%; border-collapse: collapse; font-size: 9pt; }
table.plan th { text-align: left; background: var(--soft); color: var(--muted); font-size: 8pt; text-transform: uppercase; letter-spacing: .04em; padding: 2mm; }
table.plan td { padding: 2.2mm 2mm; border-bottom: 1px solid var(--line); vertical-align: top; }
table.plan tr { break-inside: avoid; }
td.check { text-align: center; font-size: 12pt; color: var(--muted); }

/* Findings */
.finding { border: 1px solid var(--line); border-left: 4px solid var(--info); border-radius: 2mm; margin-bottom: 5mm; break-inside: avoid; }
.finding-critical { border-left-color: var(--critical); } .finding-high { border-left-color: var(--high); }
.finding-medium { border-left-color: var(--medium); } .finding-low { border-left-color: var(--low); }
.finding header { display: flex; align-items: center; gap: 3mm; padding: 3mm 4mm; background: var(--soft); }
.finding header h3 { font-size: 11pt; }
.finding-body { padding: 3mm 4mm 4mm; }
.kv { display: grid; grid-template-columns: 30mm 1fr; gap: 4mm; margin-bottom: 2.5mm; }
.kv .k { font-weight: 700; color: var(--navy); font-size: 9pt; }
.kv ol { margin: 0; padding-left: 4.5mm; }
.evidence { display: block; background: #0f172a; color: #e2e8f0; padding: 1.5mm 2.5mm; border-radius: 1.5mm; margin-bottom: 1.5mm; white-space: pre-wrap; word-break: break-all; }
.finding-meta { display: flex; flex-wrap: wrap; gap: 2mm 6mm; font-size: 8.5pt; color: var(--muted); border-top: 1px dashed var(--line); padding-top: 2.5mm; margin-top: 3mm; }
.tech-note { font-size: 7.5pt; color: var(--info); margin-top: 1.5mm; }

/* Technical profile */
.two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 8mm; }
table.kvtable, table.mini { width: 100%; border-collapse: collapse; font-size: 9pt; }
table.kvtable th { text-align: left; width: 34%; color: var(--muted); font-weight: 600; padding: 2mm 3mm 2mm 0; vertical-align: top; }
table.kvtable td { padding: 2mm 0; border-bottom: 1px solid var(--line); word-break: break-word; }
table.mini th { text-align: left; background: var(--soft); color: var(--muted); font-size: 8pt; padding: 1.8mm 2mm; }
table.mini td { padding: 1.8mm 2mm; border-bottom: 1px solid var(--line); vertical-align: top; }
table.mini tr { break-inside: avoid; }
td.ok { color: var(--low); font-weight: 700; } td.bad { color: var(--critical); font-weight: 700; }
.checklist { padding-left: 5mm; margin: 0; }
.checklist li { margin-bottom: 1mm; }

/* Contact */
.contact { text-align: center; padding-top: 30mm; }
.contact-logo { height: 16mm; margin-bottom: 12mm; }
.contact h2 { font-size: 20pt; margin-bottom: 10mm; }
.services { display: grid; grid-template-columns: repeat(3, 1fr); gap: 5mm; text-align: left; margin-bottom: 14mm; }
.services div { background: var(--soft); border-radius: 3mm; padding: 5mm; border-top: 3px solid var(--blue); }
.services h3 { font-size: 11pt; margin-bottom: 2mm; }
.services p { font-size: 9pt; color: var(--muted); margin: 0; }
.contact-box { display: inline-block; text-align: left; background: var(--navy); color: #fff; border-radius: 3mm; padding: 6mm 10mm; font-size: 10.5pt; line-height: 2; }
.contact-box b { display: inline-block; width: 22mm; color: var(--lime); }
`;
