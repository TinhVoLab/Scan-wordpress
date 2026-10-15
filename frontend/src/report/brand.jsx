import QRCode from 'qrcode';

// The "X" of the X-DMAIC logo (left chevron + two right blades), traced on a 360x412 grid.
// Used oversized and tone-on-tone as the brand motif on the cover and closing pages.
export function BrandMark({ className, mirrored = false }) {
  return (
    <svg className={className} viewBox="0 0 360 412" aria-hidden="true"
      style={mirrored ? { transform: 'scaleX(-1)' } : undefined}>
      <polygon points="0,18 262,206 0,394 0,282 90,206 0,130" />
      <polygon points="196,128 360,4 360,126 276,190" />
      <polygon points="196,284 276,222 360,286 360,408" />
    </svg>
  );
}

// QR code rendered as crisp vector modules (no network, prints sharply at any size)
export function QrCode({ text, className }) {
  const { modules } = QRCode.create(text, { errorCorrectionLevel: 'M' });
  const n = modules.size;
  let d = '';
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (modules.get(r, c)) d += `M${c + 2},${r + 2}h1v1h-1z`;
    }
  }
  return (
    <svg className={className} viewBox={`0 0 ${n + 4} ${n + 4}`} shapeRendering="crispEdges" role="img" aria-label={text}>
      <rect width={n + 4} height={n + 4} className="qr-bg" />
      <path d={d} className="qr-fg" />
    </svg>
  );
}
