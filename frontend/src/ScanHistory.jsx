import { useEffect, useState } from 'react';
import { ChevronLeft, FolderOpen, Trash2 } from 'lucide-react';
import { NO_GRADE } from './report/analyze';

const fmt = (iso) => new Date(iso).toLocaleString('vi-VN', { dateStyle: 'short', timeStyle: 'short' });

/** Every completed scan on this computer: reopen one to read it or export its PDF again. */
export default function ScanHistory({ disabled, onOpen, onBack }) {
  const [scans, setScans] = useState(null);
  const [query, setQuery] = useState('');
  const [confirming, setConfirming] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    window.backend.listScans().then(setScans).catch(() => { setScans([]); setError('Không đọc được lịch sử quét.'); });
  }, []);

  const remove = async (id) => {
    if (confirming !== id) {
      setConfirming(id);
      return;
    }
    try {
      await window.backend.deleteScan(id);
      setScans((all) => all.filter((s) => s.id !== id));
    } catch {
      setError('Không xoá được lượt quét.');
    }
    setConfirming(null);
  };

  const words = query.trim().toLowerCase();
  const shown = (scans || []).filter((s) => !words || [s.domain, s.operator, s.authorization].some((v) => (v || '').toLowerCase().includes(words)));

  return (
    <div className="report-view">
      <div className="report-actions">
        <button className="action-btn" onClick={onBack}><ChevronLeft size={14} /> QUAY LẠI</button>
      </div>
      <h2 className="history-title">Lịch sử quét</h2>
      <p className="history-note">Lưu trên máy này, gồm mọi lượt quét hoàn tất từ phiên bản 1.3.0. Mở lại để xem hoặc xuất PDF mà không cần quét lại.</p>
      <input className="history-search" value={query} onChange={(e) => setQuery(e.target.value)}
        aria-label="Tìm lượt quét" placeholder="Tìm theo tên miền, người quét hoặc căn cứ ủy quyền" />
      {error && <p className="log-crit" role="alert">{error}</p>}
      {scans && shown.length === 0 && !error && (
        <p className="history-note">{scans.length ? 'Không có lượt quét nào khớp.' : 'Chưa có lượt quét nào. Kết quả sẽ tự lưu vào đây khi quét xong.'}</p>
      )}
      {shown.length > 0 && (
        <table className="seo-table history-table">
          <thead><tr><th>Thời điểm</th><th>Website</th><th>Hạng</th><th>Phát hiện</th><th>Người quét</th><th>Căn cứ ủy quyền</th><th>Thao tác</th></tr></thead>
          <tbody>
            {shown.map((s) => (
              <tr key={s.id}>
                <td>{fmt(s.scannedAt)}</td>
                <td>{s.domain}</td>
                <td>{s.grade || NO_GRADE}</td>
                <td>{s.findings}</td>
                <td>{s.operator}</td>
                <td>{s.authorization}</td>
                <td className="history-actions">
                  <button className="action-btn primary" disabled={disabled} onClick={() => onOpen(s.id)}><FolderOpen size={12} /> MỞ</button>
                  <button className="action-btn" disabled={disabled} onClick={() => remove(s.id)} onBlur={() => setConfirming(null)}>
                    <Trash2 size={12} /> {confirming === s.id ? 'XOÁ VĨNH VIỄN?' : 'XOÁ'}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
