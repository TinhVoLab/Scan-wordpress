// Security report areas used by the PDF analysis
export const AREAS = [
  { id: 'tls', name: 'Mã hoá kết nối & chứng chỉ', categories: ['Transport Layer Security'] },
  { id: 'headers', name: 'Cấu hình bảo mật trình duyệt', categories: ['Security Headers'] },
  { id: 'session', name: 'Đăng nhập & phiên làm việc', categories: ['Session Management', 'Authentication', 'Authentication Bypass / DoS'] },
  { id: 'exposure', name: 'Lộ lọt thông tin & cấu hình', categories: ['Information Disclosure', 'Sensitive Data Exposure', 'Critical Exposure', 'Configuration', 'Web Server Configuration', 'Network Security'] },
  { id: 'injection', name: 'Lỗ hổng chèn mã (Injection/XSS)', categories: ['SQL Injection', 'SQL Injection (Blind)', 'Cross-Site Scripting (XSS)', 'Code Injection', 'Malicious Code Injection'] },
  // Only scored when WordPress components were actually inventoried
  { id: 'components', name: 'Plugin, theme và mã nguồn WordPress', categories: ['Vulnerable Component'], requiresComponents: true },
];
