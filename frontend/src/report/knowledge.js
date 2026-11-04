// Vietnamese knowledge base: turns raw scanner findings into business impact,
// concrete remediation steps, owner and effort for the client-facing PDF report.
// Matched by finding title (regex); unmatched findings fall back to the category entry,
// then to the scanner's own English text. A rule may set `severity` to recalibrate the
// scanner's generic rating to the real-world risk (as a consultant would).

const OWNER = {
  hosting: 'Quản trị hosting / máy chủ',
  dev: 'Lập trình viên website',
  wp: 'Quản trị WordPress',
  dns: 'Quản trị tên miền / SSL',
};

export const FINDINGS_KB = [
  // --- TLS / certificate ---
  {
    match: /SSL Certificate Expired/i,
    title: 'Chứng chỉ SSL đã hết hạn',
    impact: 'Trình duyệt hiển thị cảnh báo "Không an toàn" toàn màn hình. Hầu hết khách truy cập sẽ rời đi ngay, đơn hàng và form liên hệ gần như dừng hoàn toàn, Google giảm thứ hạng.',
    fix: ['Gia hạn hoặc cấp lại chứng chỉ (Let\'s Encrypt miễn phí trong aaPanel/cPanel).', 'Bật tự động gia hạn để không tái diễn.', 'Kiểm tra lại bằng trình duyệt ở chế độ ẩn danh.'],
    effort: '15–30 phút', owner: OWNER.dns,
  },
  {
    match: /SSL Certificate Expiring Soon/i,
    title: 'Chứng chỉ SSL sắp hết hạn',
    impact: 'Khi hết hạn, website sẽ bị trình duyệt chặn với cảnh báo bảo mật, gây gián đoạn kinh doanh đột ngột.',
    fix: ['Gia hạn chứng chỉ trước ngày hết hạn.', 'Bật tự động gia hạn (auto-renew) và cảnh báo qua email.'],
    effort: '15 phút', owner: OWNER.dns,
  },
  {
    match: /Self-Signed Certificate/i,
    title: 'Chứng chỉ SSL tự ký (không được tin cậy)',
    impact: 'Trình duyệt không tin cậy chứng chỉ này nên hiển thị cảnh báo; khách hàng không thể phân biệt với một website giả mạo.',
    fix: ['Thay bằng chứng chỉ từ tổ chức uy tín (Let\'s Encrypt miễn phí hoặc chứng chỉ thương mại).'],
    effort: '30 phút', owner: OWNER.dns,
  },
  {
    match: /Deprecated TLS Version/i,
    title: 'Máy chủ còn hỗ trợ giao thức mã hoá lỗi thời (TLS 1.0/1.1)',
    impact: 'Giao thức cũ có điểm yếu đã biết, cho phép kẻ tấn công trên cùng mạng (Wi-Fi công cộng) giải mã dữ liệu. Không đạt yêu cầu PCI DSS nếu website có thanh toán.',
    fix: ['Chỉ bật TLS 1.2 và TLS 1.3 trong cấu hình web server (Nginx: ssl_protocols TLSv1.2 TLSv1.3;).', 'Nếu dùng Cloudflare: SSL/TLS → Edge Certificates → Minimum TLS Version = 1.2.'],
    effort: '15 phút', owner: OWNER.hosting,
  },
  {
    match: /Weak Cipher Suites Accepted/i,
    title: 'Máy chủ chấp nhận bộ mã hoá yếu (RC4, 3DES)',
    impact: 'Bộ mã hoá lỗi thời có thể bị phá trong một số điều kiện, làm lộ dữ liệu truyền giữa khách hàng và website. Không đạt yêu cầu PCI DSS.',
    fix: ['Chỉ cho phép bộ mã hoá hiện đại (AES-GCM, ChaCha20-Poly1305) theo cấu hình "Intermediate" của Mozilla.', 'Nếu dùng Cloudflare: bật cấu hình TLS hiện đại trong mục Edge Certificates.'],
    effort: '15–30 phút', owner: OWNER.hosting,
  },
  {
    match: /SSL (Connection Timeout|Scan Incomplete)|SSL\/TLS Connection Error/i,
    title: 'Không kiểm tra được kết nối mã hoá (HTTPS)',
    impact: 'Kết nối HTTPS không ổn định hoặc bị chặn, khách truy cập có thể gặp lỗi khi vào website.',
    fix: ['Kiểm tra cổng 443 và tường lửa máy chủ.', 'Kiểm tra cấu hình chứng chỉ và chuỗi chứng chỉ trung gian.'],
    effort: '30–60 phút', owner: OWNER.hosting,
  },
  {
    match: /HSTS Misconfigured|Missing HTTP Strict Transport Security/i,
    title: 'Chưa bắt buộc kết nối HTTPS (thiếu HSTS)',
    impact: 'Khách truy cập qua Wi-Fi công cộng có thể bị chuyển hướng sang bản HTTP không mã hoá, để lộ thông tin đăng nhập và dữ liệu form.',
    fix: ['Thêm header: Strict-Transport-Security: max-age=31536000; includeSubDomains.', 'Đảm bảo mọi trang đều chuyển hướng HTTP → HTTPS trước khi bật.'],
    effort: '15 phút', owner: OWNER.hosting,
  },

  // --- Security headers ---
  {
    match: /Missing Content Security Policy|CSP Contains Unsafe|CSP Uses Wildcard/i,
    title: 'Chưa có (hoặc cấu hình lỏng) chính sách nội dung CSP',
    impact: 'CSP là lớp phòng thủ chính chống chèn mã độc (XSS), loại tấn công dùng để đánh cắp tài khoản, chèn quảng cáo cờ bạc hoặc chuyển hướng khách sang trang lừa đảo.',
    fix: ['Bắt đầu với chế độ theo dõi: Content-Security-Policy-Report-Only để không làm hỏng website.', 'Liệt kê các nguồn script/style hợp lệ (Google Analytics, Facebook Pixel…), loại bỏ \'unsafe-inline\' và ký tự *.', 'Chuyển sang chế độ chặn khi không còn cảnh báo.'],
    effort: '2–8 giờ', owner: OWNER.dev,
  },
  {
    match: /Missing X-Frame-Options|Invalid X-Frame-Options/i,
    title: 'Website có thể bị nhúng vào trang giả mạo (Clickjacking)',
    impact: 'Kẻ xấu nhúng website của bạn vào một trang khác và lừa người dùng bấm vào nút ẩn (đăng nhập, xác nhận, thanh toán).',
    fix: ['Thêm header: X-Frame-Options: SAMEORIGIN (hoặc CSP frame-ancestors \'self\').'],
    effort: '10 phút', owner: OWNER.hosting,
  },
  {
    match: /Missing X-Content-Type-Options/i,
    title: 'Thiếu header chống đoán sai loại tệp (X-Content-Type-Options)',
    impact: 'Trình duyệt có thể thực thi tệp tải lên như mã JavaScript, mở đường cho tấn công chèn mã.',
    fix: ['Thêm header: X-Content-Type-Options: nosniff.'],
    effort: '5 phút', owner: OWNER.hosting,
  },
  {
    match: /Missing Referrer-Policy/i,
    title: 'Thiếu chính sách Referrer',
    impact: 'Đường dẫn nội bộ (có thể chứa mã đơn hàng, token) bị gửi kèm sang website bên thứ ba.',
    fix: ['Thêm header: Referrer-Policy: strict-origin-when-cross-origin.'],
    effort: '5 phút', owner: OWNER.hosting,
  },
  {
    match: /Missing Permissions-Policy/i,
    title: 'Chưa giới hạn quyền truy cập thiết bị (Permissions-Policy)',
    impact: 'Script bên thứ ba có thể xin quyền camera, micro, vị trí trên website của bạn.',
    fix: ['Thêm header: Permissions-Policy: camera=(), microphone=(), geolocation=().'],
    effort: '5 phút', owner: OWNER.hosting,
  },
  {
    match: /Missing Cross-Origin/i,
    title: 'Thiếu header cô lập nguồn gốc (Cross-Origin policies)',
    impact: 'Lớp bảo vệ bổ sung giúp cô lập website khỏi các trang khác; mức ảnh hưởng thấp nhưng nên có trong cấu hình chuẩn.',
    fix: ['Bổ sung COOP/CORP phù hợp sau khi kiểm thử (Cross-Origin-Opener-Policy: same-origin-allow-popups).'],
    effort: '30 phút', owner: OWNER.dev,
  },

  // --- Cookies / session ---
  {
    match: /Cookie Missing HttpOnly/i,
    title: 'Cookie phiên đăng nhập có thể bị đánh cắp bằng script (thiếu HttpOnly)',
    impact: 'Nếu website bị chèn mã độc, kẻ tấn công đọc được cookie và chiếm phiên đăng nhập của khách hoặc quản trị viên.',
    fix: ['Đặt cờ HttpOnly cho cookie phiên (PHP: session.cookie_httponly = 1).'],
    effort: '15 phút', owner: OWNER.dev,
  },
  {
    match: /Cookie Missing Secure|SameSite=None Without Secure/i,
    title: 'Cookie có thể bị gửi qua kết nối không mã hoá (thiếu Secure)',
    impact: 'Cookie phiên có thể lộ khi người dùng truy cập qua mạng không an toàn.',
    fix: ['Đặt cờ Secure cho mọi cookie (PHP: session.cookie_secure = 1).'],
    effort: '15 phút', owner: OWNER.dev,
  },
  {
    match: /Cookie Missing SameSite/i,
    title: 'Cookie thiếu thuộc tính SameSite (rủi ro CSRF)',
    impact: 'Trang độc hại có thể thay mặt người dùng đã đăng nhập gửi yêu cầu (đổi mật khẩu, đặt hàng).',
    fix: ['Đặt SameSite=Lax (hoặc Strict) cho cookie phiên.'],
    effort: '15 phút', owner: OWNER.dev,
  },
  {
    match: /Login Page Lacks Brute-Force/i,
    title: 'Trang đăng nhập không chống dò mật khẩu',
    impact: 'Bot có thể thử hàng nghìn mật khẩu mỗi giờ để chiếm quyền quản trị. Đây là nguyên nhân hàng đầu khiến website WordPress bị hack.',
    fix: ['Cài giới hạn đăng nhập (Limit Login Attempts / Wordfence).', 'Bật xác thực 2 lớp cho tài khoản quản trị.', 'Đổi đường dẫn đăng nhập mặc định hoặc chặn theo IP.'],
    effort: '30 phút', owner: OWNER.wp,
  },

  // --- Exposure ---
  {
    match: /wp-config\.php Exposed|Backup config file exposed/i,
    title: 'Lộ tệp cấu hình chứa mật khẩu cơ sở dữ liệu',
    impact: 'Đây là lỗi nghiêm trọng nhất: bất kỳ ai cũng tải được mật khẩu database và khoá bí mật, từ đó có thể chiếm toàn bộ website và dữ liệu khách hàng.',
    fix: ['Xoá ngay các tệp sao lưu (.bak, .old, ~) khỏi thư mục web.', 'Đổi mật khẩu database và các khoá bí mật (salts) trong wp-config.php.', 'Kiểm tra nhật ký truy cập xem tệp đã bị tải về chưa.'],
    effort: '1 giờ', owner: OWNER.hosting,
  },
  {
    match: /PHP Info Exposed/i,
    title: 'Lộ trang thông tin cấu hình máy chủ (phpinfo)',
    impact: 'Kẻ tấn công biết chính xác phiên bản phần mềm, đường dẫn và cấu hình để chọn lỗ hổng phù hợp.',
    fix: ['Xoá tệp phpinfo khỏi máy chủ.'],
    effort: '5 phút', owner: OWNER.hosting,
  },
  {
    match: /WP_DEBUG Enabled/i,
    title: 'Chế độ gỡ lỗi đang bật trên website thật',
    impact: 'Thông báo lỗi để lộ đường dẫn máy chủ và chi tiết mã nguồn, giúp kẻ tấn công dò lỗ hổng.',
    fix: ['Đặt define(\'WP_DEBUG\', false); trong wp-config.php.'],
    effort: '5 phút', owner: OWNER.wp,
  },
  {
    match: /Directory Listing Enabled/i,
    title: 'Cho phép liệt kê thư mục',
    impact: 'Người ngoài xem được danh sách tệp (bản sao lưu, tài liệu nội bộ, tệp tải lên của khách hàng).',
    fix: ['Tắt liệt kê thư mục (Apache: Options -Indexes; Nginx: autoindex off;).'],
    effort: '10 phút', owner: OWNER.hosting,
  },
  {
    match: /Exposed Sensitive Path/i,
    title: 'Lộ đường dẫn/tệp nhạy cảm',
    impact: 'Tệp quản trị, cấu hình hoặc mã nguồn có thể truy cập công khai, cung cấp thông tin hoặc lối vào cho kẻ tấn công.',
    fix: ['Xoá tệp không cần thiết hoặc chặn truy cập bằng cấu hình web server.', 'Với trang quản trị: giới hạn theo IP hoặc thêm xác thực.'],
    effort: '15–30 phút', owner: OWNER.hosting,
  },
  {
    match: /Server Banner Disclosure|Technology Stack Disclosure/i,
    title: 'Máy chủ để lộ tên và phiên bản phần mềm',
    impact: 'Giúp kẻ tấn công tự động dò tìm lỗ hổng đã công bố cho đúng phiên bản bạn đang dùng.',
    fix: ['Ẩn phiên bản (Nginx: server_tokens off; PHP: expose_php = Off).', 'Gỡ header X-Powered-By.'],
    effort: '10 phút', owner: OWNER.hosting,
  },
  {
    match: /Potential .* Exposure/i,
    title: 'Có dấu hiệu lộ khoá API / thông tin bí mật trong mã JavaScript',
    impact: 'Khoá API lộ công khai có thể bị dùng để gửi email/SMS, truy cập dịch vụ đám mây hoặc phát sinh chi phí dưới danh nghĩa doanh nghiệp.',
    fix: ['Xác minh chuỗi phát hiện có phải khoá thật không.', 'Nếu đúng: thu hồi và tạo khoá mới ngay, chuyển xử lý sang phía máy chủ.', 'Giới hạn phạm vi khoá (theo domain/IP) nếu bắt buộc dùng ở trình duyệt.'],
    effort: '1–2 giờ', owner: OWNER.dev,
  },
  {
    match: /Non-Standard HTTP Port Open/i,
    title: 'Mở cổng dịch vụ không cần thiết',
    impact: 'Mỗi cổng mở là một lối vào tiềm năng; dịch vụ quản trị hoặc thử nghiệm thường ít được bảo vệ.',
    fix: ['Đóng cổng không sử dụng bằng tường lửa (UFW, firewall của nhà cung cấp VPS).'],
    effort: '15 phút', owner: OWNER.hosting,
  },
  {
    match: /Dangerous HTTP Methods|HTTP TRACE Enabled/i,
    title: 'Máy chủ cho phép các phương thức HTTP nguy hiểm',
    impact: 'Phương thức PUT/DELETE/TRACE có thể bị lạm dụng để sửa/xoá tệp hoặc vượt qua cơ chế bảo vệ cookie.',
    fix: ['Chỉ cho phép GET, POST, HEAD (và OPTIONS nếu cần) trong cấu hình web server.'],
    effort: '15 phút', owner: OWNER.hosting,
  },

  // --- Injection ---
  {
    match: /SQL Injection Detected|Blind SQLi/i,
    title: 'Lỗ hổng SQL Injection cho phép truy cập trái phép cơ sở dữ liệu',
    impact: 'Kẻ tấn công có thể đọc, sửa hoặc xoá toàn bộ dữ liệu (thông tin khách hàng, đơn hàng, tài khoản quản trị). Đây là sự cố phải thông báo theo Nghị định 13/2023 nếu dữ liệu cá nhân bị lộ.',
    fix: ['Sửa mã nguồn dùng truy vấn tham số hoá (prepared statements) cho tham số bị ảnh hưởng.', 'Tạm thời bật WAF (Cloudflare/Wordfence) để chặn khai thác trong khi sửa.', 'Rà soát nhật ký để xác định đã bị khai thác hay chưa.'],
    effort: '2–8 giờ', owner: OWNER.dev,
  },
  {
    match: /Reflected XSS/i,
    title: 'Lỗ hổng chèn mã vào trang (Cross-Site Scripting)',
    impact: 'Kẻ tấn công có thể gửi cho khách một đường link chứa mã độc chạy trên trình duyệt của họ: đánh cắp phiên đăng nhập, hiển thị nội dung lừa đảo hoặc chuyển hướng khách hàng.',
    fix: ['Mã hoá (escape) dữ liệu của tham số bị ảnh hưởng theo đúng ngữ cảnh trước khi hiển thị.', 'Tránh innerHTML/eval/document.write; dùng textContent.', 'Kết hợp triển khai CSP để giảm thiểu tác động.'],
    effort: '2–6 giờ', owner: OWNER.dev,
  },
  {
    match: /Script Patterns Need Manual Review/i,
    title: 'Mã JavaScript nên được lập trình viên rà soát',
    impact: 'Một số đoạn mã dùng cách viết có thể dẫn tới lỗ hổng nếu xử lý dữ liệu người dùng. Công cụ chưa xác nhận lỗ hổng nào; đây là khuyến nghị cải thiện chất lượng mã.',
    fix: ['Lập trình viên rà soát các đoạn mã được liệt kê trong bằng chứng.', 'Chuyển sự kiện inline (onclick=...) sang addEventListener để có thể bật CSP chặt chẽ.'],
    effort: '1–2 giờ', owner: OWNER.dev,
  },
  {
    match: /Potentially Malicious Pattern/i,
    title: 'Phát hiện đoạn mã đáng ngờ trên trang',
    impact: 'Có thể là dấu hiệu website đã bị chèn mã độc (chuyển hướng, đào tiền ảo, SEO spam), ảnh hưởng uy tín và có thể bị Google gắn cảnh báo.',
    fix: ['Kiểm tra nguồn gốc đoạn mã (theme, plugin, chỉnh sửa thủ công).', 'Nếu không rõ nguồn gốc: quét mã độc toàn bộ website, đổi mật khẩu quản trị/FTP/database.'],
    effort: '1–4 giờ', owner: OWNER.dev,
  },

  // --- Vulnerable components (titles/fixes depend on the component) ---
  {
    match: /^Vulnerable WordPress (core|plugin|theme): /i,
    title: (f) => {
      const [, kind, comp] = f.title.match(/^Vulnerable WordPress (core|plugin|theme): (.+)$/i) || [];
      const label = { core: 'Mã nguồn WordPress', plugin: 'Plugin', theme: 'Theme' }[(kind || '').toLowerCase()] || 'Thành phần';
      return `${label} ${comp} có lỗ hổng đã công bố`;
    },
    impact: 'Phiên bản đang dùng có lỗ hổng đã được công bố công khai. Công cụ tấn công tự động quét hàng loạt website để khai thác ngay khi lỗ hổng xuất hiện, nên đây là con đường phổ biến nhất khiến website WordPress bị chiếm quyền hoặc cài mã độc.',
    fix: (f) => [
      'Sao lưu đầy đủ website và cơ sở dữ liệu.',
      (f.remediation || '').replace(/^Update (.+) to version (.+) or later\.$/, 'Cập nhật $1 lên phiên bản $2 trở lên.')
        .replace(/^Update (.+) to the latest version \(or replace it if no fix exists\)\.$/, 'Cập nhật $1 lên phiên bản mới nhất; nếu chưa có bản vá, thay thế bằng giải pháp khác.'),
      'Kiểm tra lại website sau khi cập nhật và bật tự động cập nhật bảo mật.',
    ],
    effort: '30–60 phút', owner: OWNER.wp,
  },

  // --- WordPress hardening ---
  {
    match: /WordPress User Enumeration|REST API User Leak/i,
    title: 'Lộ danh sách tên đăng nhập quản trị WordPress',
    impact: 'Biết tên đăng nhập, bot chỉ còn phải đoán mật khẩu, làm tăng mạnh nguy cơ bị chiếm quyền quản trị.',
    fix: ['Chặn /?author= và endpoint /wp-json/wp/v2/users cho khách chưa đăng nhập (Wordfence/iThemes Security).', 'Dùng tên hiển thị khác tên đăng nhập.'],
    effort: '20 phút', owner: OWNER.wp,
  },
  {
    match: /XML-RPC Interface Enabled/i,
    title: 'Giao diện XML-RPC đang bật',
    impact: 'Cho phép thử hàng trăm mật khẩu trong một yêu cầu và bị dùng để tấn công từ chối dịch vụ.',
    fix: ['Tắt XML-RPC nếu không dùng app di động/Jetpack (plugin Disable XML-RPC hoặc chặn xmlrpc.php).'],
    effort: '10 phút', owner: OWNER.wp,
  },
  {
    match: /File Editor Enabled/i,
    title: 'Trình sửa mã nguồn trong trang quản trị đang bật',
    impact: 'Nếu tài khoản quản trị bị lộ, kẻ tấn công cài mã độc trực tiếp vào theme/plugin chỉ trong vài giây.',
    fix: ['Thêm define(\'DISALLOW_FILE_EDIT\', true); vào wp-config.php.'],
    effort: '5 phút', owner: OWNER.wp,
  },
  {
    match: /Default WordPress Table Prefix/i,
    title: 'Dùng tiền tố bảng mặc định (wp_)',
    impact: 'Giúp các công cụ tấn công tự động khai thác SQL Injection dễ hơn.',
    fix: ['Đổi tiền tố bảng khi có đợt bảo trì (cần sao lưu đầy đủ trước).'],
    effort: '1 giờ', owner: OWNER.wp,
  },
];

// Fallback by scanner category when no title rule matches
const CATEGORY_KB = {
  'Transport Layer Security': { title: 'Vấn đề mã hoá kết nối (TLS/SSL)', owner: OWNER.hosting },
  'Security Headers': { title: 'Thiếu cấu hình bảo mật trình duyệt', owner: OWNER.hosting },
  'Session Management': { title: 'Vấn đề bảo vệ phiên đăng nhập', owner: OWNER.dev },
  'Authentication': { title: 'Vấn đề xác thực đăng nhập', owner: OWNER.wp },
  'Information Disclosure': { title: 'Lộ thông tin hệ thống', owner: OWNER.hosting },
  'Sensitive Data Exposure': { title: 'Lộ dữ liệu nhạy cảm', owner: OWNER.hosting },
  'Configuration': { title: 'Cấu hình chưa an toàn', owner: OWNER.hosting },
};

export const SEVERITY_PLAN = {
  critical: { bucket: 0, label: 'Xử lý ngay (trong 72 giờ)' },
  high: { bucket: 0, label: 'Xử lý ngay (trong 7 ngày)' },
  medium: { bucket: 1, label: 'Trong 30 ngày' },
  low: { bucket: 2, label: 'Cải thiện (trong 90 ngày)' },
  info: { bucket: 2, label: 'Cải thiện (trong 90 ngày)' },
};

export const PLAN_BUCKETS = [
  { title: 'Xử lý ngay', note: 'Rủi ro bị khai thác hoặc gây gián đoạn kinh doanh.' },
  { title: 'Trong 30 ngày', note: 'Củng cố lớp phòng thủ, giảm bề mặt tấn công.' },
  { title: 'Cải thiện liên tục', note: 'Thực hành tốt, nâng chuẩn bảo mật tổng thể.' },
];

export function enrichFinding(f) {
  const rule = FINDINGS_KB.find((r) => r.match.test(f.title || ''));
  const cat = CATEGORY_KB[f.category] || {};
  const severity = rule?.severity || f.severity;
  const plan = SEVERITY_PLAN[severity] || SEVERITY_PLAN.info;
  return {
    ...f,
    severity,
    titleVi: (typeof rule?.title === 'function' ? rule.title(f) : rule?.title) || cat.title || f.title,
    impact: rule?.impact || f.description,
    fix: (typeof rule?.fix === 'function' ? rule.fix(f) : rule?.fix) || (f.remediation ? [f.remediation] : []),
    effort: rule?.effort || 'Cần đánh giá',
    owner: rule?.owner || cat.owner || OWNER.dev,
    deadline: plan.label,
    bucket: plan.bucket,
    localized: Boolean(rule),
  };
}
