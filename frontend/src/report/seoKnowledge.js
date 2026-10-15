// Vietnamese knowledge base for SEO issues, keyed by the engine's issue id.
// Titles may be functions of the issue so real numbers (score, LCP, counts) appear.

const OWNER = {
  content: 'Người phụ trách nội dung / SEO',
  dev: 'Lập trình viên website',
  wp: 'Quản trị WordPress',
  hosting: 'Quản trị hosting / máy chủ',
};

const num = (s, re) => (String(s).match(re) || [])[1];

export const SEO_KB = {
  // --- Performance ---
  perf_score_mobile: {
    title: (i) => `Website tải chậm trên điện thoại (${num(i.title, /\((\d+)\/100\)/)}/100)`,
    impact: 'Phần lớn khách truy cập dùng điện thoại. Google xếp hạng dựa trên phiên bản mobile, và mỗi giây chậm hơn làm giảm đáng kể tỷ lệ khách ở lại và đặt hàng.',
    fix: ['Nén và chuyển ảnh sang định dạng WebP/AVIF, đặt đúng kích thước hiển thị.', 'Bật bộ nhớ đệm trang (page cache) và CDN.', 'Loại bỏ CSS, JavaScript và plugin không dùng; trì hoãn script không quan trọng.'],
    effort: '1–3 ngày', owner: OWNER.dev,
  },
  perf_score_desktop: {
    title: (i) => `Tốc độ trên máy tính chưa tối ưu (${num(i.title, /\((\d+)\/100\)/)}/100)`,
    impact: 'Trải nghiệm chậm trên máy tính làm giảm chuyển đổi, đặc biệt với khách hàng doanh nghiệp.',
    fix: ['Áp dụng cùng nhóm tối ưu như bản mobile: ảnh, bộ nhớ đệm, tài nguyên chặn hiển thị.'],
    effort: '0.5–1 ngày', owner: OWNER.dev,
  },
  lcp: {
    title: (i) => `Nội dung chính hiển thị chậm (LCP ${num(i.title, /LCP ([\d.]+)s/)} giây)`,
    impact: 'LCP là chỉ số Core Web Vitals Google dùng để xếp hạng. Chuẩn là dưới 2,5 giây; khách thường rời đi trước khi nội dung chính kịp hiện.',
    fix: ['Tối ưu ảnh hoặc khối nội dung lớn nhất phía trên màn hình (preload, nén, kích thước phù hợp).', 'Giảm thời gian phản hồi máy chủ (cache, hosting tốt hơn).', 'Loại bỏ CSS/JS chặn hiển thị ở đầu trang.'],
    effort: '1–2 ngày', owner: OWNER.dev,
  },
  cls: {
    title: (i) => `Bố cục bị xô lệch khi tải trang (CLS ${num(i.title, /CLS ([\d.]+)/)})`,
    impact: 'Nội dung nhảy vị trí khiến khách bấm nhầm và là một chỉ số xếp hạng của Google.',
    fix: ['Khai báo width/height cho ảnh, video, iframe.', 'Dành sẵn chỗ cho banner và quảng cáo.', 'Tải font với font-display phù hợp.'],
    effort: '0.5–1 ngày', owner: OWNER.dev,
  },
  inp: {
    title: (i) => `Phản hồi thao tác chậm (INP ${num(i.title, /INP (\d+)/)} ms)`,
    impact: 'Người dùng thật cảm thấy website "đơ" khi bấm nút, mở menu hay thêm vào giỏ hàng.',
    fix: ['Chia nhỏ JavaScript nặng, trì hoãn script bên thứ ba (chat, tracking).', 'Giảm số plugin chạy trên giao diện.'],
    effort: '1–2 ngày', owner: OWNER.dev,
  },

  // --- Indexing ---
  robots_blocks_all: {
    title: 'robots.txt đang chặn Google thu thập toàn bộ website',
    impact: 'Google không thể đọc website, nên website gần như không xuất hiện trên kết quả tìm kiếm.',
    fix: ['Xoá dòng "Disallow: /" trong robots.txt (thường còn sót lại từ giai đoạn phát triển).', 'Gửi lại sitemap trong Google Search Console.'],
    effort: '10 phút', owner: OWNER.wp,
  },
  home_noindex: {
    title: 'Trang chủ đang chặn Google index (noindex)',
    impact: 'Trang quan trọng nhất của website bị loại khỏi kết quả tìm kiếm.',
    fix: ['Bỏ chọn "Ngăn công cụ tìm kiếm đánh chỉ mục" trong Cài đặt > Đọc của WordPress, hoặc gỡ thẻ noindex.', 'Yêu cầu Google index lại trong Search Console.'],
    effort: '10 phút', owner: OWNER.wp,
  },
  pages_noindex: {
    title: 'Một số trang đang bị loại khỏi Google (noindex)',
    impact: 'Nếu đây là trang sản phẩm hoặc dịch vụ, bạn đang mất lượt truy cập miễn phí từ Google.',
    fix: ['Rà soát danh sách: giữ noindex cho trang không cần tìm kiếm (giỏ hàng, cảm ơn), bỏ noindex cho trang kinh doanh.'],
    effort: '30 phút', owner: OWNER.content,
  },
  no_https: {
    title: 'Website chưa dùng HTTPS',
    impact: 'Trình duyệt gắn nhãn "Không an toàn" và Google ưu tiên website HTTPS.',
    fix: ['Cài chứng chỉ SSL miễn phí (Let\'s Encrypt) và chuyển toàn bộ website sang HTTPS.'],
    effort: '1–2 giờ', owner: OWNER.hosting,
  },
  https_redirect_missing: {
    title: 'Phiên bản HTTP chưa chuyển hướng sang HTTPS',
    impact: 'Google có thể index hai phiên bản của cùng một website, chia nhỏ sức mạnh xếp hạng.',
    fix: ['Thêm chuyển hướng 301 từ http:// sang https:// trên máy chủ hoặc Cloudflare.'],
    effort: '15 phút', owner: OWNER.hosting,
  },
  sitemap_missing: {
    title: 'Chưa có sơ đồ trang XML (sitemap)',
    impact: 'Google phát hiện trang mới chậm hơn, nhất là trang ít liên kết nội bộ.',
    fix: ['Bật sitemap trong Rank Math / Yoast SEO (hoặc sitemap mặc định của WordPress).', 'Khai báo sitemap trong robots.txt và Google Search Console.'],
    effort: '15 phút', owner: OWNER.wp,
  },
  robots_missing: {
    title: 'Chưa có tệp robots.txt',
    impact: 'Công cụ tìm kiếm không có chỉ dẫn thu thập và không biết vị trí sitemap.',
    fix: ['Tạo robots.txt cơ bản, khai báo dòng Sitemap.'],
    effort: '10 phút', owner: OWNER.wp,
  },
  canonical_missing: {
    title: 'Thiếu thẻ canonical',
    impact: 'Các URL trùng nội dung (có tham số, phân trang) có thể cạnh tranh lẫn nhau trên Google.',
    fix: ['Bật canonical tự động trong plugin SEO, hoặc thêm <link rel="canonical"> cho từng trang.'],
    effort: '30 phút', owner: OWNER.wp,
  },
  canonical_other: {
    title: 'Canonical trỏ sang URL khác',
    impact: 'Google sẽ ưu tiên URL được chỉ định thay vì trang này; cần chắc chắn đây là chủ đích.',
    fix: ['Kiểm tra từng trang trong danh sách và sửa canonical nếu trỏ nhầm.'],
    effort: '30 phút', owner: OWNER.content,
  },

  // --- On-page ---
  title_missing: {
    title: 'Trang thiếu tiêu đề (title)',
    impact: 'Tiêu đề là dòng chữ lớn khách nhìn thấy trên Google; thiếu nó, trang gần như không thể xếp hạng.',
    fix: ['Viết tiêu đề riêng cho từng trang, chứa từ khoá chính và tên thương hiệu.'],
    effort: '10 phút / trang', owner: OWNER.content,
  },
  title_duplicate: {
    title: 'Nhiều trang trùng tiêu đề',
    impact: 'Google khó phân biệt các trang, chúng cạnh tranh lẫn nhau và cùng xếp hạng thấp.',
    fix: ['Viết tiêu đề khác nhau, mô tả đúng nội dung riêng của từng trang.'],
    effort: '10 phút / trang', owner: OWNER.content,
  },
  title_length: {
    title: 'Tiêu đề quá ngắn hoặc quá dài',
    impact: 'Tiêu đề dài bị cắt trên Google; tiêu đề ngắn bỏ lỡ từ khoá.',
    fix: ['Giữ tiêu đề trong khoảng 30–65 ký tự, đưa từ khoá quan trọng lên đầu.'],
    effort: '5 phút / trang', owner: OWNER.content,
  },
  desc_missing: {
    title: 'Thiếu mô tả trang (meta description)',
    impact: 'Google tự lấy một đoạn văn bất kỳ làm mô tả, thường kém hấp dẫn, giảm tỷ lệ nhấp.',
    fix: ['Viết mô tả 120–160 ký tự, nêu lợi ích và lời kêu gọi hành động.'],
    effort: '10 phút / trang', owner: OWNER.content,
  },
  desc_duplicate: {
    title: 'Nhiều trang trùng mô tả',
    impact: 'Mô tả lặp lại khiến kết quả tìm kiếm kém thuyết phục và giảm tỷ lệ nhấp.',
    fix: ['Viết mô tả riêng cho từng trang.'],
    effort: '10 phút / trang', owner: OWNER.content,
  },
  desc_length: {
    title: 'Mô tả trang chưa đúng độ dài',
    impact: 'Mô tả quá ngắn thiếu sức thuyết phục; quá dài bị Google cắt.',
    fix: ['Giữ mô tả trong khoảng 70–160 ký tự.'],
    effort: '5 phút / trang', owner: OWNER.content,
  },
  h1_missing: {
    title: 'Trang thiếu tiêu đề chính H1',
    impact: 'H1 cho Google và người đọc biết chủ đề chính của trang.',
    fix: ['Thêm một thẻ H1 duy nhất, chứa từ khoá chính, ở đầu nội dung.'],
    effort: '5 phút / trang', owner: OWNER.content,
  },
  h1_multiple: {
    title: 'Trang có nhiều tiêu đề H1',
    impact: 'Làm loãng tín hiệu chủ đề chính của trang.',
    fix: ['Giữ một H1, chuyển các tiêu đề phụ thành H2/H3.'],
    effort: '10 phút / trang', owner: OWNER.dev,
  },
  thin_content: {
    title: 'Trang có quá ít nội dung (dưới 250 từ)',
    impact: 'Trang nội dung mỏng hiếm khi lên top Google cho từ khoá có cạnh tranh.',
    fix: ['Bổ sung nội dung hữu ích: mô tả chi tiết, câu hỏi thường gặp, hình ảnh có chú thích.'],
    effort: '1–2 giờ / trang', owner: OWNER.content,
  },
  viewport_missing: {
    title: 'Website chưa tối ưu cho điện thoại (thiếu viewport)',
    impact: 'Google index phiên bản mobile trước; trang không thân thiện di động bị tụt hạng.',
    fix: ['Thêm <meta name="viewport" content="width=device-width, initial-scale=1"> và kiểm tra giao diện responsive.'],
    effort: '1 giờ', owner: OWNER.dev,
  },
  lang_missing: {
    title: 'Chưa khai báo ngôn ngữ trang',
    impact: 'Google và trình đọc màn hình không chắc chắn về ngôn ngữ nội dung.',
    fix: ['Thêm lang="vi" vào thẻ <html>.'],
    effort: '5 phút', owner: OWNER.dev,
  },
  img_alt_missing: {
    title: (i) => `${num(i.title, /^(\d+)/) || 'Nhiều'} hình ảnh thiếu mô tả (alt)`,
    impact: 'Bỏ lỡ lượt truy cập từ Google Hình ảnh và giảm khả năng tiếp cận cho người khiếm thị.',
    fix: ['Thêm alt ngắn gọn mô tả đúng nội dung ảnh, chèn từ khoá tự nhiên.', 'Với WordPress: điền "Văn bản thay thế" trong Thư viện Media.'],
    effort: '2–4 giờ', owner: OWNER.content,
  },

  // --- Links ---
  broken_links: {
    title: (i) => `${num(i.title, /^(\d+)/)} liên kết nội bộ bị hỏng`,
    impact: 'Khách gặp trang lỗi và rời đi; Google lãng phí ngân sách thu thập vào trang không tồn tại.',
    fix: ['Sửa hoặc gỡ các liên kết trong danh sách.', 'Tạo chuyển hướng 301 cho trang đã xoá sang trang thay thế phù hợp.'],
    effort: '1–2 giờ', owner: OWNER.content,
  },
  redirect_links: {
    title: 'Liên kết nội bộ trỏ tới URL chuyển hướng',
    impact: 'Mỗi lần chuyển hướng làm trang tải chậm hơn và hao hụt một phần giá trị liên kết.',
    fix: ['Cập nhật liên kết trỏ thẳng tới URL đích cuối cùng.'],
    effort: '1 giờ', owner: OWNER.content,
  },

  // --- Rich results ---
  schema_missing: {
    title: 'Chưa có dữ liệu có cấu trúc (schema.org)',
    impact: 'Bỏ lỡ hiển thị nổi bật trên Google: sao đánh giá, giá sản phẩm, thông tin doanh nghiệp, câu hỏi thường gặp.',
    fix: ['Bật schema Organization/LocalBusiness trong Rank Math hoặc Yoast.', 'Thêm schema Product, FAQ, Article cho trang tương ứng.'],
    effort: '1–2 giờ', owner: OWNER.wp,
  },
  og_missing: {
    title: 'Thiếu thẻ chia sẻ mạng xã hội (Open Graph)',
    impact: 'Khi chia sẻ lên Facebook, Zalo, link hiển thị thiếu ảnh và tiêu đề, giảm lượt nhấp.',
    fix: ['Bật Open Graph trong plugin SEO và chọn ảnh chia sẻ mặc định.'],
    effort: '30 phút', owner: OWNER.wp,
  },
};

// Lighthouse opportunities -> Vietnamese action names
export const PSI_OPPORTUNITIES = {
  'unused-css-rules': 'Loại bỏ CSS không sử dụng',
  'unused-javascript': 'Loại bỏ JavaScript không sử dụng',
  'unminified-css': 'Nén (minify) CSS',
  'unminified-javascript': 'Nén (minify) JavaScript',
  'render-blocking-resources': 'Loại bỏ tài nguyên chặn hiển thị',
  'render-blocking-insight': 'Loại bỏ tài nguyên chặn hiển thị',
  'image-delivery-insight': 'Tối ưu định dạng và kích thước ảnh',
  'uses-optimized-images': 'Nén ảnh hiệu quả hơn',
  'modern-image-formats': 'Dùng định dạng ảnh hiện đại (WebP/AVIF)',
  'uses-responsive-images': 'Phục vụ ảnh đúng kích thước',
  'offscreen-images': 'Tải ảnh ngoài màn hình sau (lazy-load)',
  'server-response-time': 'Giảm thời gian phản hồi máy chủ',
  'document-latency-insight': 'Giảm thời gian phản hồi máy chủ',
  'uses-text-compression': 'Bật nén Gzip/Brotli',
  'lcp-discovery-insight': 'Ưu tiên tải phần tử nội dung chính',
  'font-display-insight': 'Tối ưu cách tải font chữ',
  'font-display': 'Tối ưu cách tải font chữ',
  'third-parties-insight': 'Giảm tác động của script bên thứ ba',
  'legacy-javascript': 'Bỏ JavaScript cũ cho trình duyệt hiện đại',
  'cache-insight': 'Tăng thời gian lưu bộ nhớ đệm tài nguyên',
  'uses-long-cache-ttl': 'Tăng thời gian lưu bộ nhớ đệm tài nguyên',
};
