<p align="center">
  <img src="docs/brand/banner.png" alt="XD-Scan: đánh giá bảo mật website và báo cáo PDF tiếng Việt chuẩn kiểm toán" width="100%">
</p>

<p align="center">
  <a href="https://github.com/TinhVoLab/Scan-wordpress/actions/workflows/ci.yml"><img src="https://github.com/TinhVoLab/Scan-wordpress/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/n%E1%BB%81n_t%E1%BA%A3ng-macOS-0b1f4d" alt="Nền tảng: macOS">
  <img src="https://img.shields.io/badge/engine-Python%203.11%2B-0b1f4d" alt="Engine: Python 3.11+">
  <img src="https://img.shields.io/badge/desktop-Electron-0b1f4d" alt="Desktop: Electron">
  <img src="https://img.shields.io/badge/b%C3%A1o_c%C3%A1o-PDF%20ti%E1%BA%BFng%20Vi%E1%BB%87t-0b1f4d" alt="Báo cáo PDF tiếng Việt">
</p>

**XD-Scan** là công cụ đánh giá bảo mật và SEO website của X-DMAIC. Chuyên viên chạy một lượt quét có ủy quyền trong ứng dụng desktop, rồi xuất báo cáo PDF tiếng Việt mang thương hiệu X-DMAIC để bàn giao cho khách hàng là chủ doanh nghiệp vừa và nhỏ.

Báo cáo trả lời đúng những câu chủ doanh nghiệp quan tâm: rủi ro đang ở mức nào, việc gì làm trước, ai làm, mất bao lâu. Bằng chứng kỹ thuật, mã CWE và điểm CVSS vẫn có đầy đủ cho đội kỹ thuật của khách.

<p align="center"><a href="docs/bao-cao-mau-shop-mau-vn.pdf"><b>Xem báo cáo mẫu (PDF)</b></a></p>

---

## Mục lục

- [Sản phẩm bàn giao](#sản-phẩm-bàn-giao)
- [Phạm vi kiểm tra](#phạm-vi-kiểm-tra)
- [Cam kết chất lượng](#cam-kết-chất-lượng)
- [Cách sử dụng](#cách-sử-dụng)
- [Kiến trúc](#kiến-trúc)
- [Phát triển](#phát-triển)
- [Sử dụng hợp pháp](#sử-dụng-hợp-pháp)

## Sản phẩm bàn giao

| Báo cáo | Nội dung |
|---|---|
| **PDF bảo mật** | Xếp hạng A đến F, ba việc cần làm trước, kế hoạch khắc phục theo mốc xử lý ngay, 30 ngày, 90 ngày. Mỗi phát hiện có tác động, cách sửa, người phụ trách, công sức ước tính, bằng chứng và mã CWE/CVSS. So sánh tiến độ với lần đánh giá trước. |
| **PDF SEO** | Kết quả crawl tối đa 25 trang, Core Web Vitals đo bằng Google PageSpeed, các vấn đề lập chỉ mục và nội dung, xếp hạng theo cùng nguyên tắc với báo cáo bảo mật. |
| **Markdown** | Bản kỹ thuật đầy đủ cho lập trình viên, kèm bảng đối chiếu tham khảo với OWASP Top 10, ISO 27001 và SOC 2. |

## Phạm vi kiểm tra

Một lượt quét đầy đủ gồm 12 giai đoạn:

| Nhóm | Kiểm tra |
|---|---|
| **Mã hoá kết nối** | Phiên bản TLS được chấp nhận, bộ mã hoá yếu, hiệu lực và hạn chứng chỉ |
| **Cấu hình trình duyệt** | HSTS, CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy, các header Cross-Origin, thuộc tính cookie (HttpOnly, Secure, SameSite) |
| **Chèn mã** | XSS phản xạ và SQL Injection (dựa trên lỗi, boolean, thời gian) trên mọi đường dẫn có tham số và form GET tìm thấy khi crawl |
| **WordPress** | Phiên bản lõi, plugin và theme đối chiếu với dữ liệu lỗ hổng công khai [WPVulnerability](https://www.wpvulnerability.net); liệt kê người dùng, XML-RPC, trình sửa file, WP_DEBUG, file cấu hình sao lưu |
| **Lộ lọt thông tin** | `.env`, `.git`, bản sao lưu cơ sở dữ liệu, trang quản trị, Spring Actuator; khoá API và bí mật trong mã nguồn trang |
| **Mã độc** | Dấu hiệu website bị xâm nhập: mã đào tiền ảo, iframe ẩn trỏ ra ngoài |
| **SEO** | robots.txt, sitemap, canonical, noindex, tiêu đề và mô tả trùng lặp, H1, liên kết hỏng, dữ liệu có cấu trúc, Open Graph, Core Web Vitals (LCP, INP, CLS) |

## Cam kết chất lượng

**Không báo động giả.** Một phát hiện chỉ được ghi nhận khi có bằng chứng:

- **XSS:** chỉ báo mức Cao khi thẻ thử nghiệm xuất hiện nguyên dạng HTML trong trang. Mỗi lần thử dùng một chuỗi đánh dấu riêng.
- **SQL Injection:** luôn so với phản hồi gốc của trang. Lỗi theo thời gian phải lặp lại được: SLEEP(0) nhanh, SLEEP(5) chậm.
- **Phiên bản WordPress:** lấy từ thẻ generator, feed RSS, hoặc hai file lõi cùng phiên bản. Các thư viện đi kèm như jQuery không bao giờ được tính.
- **File nhạy cảm:** nội dung phải khớp định dạng thật, ví dụ `.git/HEAD` phải chứa `ref:`.
- **Mẫu JavaScript thông thường** chỉ được ghi là "cần rà soát", không bị gọi là lỗ hổng.

**Xếp hạng trung thực.** Một vấn đề nghiêm trọng giới hạn hạng tối đa ở D, dù điểm trung bình cao đến đâu. Hạng mục chưa đo được thì ghi "Chưa đánh giá được" kèm lý do và không tính vào điểm. Nếu website chặn máy quét ngay từ đầu, ứng dụng dừng lại và không tạo báo cáo.

**An toàn cho website khách hàng.**

- Không gửi form của website, nên không tạo đơn hàng hay liên hệ giả.
- Payload không phá hoại dữ liệu.
- Có giới hạn thời gian và dung lượng phản hồi.
- Chặn quét địa chỉ nội bộ (SSRF), kể cả qua DNS rebinding.

Độ chính xác được kiểm chứng bằng bộ test riêng (`tests/test_detection_accuracy.py`). Mỗi kiểm tra phải báo lỗi trên một website giả lập có lỗ hổng, và giữ im lặng trên một website an toàn trông giống hệt.

## Cách sử dụng

1. Mở ứng dụng XD-Scan và nhập tên miền, ví dụ `shop-mau.vn`.
2. Nhập **căn cứ ủy quyền bằng văn bản** của chủ website, ví dụ `Phiếu đăng ký #4521` hoặc số hợp đồng. Không có căn cứ, ứng dụng không gửi bất kỳ request nào tới website.
   Lần đầu sử dụng, ứng dụng hỏi thêm **họ tên người thực hiện** để ghi vào nhật ký.
3. Theo dõi 12 giai đoạn quét trong terminal. Chọn **Dừng quét** để dừng bất cứ lúc nào; đóng cửa sổ cũng dừng lượt quét.
4. Chọn **Xuất PDF bảo mật** hoặc **Xuất PDF SEO**, điền tên khách hàng và người lập báo cáo.

Mỗi lượt quét được ghi vào nhật ký kiểm toán `scan-audit.jsonl` trong thư mục dữ liệu của ứng dụng: ai quét (họ tên tự khai và tài khoản máy tính), website nào, lúc nào, theo căn cứ ủy quyền nào, và kết thúc ra sao.

| Lệnh | Tác dụng |
|---|---|
| `/nguoiquet <họ tên>` | Đổi người thực hiện được ghi vào nhật ký |
| `/pagespeed <API key>` | Lưu khoá Google PageSpeed để đo Core Web Vitals |

## Kiến trúc

```mermaid
flowchart LR
  UI["Giao diện React<br/>(Electron, sandbox)"] -- "WebSocket<br/>127.0.0.1, token mỗi phiên" --> API["Engine FastAPI<br/>(PyInstaller)"]
  API --> SCAN["websec_auditor<br/>12 giai đoạn"]
  SCAN -- "HTTPS qua bộ chặn SSRF" --> SITE[("Website<br/>được ủy quyền")]
  SCAN --> WPV["WPVulnerability"]
  SCAN --> PSI["Google PageSpeed"]
  UI --> PDF["Báo cáo PDF<br/>tiếng Việt"]
```

**Bảo mật của ứng dụng desktop:**

- Engine chỉ lắng nghe trên `127.0.0.1`, ở cổng ngẫu nhiên. Token và mã định danh của engine tạo mới mỗi lần mở ứng dụng.
- Cửa sổ chạy trong sandbox, có Content Security Policy.
- Ứng dụng không mở cửa sổ mới và không điều hướng ra ngoài; liên kết web mở bằng trình duyệt của máy.
- Báo cáo PDF được dựng trong một cửa sổ ẩn đã tắt JavaScript.

## Phát triển

Cần **Python 3.11+** và **Node.js 22+**.

```bash
# Engine
pip install -r requirements.txt
SCAN_API_KEY=$(openssl rand -hex 32) python backend/main.py   # http://127.0.0.1:8000

# Giao diện trong trình duyệt (dùng cùng khoá với engine)
cd frontend && npm install
VITE_SCAN_API_KEY=<khoá ở trên> npm run dev
```

**Kiểm thử:**

```bash
python -m pytest -q tests          # engine, API, độ chính xác phát hiện
cd frontend && npm run lint && npm test
```

**Đóng gói ứng dụng desktop** (số phiên bản lấy từ `desktop-app/package.json`, dùng chung cho giao diện và engine):

```bash
pyinstaller xdscan-engine.spec                     # -> dist/xdscan-engine
cd frontend && npm run build:desktop               # -> desktop-app/frontend-dist
cd ../desktop-app && npm install && npm run build  # -> bộ cài trong desktop-app/dist
```

GitHub Actions chạy test, lint, build và kiểm tra lỗ hổng thư viện (`pip-audit`, `npm audit`) cho mỗi lần push.

<details>
<summary><b>Cấu trúc thư mục</b></summary>

```
websec_auditor.py         Engine quét: TLS, header, XSS/SQLi, WordPress, lộ lọt, báo cáo Markdown
backend/
  main.py                 API WebSocket: xác thực, ủy quyền, nhật ký kiểm toán, giới hạn tài nguyên
  seo_analyzer.py         Crawl SEO nhiều trang và Core Web Vitals
  wp_vulns.py             Đối chiếu plugin, theme WordPress với dữ liệu lỗ hổng
  scan_control.py         Dừng quét, nhận diện trang chặn máy quét
  asset_mapper.py         Crawl cấu trúc site và tìm điểm nhập liệu
frontend/src/
  App.jsx                 Giao diện terminal
  report/                 Báo cáo PDF bảo mật và SEO: phân tích, kho kiến thức tiếng Việt, mẫu trình bày
desktop-app/              Vỏ Electron
tests/                    Kiểm thử engine, API và độ chính xác phát hiện
docs/                     Báo cáo mẫu và banner
```

</details>

## Sử dụng hợp pháp

XD-Scan chỉ dùng để đánh giá website khi đã có **ủy quyền bằng văn bản** của chủ sở hữu. Quét hệ thống của người khác khi chưa được phép có thể vi phạm Luật An ninh mạng 2018 và Bộ luật Hình sự Việt Nam. Người vận hành chịu trách nhiệm lưu giữ văn bản ủy quyền tương ứng với mỗi căn cứ đã nhập.

Bảng đối chiếu với OWASP, ISO 27001 và SOC 2 trong báo cáo chỉ mang tính tham khảo. Đây không phải chứng nhận tuân thủ, và không thay thế một cuộc kiểm thử xâm nhập thủ công.

---

<p align="center">© 2026 X-DMAIC. Bảo lưu mọi quyền.</p>
