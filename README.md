<p align="center">
  <img src="docs/brand/banner.png" alt="XD-Scan: đánh giá bảo mật website và báo cáo PDF tiếng Việt" width="100%">
</p>

<h1 align="center">XD-Scan</h1>

<p align="center">
  Đánh giá bảo mật và SEO website có ủy quyền.<br>
  Bàn giao bằng báo cáo PDF tiếng Việt mà chủ doanh nghiệp đọc được ngay.
</p>

<p align="center">
  <a href="https://github.com/TinhVoLab/Scan-wordpress/actions/workflows/ci.yml"><img src="https://github.com/TinhVoLab/Scan-wordpress/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/phiên_bản-1.3.0-0b1f4d" alt="Phiên bản 1.3.0">
  <img src="https://img.shields.io/badge/macOS-Apple_Silicon-0b1f4d" alt="macOS, Apple Silicon">
  <img src="https://img.shields.io/badge/giấy_phép-bảo_lưu_mọi_quyền-0b1f4d" alt="Bảo lưu mọi quyền">
</p>

<p align="center">
  <a href="docs/bao-cao-mau-shop-mau-vn.pdf"><b>Xem báo cáo mẫu</b></a> ·
  <a href="#bắt-đầu">Bắt đầu</a> ·
  <a href="#phạm-vi-kiểm-tra">Phạm vi kiểm tra</a> ·
  <a href="#kiến-trúc">Kiến trúc</a> ·
  <a href="#phát-triển">Phát triển</a>
</p>

---

XD-Scan là công cụ nội bộ của X-DMAIC. Chuyên viên quét website của khách hàng trên máy của mình, rồi xuất báo cáo trả lời bốn câu hỏi: rủi ro đang ở mức nào, việc gì làm trước, ai làm và mất bao lâu.

<p align="center">
  <a href="docs/bao-cao-mau-shop-mau-vn.pdf"><img src="docs/images/bao-cao-mau.png" alt="Ba trang đầu của báo cáo mẫu: trang bìa, tóm tắt điều hành và kế hoạch hành động" width="100%"></a>
  <br><sub>Báo cáo mẫu cho website giả định shop-mau.vn</sub>
</p>

## Điểm chính

| Nguyên tắc | Cách áp dụng |
|---|---|
| **Kết luận có bằng chứng** | XSS, SQL Injection và file nhạy cảm chỉ được báo khi phản hồi của website cho thấy bằng chứng. Mẫu JavaScript chưa chắc chắn được ghi là "cần rà soát". |
| **Không cho điểm phần chưa kiểm tra** | Hạng mục bị chặn hoặc không đo được ghi "Chưa đánh giá được" kèm lý do, và không tính vào điểm. |
| **Có ủy quyền mới quét** | Phải có người thực hiện và căn cứ ủy quyền. Mỗi lượt quét được ghi vào nhật ký. |
| **Dừng được bất cứ lúc nào** | Nút **Dừng quét** ngừng gửi request mới tới website khách. |
| **Quét một lần, xuất nhiều lần** | Mọi lượt quét hoàn tất được lưu lại để xem hoặc xuất PDF sau này. |

## Bắt đầu

### Cài đặt

Cần máy Mac chip Apple. Mở tệp `XD-Scan-<phiên bản>-arm64.dmg` do đội phát hành và kéo XD-Scan vào Applications.

> [!NOTE]
> Bộ cài chưa được ký bằng chứng chỉ Apple Developer, nên macOS có thể chặn ở lần mở đầu tiên. Chỉ dùng bộ cài nhận trực tiếp từ đội phát hành.

### Quét và bàn giao

1. Nhập tên miền, ví dụ `shop-mau.vn`.
2. Nhập **căn cứ ủy quyền**, ví dụ `Phiếu đăng ký #4521` hoặc số hợp đồng. Lần đầu sử dụng, ứng dụng hỏi thêm họ tên người thực hiện.
3. Theo dõi 12 giai đoạn quét. Chọn **Dừng quét** hoặc đóng cửa sổ nếu cần dừng.
4. Đọc lại các phát hiện, rồi chọn **PDF bảo mật** hoặc **PDF SEO** để xuất báo cáo.

Nếu website chặn máy quét ngay từ đầu, ứng dụng dừng lại và không tạo báo cáo. Hãy nhờ bên quản trị website cho phép địa chỉ IP của bạn, rồi quét lại.

### Lịch sử quét

Thẻ **Lịch sử** liệt kê mọi lượt quét hoàn tất trên máy. Mở lại một lượt để xem hoặc xuất PDF mà không cần quét lại; báo cáo giữ nguyên ngày đánh giá và mã báo cáo.

<p align="center">
  <img src="docs/images/lich-su-quet.png" alt="Màn hình Lịch sử quét với bốn lượt quét mẫu" width="100%">
  <br><sub>Dữ liệu minh họa</sub>
</p>

### Lệnh trong ứng dụng

| Lệnh | Tác dụng |
|---|---|
| `/nguoiquet <họ tên>` | Đổi người thực hiện được ghi vào nhật ký |
| `/pagespeed <API key>` | Lưu khoá Google PageSpeed để đo Core Web Vitals |

## Sản phẩm bàn giao

| Báo cáo | Người đọc | Nội dung |
|---|---|---|
| **PDF bảo mật** | Chủ doanh nghiệp, đội kỹ thuật | Xếp hạng A đến F, ba việc cần làm trước, kế hoạch theo mốc xử lý ngay, 30 ngày và 90 ngày. Mỗi phát hiện có tác động, cách sửa, người phụ trách, công sức, bằng chứng và mã CWE/CVSS. So sánh với lần đánh giá trước. |
| **PDF SEO** | Chủ doanh nghiệp, đội marketing | Kết quả crawl tối đa 25 trang, Core Web Vitals, vấn đề lập chỉ mục và nội dung. |
| **Markdown** | Lập trình viên | Bản kỹ thuật đầy đủ, kèm bảng đối chiếu tham khảo với ISO 27001 và SOC 2. |

## Phạm vi kiểm tra

| Nhóm | Kiểm tra |
|---|---|
| **Mã hoá kết nối** | Phiên bản TLS, bộ mã hoá yếu, hiệu lực và hạn chứng chỉ |
| **Cấu hình trình duyệt** | HSTS, CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy, các header Cross-Origin, thuộc tính cookie |
| **Chèn mã** | XSS phản xạ và SQL Injection (theo lỗi, boolean, thời gian) trên đường dẫn có tham số và form GET |
| **WordPress** | Lõi, plugin và theme đối chiếu với [WPVulnerability](https://www.wpvulnerability.net); liệt kê người dùng, XML-RPC, trình sửa file, WP_DEBUG, bản sao file cấu hình |
| **Lộ lọt thông tin** | `.env`, `.git`, bản sao lưu cơ sở dữ liệu, trang quản trị, Spring Actuator, khoá API trong JavaScript |
| **Mã độc** | Mã đào tiền ảo, iframe ẩn trỏ ra ngoài |
| **SEO** | robots.txt, sitemap, canonical, noindex, tiêu đề và mô tả, H1, liên kết hỏng, dữ liệu có cấu trúc, Open Graph, Core Web Vitals |

<details>
<summary><b>Cách xác nhận phát hiện</b></summary>

- **XSS:** chỉ báo mức Cao khi thẻ thử nghiệm xuất hiện nguyên dạng HTML trong trang. Mỗi lần thử dùng một chuỗi đánh dấu riêng.
- **SQL Injection:** luôn so với phản hồi gốc. Lỗi theo thời gian phải lặp lại được: SLEEP(0) nhanh, SLEEP(5) chậm.
- **Phiên bản WordPress:** lấy từ thẻ generator, feed RSS, hoặc hai file lõi cùng phiên bản.
- **File nhạy cảm:** nội dung phải khớp định dạng thật, ví dụ `.git/HEAD` phải chứa `ref:`.

`tests/test_detection_accuracy.py` kiểm chứng trên các website giả lập: website có lỗ hổng phải bị báo, website an toàn trông tương tự thì không.

</details>

<details>
<summary><b>Cách xếp hạng</b></summary>

Mỗi lĩnh vực bắt đầu từ 100 điểm và bị trừ theo mức độ phát hiện: nghiêm trọng 40, cao 20, trung bình 8, thấp 3. Điểm tổng là trung bình các lĩnh vực đã kiểm tra.

| Hạng | A | B | C | D | F |
|---|---|---|---|---|---|
| Điểm từ | 90 | 80 | 65 | 50 | dưới 50 |

- Còn lỗi nghiêm trọng thì không vượt quá D, còn lỗi cao thì không vượt quá C, còn lỗi trung bình thì không đạt A.
- Nếu cả phần chèn mã lẫn phần lộ lọt đều chưa kiểm tra được, báo cáo không xếp hạng tổng.

</details>

<details>
<summary><b>Bảo vệ website khách hàng khi quét</b></summary>

- Không gửi dữ liệu vào form liên hệ, đặt hàng hay bình luận.
- Payload không sửa hoặc xoá dữ liệu.
- Mỗi lượt quét dài tối đa 10 phút, mỗi phản hồi đọc tối đa 5 MB.
- Chặn quét địa chỉ nội bộ (SSRF), kể cả qua DNS rebinding.

</details>

## Kiến trúc

```mermaid
flowchart LR
  subgraph MAC["Máy của chuyên viên"]
    UI["Giao diện React<br/>Electron, sandbox"]
    API["Engine FastAPI<br/>127.0.0.1"]
    STORE[("Lịch sử quét<br/>và nhật ký")]
    PDF["Báo cáo PDF"]
    UI <-->|"WebSocket, token mỗi phiên"| API
    UI --> STORE
    API --> STORE
    UI --> PDF
  end
  API -->|"qua bộ chặn SSRF"| SITE["Website được ủy quyền"]
  API -->|"tên plugin, theme"| WPV["WPVulnerability"]
  API -->|"địa chỉ website"| PSI["Google PageSpeed"]
```

Ứng dụng không có máy chủ trung tâm: kết quả nằm trên máy của người quét. Engine chỉ lắng nghe trên `127.0.0.1`, ở cổng ngẫu nhiên, với token tạo mới mỗi lần mở. Báo cáo PDF được dựng trong một cửa sổ ẩn đã tắt JavaScript.

### Dữ liệu trên máy

Nằm trong thư mục dữ liệu của ứng dụng. Chỉ tài khoản máy tính đang dùng đọc được; nội dung không được mã hoá, nên hãy bật FileVault.

| Vị trí | Nội dung |
|---|---|
| `scans/` | Kết quả đầy đủ của từng lượt quét. Giữ cho đến khi người dùng xoá trong Lịch sử quét. |
| `scan-history/` | Tóm tắt 20 báo cáo gần nhất của mỗi website, dùng để so sánh tiến độ |
| `scan-audit.jsonl` | Nhật ký: người quét, tài khoản máy tính, website, thời điểm, căn cứ ủy quyền, kết quả |
| `settings.json` | Khoá Google PageSpeed |

## Phát triển

Cần **Python 3.11+** và **Node.js 22+**.

```bash
# Engine
pip install -r requirements.txt
export SCAN_API_KEY=$(openssl rand -hex 32)
python backend/main.py                                   # http://127.0.0.1:8000

# Giao diện, trong một terminal khác, dùng cùng khoá
cd frontend && npm install
VITE_SCAN_API_KEY=<khoá ở trên> npm run dev
```

**Kiểm thử**

```bash
pip install pytest httpx && python -m pytest -q tests    # engine, API, độ chính xác
(cd frontend && npm run lint && npm test)                # giao diện, xếp hạng
(cd desktop-app && npm test)                             # lưu trữ lượt quét
```

**Đóng gói**

```bash
pip install pyinstaller && pyinstaller xdscan-engine.spec
(cd frontend && npm run build:desktop)
(cd desktop-app && npm install && npm run build)         # bộ cài trong desktop-app/dist
```

Số phiên bản nằm ở `desktop-app/package.json`, dùng chung cho bộ cài, giao diện và engine. GitHub Actions chạy test, lint, build và kiểm tra lỗ hổng thư viện cho mỗi pull request.

<details>
<summary><b>Cấu trúc thư mục</b></summary>

```
websec_auditor.py         Engine quét và báo cáo Markdown
backend/
  main.py                 API WebSocket: xác thực, ủy quyền, nhật ký, giới hạn tài nguyên
  scan_control.py         Dừng quét, nhận diện trang chặn máy quét
  asset_mapper.py         Crawl cấu trúc site và tìm điểm nhập liệu
  wp_vulns.py             Đối chiếu WordPress với dữ liệu lỗ hổng
  seo_analyzer.py         Crawl SEO và Core Web Vitals
frontend/src/
  App.jsx                 Giao diện chính
  ScanHistory.jsx         Lịch sử quét
  report/                 Báo cáo PDF: xếp hạng, kho kiến thức tiếng Việt, mẫu trình bày
desktop-app/
  main.js                 Vỏ Electron, quản lý engine, xuất PDF
  scan-store.js           Lưu lượt quét và báo cáo đã giao
tests/                    Kiểm thử engine và API
docs/                     Báo cáo mẫu và hình ảnh
```

</details>

## Sử dụng hợp pháp

> [!IMPORTANT]
> Chỉ quét website khi đã có **ủy quyền bằng văn bản** của chủ sở hữu. Quét hệ thống của người khác khi chưa được phép có thể vi phạm Luật An ninh mạng và Bộ luật Hình sự Việt Nam. Người vận hành chịu trách nhiệm lưu giữ văn bản ứng với mỗi căn cứ đã nhập.

Đánh giá tự động không thay thế kiểm thử xâm nhập thủ công. Bảng đối chiếu với ISO 27001 và SOC 2 chỉ để tham khảo, không phải chứng nhận tuân thủ.

---

<p align="center">© 2026 X-DMAIC. Bảo lưu mọi quyền. · <a href="https://x-dmaic.com">x-dmaic.com</a></p>
