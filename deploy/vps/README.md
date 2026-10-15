# Deploy XD-Scan lên VPS x-dmaic.com (aaPanel) — không cần Firebase Blaze

Kết quả: `https://scan.x-dmaic.com` phục vụ cả giao diện web lẫn API quét, chạy trong một
container Docker bị giới hạn 1 CPU / 768 MB RAM để không ảnh hưởng WordPress.

## 1. DNS
Tạo bản ghi `A`: `scan.x-dmaic.com` → `103.82.26.239` (IP VPS hiện tại).

## 2. Docker
aaPanel → **App Store** → cài **Docker** (nếu chưa có).

## 3. Lấy code và cấu hình
```bash
cd /opt && git clone https://github.com/xdmaicdigital/XDScan.git xdscan
cd /opt/xdscan/deploy/vps
cp .env.example .env && chmod 600 .env
sed -i "s/^SCAN_API_KEY=.*/SCAN_API_KEY=$(openssl rand -hex 32)/" .env
docker compose up -d --build
curl -s http://127.0.0.1:8000/healthz      # {"status":"online"}
```
Repo private: tạo deploy key (`ssh-keygen -t ed25519`) và thêm vào GitHub → Settings → Deploy keys,
rồi clone bằng `git@github.com:xdmaicdigital/XDScan.git`.

## 4. Website + SSL trong aaPanel
1. **Website → Add site** `scan.x-dmaic.com` (không cần database, không cần PHP).
2. **SSL → Let's Encrypt** → bật **Force HTTPS**.
3. Reverse proxy tới `127.0.0.1:8000`, có hỗ trợ WebSocket:
   - Máy dùng **Nginx**: dán `nginx-proxy.conf` vào config site.
   - Máy dùng **OpenLiteSpeed** (header `server: LiteSpeed` cho thấy x-dmaic.com đang dùng): dán
     `openlitespeed-proxy.conf` vào vhost config rồi restart OpenLiteSpeed.

## 5. Firebase (gói Spark miễn phí)
Firebase Console → `xd-audit` → **Authentication**:
- **Sign-in method** → bật **Google**.
- **Settings → Authorized domains** → thêm `scan.x-dmaic.com`.

## 6. Kiểm tra
- Mở `https://scan.x-dmaic.com`, nhập một website → thấy kết quả tóm tắt + nút đăng ký.
- `docker logs xdscan --tail 20` → có dòng `scan start mode=passive principal=public ip=<IP thật của bạn>`.
  Nếu `ip=` là IP nội bộ Docker (172.x) thì proxy không chuyển `X-Forwarded-For`: rate limit vẫn chạy
  nhưng tính chung cho mọi khách — báo lại để chỉnh.

## Cập nhật phiên bản
```bash
cd /opt/xdscan && git pull && cd deploy/vps && docker compose up -d --build && docker image prune -f
```

## Lưu ý vận hành
- Container dùng chung IP với website chính. Khách vãng lai chỉ được quét **passive** (đọc nội dung công
  khai như trình duyệt) nên rủi ro bị báo lạm dụng thấp; **quét full chỉ dùng trên app desktop của team**.
- Hạn mức mặc định: 10 lượt/giờ/IP, 10 lượt/ngày/domain, 200 lượt/ngày toàn hệ thống (chỉnh trong `.env`).
