# LanVault — Chia sẻ file LAN cục bộ mã hóa đầu cuối (100% Offline)

**LanVault** là công cụ truyền file và thư mục trực tiếp giữa 2 máy tính trong mạng LAN nội bộ (Wi-Fi / dây mạng ở nhà) **hoàn toàn không cần Internet**, **không dùng thư viện bên thứ ba (`0 dependencies`)**, và sử dụng **mã hóa đầu cuối (End-to-End Encryption)** giúp chống nghe lén, chống chỉnh sửa gói tin và chống tấn công xen giữa (MITM).

---

## 1. Kiến trúc bảo mật (Chống nghe lén & MITM)

Mỗi phiên truyền file giữa 2 máy sử dụng giao thức mã hóa **LanVault E2EE v1** xây dựng trực tiếp trên OpenSSL gốc của Node.js (`node:crypto`):

| Lớp bảo vệ | Công nghệ áp dụng | Tác dụng thực tế |
|---|---|---|
| **Trao đổi khóa tạm thời (PFS)** | **X25519 ECDH** tạo mới mỗi phiên | Dù kẻ tấn công ghi lại toàn bộ gói tin LAN và sau này biết mã ghép nối, vẫn **không thể giải mã** các phiên cũ. |
| **Xác thực chống MITM** | **Mã ghép nối 60-bit (Crockford Base32) + `scrypt` (N=32768, 32 MiB RAM) + `HMAC-SHA256`** | Xác thực hai chiều giữa máy gửi và máy nhận gắn chặt với bản ghi bắt tay (`transcriptHash`). Kẻ tấn công xen giữa (ARP spoofing / giả mạo IP) sẽ bị phát hiện và ngắt kết nối **trước khi bất kỳ tên file hay dữ liệu nào được gửi đi**. |
| **Mã hóa luồng dữ liệu & siêu dữ liệu** | **AES-256-GCM** (khóa tách biệt 2 chiều qua **HKDF-SHA256**) | **Toàn bộ tên file, cấu trúc thư mục, dung lượng và nội dung file đều được mã hóa**. Kẻ nghe lén trên router/Wi-Fi chỉ thấy dữ liệu nhiễu ngẫu nhiên. |
| **Chống phát lại / tráo gói** | **Nonce 96-bit tăng đơn điệu + AAD** | Gắn số thứ tự gói 64-bit và độ dài bản mã vào AAD. Lật dù chỉ 1 bit, tráo thứ tự hay phát lại gói tin đều bị phát hiện ngay lập tức. |
| **Toàn vẹn file & chống ghi đè** | **SHA-256 + ghi nguyên tử `.part` + lọc Path Traversal** | File được ghi tạm `.part`, kiểm tra khớp SHA-256 100% rồi mới đổi tên chính thức; tự đổi tên nếu trùng file; xóa sạch file tạm nếu lỗi. |
| **Chống dò mã (Brute-force)** | **Tự khóa phiên sau 5 lần nhập sai** | Ngăn dò mã trực tuyến trên mạng LAN. |
| **Giao diện Web chỉ cục bộ** | **`127.0.0.1` Only + Token phiên 256-bit** | Giao diện kéo-thả chỉ chạy trên máy của bạn, **không bao giờ mở HTTP ra LAN** và không tải bất kỳ font/script nào từ Internet. |

---

## 2. Yêu cầu hệ thống

- **Node.js >= 18** trên cả 2 máy tính (Windows, macOS hoặc Linux).
- **Không cần `npm install`**, không cần Internet. Chỉ cần copy thư mục này sang máy tính thứ 2 (qua USB) là chạy ngay.

---

## 3. Cách sử dụng nhanh (Khuyên dùng: Giao diện Web cục bộ)

### Cách 1: Nhấn đúp (Windows)
1. Nhấn đúp file **`start-ui.bat`** trên **cả 2 máy tính**.
2. Trình duyệt trên mỗi máy sẽ tự mở giao diện cục bộ (`http://127.0.0.1:...`).
3. **Trên Máy Nhận**:
   - Chọn tab **📥 Nhận file**, chọn thư mục lưu, nhấn **▶ Bắt đầu lắng nghe nhận file**.
   - Ghi nhớ **Mã ghép nối** dạng `XXXX-XXXX-XXXX` (và địa chỉ IP nếu cần).
4. **Trên Máy Gửi**:
   - Chọn tab **📤 Gửi file**.
   - Nhấn vào máy nhận tự hiện ra trong mục **Các máy nhận tự phát hiện trong LAN** (hoặc nhập IP thủ công, ví dụ `192.168.1.15`).
   - Nhập **Mã ghép nối** hiển thị trên máy nhận.
   - Kéo thả file vào khung (hoặc dán đường dẫn thư mục để gửi cả thư mục lớn) và nhấn **🔐 Mã hóa & Gửi ngay**.
   - Có thể đối chiếu **Mã phiên (SAS)** hiển thị giống hệt nhau trên cả 2 màn hình để xác nhận tuyệt đối không bị xen giữa.

### Cách 2: Dùng dòng lệnh (CLI)

**Trên máy nhận:**
```bash
node src/cli.mjs receive --dir "D:\NhanFile"
```
*(Thêm `--stealth` nếu muốn tắt phát tín hiệu tự động tìm kiếm UDP trong LAN.)*

**Trên máy gửi:**
```bash
node src/cli.mjs send 192.168.1.15 "D:\TaiLieu\bao-cao.pdf" "D:\ThuMucAnh"
```
*(Chương trình sẽ hỏi Mã ghép nối, hoặc bạn truyền kèm `--code XXXX-XXXX-XXXX`.)*

**Quét máy nhận trong LAN:**
```bash
node src/cli.mjs discover
```

---

## 4. Lưu ý tường lửa Windows (Windows Firewall)

Lần đầu chạy chế độ **Nhận file** trên Windows, **Windows Defender Firewall** có thể hiện hộp thoại hỏi quyền cho `Node.js JavaScript Runtime`:
- ✅ Chỉ tích chọn **Private networks (Mạng riêng tư / mạng nhà)**.
- ❌ **Bỏ tích** Public networks (Mạng công cộng).

Nếu máy gửi không tự thấy máy nhận qua UDP, bạn chỉ cần nhập trực tiếp **IP:Port** (hiển thị ngay dưới mã ghép nối trên máy nhận, ví dụ `192.168.1.15:49200`).

---

## 5. Chạy bộ kiểm thử bảo mật tự động

```bash
npm test
```
Bộ test kiểm tra tự động 10 kịch bản: truyền nhiều file & thư mục, truyền file lớn 5 MB, nghe lén thụ động (xác nhận không lộ tên file/nội dung/mã ghép nối), sai mã ghép nối, tấn công MITM tráo khóa X25519, lật 1 bit bản mã AES-256-GCM, chống replay/reorder, khóa phiên brute-force, chống Path Traversal, và xác thực Web UI cục bộ.
