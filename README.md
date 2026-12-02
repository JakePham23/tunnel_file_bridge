# Tunnel File Bridge

Công cụ truyền file dung lượng lớn (**100 MB - 10 GB+**) và đồng bộ thư mục an toàn giữa máy trong mạng công ty (`cloudflared`) và máy bên ngoài (`ngrok` hoặc kết nối trực tiếp) — viết thuần bằng **Python Standard Library (0 package, không cần `pip install`)**, chỉ cần chạy **1 script (`run.py`)** và copy **1 Share URL**.

```mermaid
flowchart LR
    M1["Máy 1 (Host)<br/>python3 run.py -> [1] Host<br/>cloudflared / ngrok"] -->|"Copy 1 dòng Share URL<br/>https://.../#key=..."| M2A["Máy 2 (Trình duyệt)<br/>Dán URL -> Tự mở khóa WebUI<br/>Kéo-thả upload / tải xuống"]
    M1 -->|"Copy 1 dòng Share URL<br/>https://.../#key=..."| M2B["Máy 2 (Terminal)<br/>python3 run.py -> [2] Kết nối<br/>Sync thư mục / File nhiều GB + Resume"]
```

---

## 1. Yêu cầu & Cài đặt (chỉ cần trên Máy Host)

- **Python 3.9+** trên cả 2 máy (khuyên dùng **3.11+**, không cần `pip install`).
- **Công cụ Tunnel (chỉ cần cài trên Máy mở Host):**
  - **Cloudflare Tunnel (`cloudflared`) — khuyên dùng** (không bị giới hạn 1 GB/tháng như ngrok Free):
    - macOS: `brew install cloudflared`
    - Windows: `winget install --id Cloudflare.cloudflared`
    - Linux / tải thủ công: [Cloudflare Downloads](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) (đưa binary vào `PATH`)
  - **ngrok (tùy chọn):**
    - macOS: `brew install ngrok/ngrok/ngrok`
    - Thêm token: `ngrok config add-authtoken <TOKEN>`

> **Lưu ý chọn máy Host:** Nếu cần truyền file > 1 GB, hãy mở Host trên máy dùng `cloudflared` (thường là máy trong) để tránh giới hạn egress **1 GB/tháng** của gói `ngrok` Free.

---

## 2. Hướng dẫn sử dụng (2 bước với `run.py`)

### Bước 1: Trên Máy 1 (Host — chia sẻ hoặc nhận file)
Chạy:
```bash
python3 run.py
```
Chọn **`1`**, nhấn Enter để chọn thư mục (mặc định là thư mục hiện tại). Script sẽ tự mở tunnel và in ra **1 dòng URL duy nhất**:
```text
========================================================================
  SẴN SÀNG CHIA SẺ  |  CLOUDFLARE (inner)
========================================================================
  Thư mục   : /duong/dan/thu_muc_chia_se
  Hiện có   : 12 file (2.45 GB)
------------------------------------------------------------------------
  COPY 1 DÒNG URL NAY GỬI CHO MÁY KIA:

    https://ten-ngau-nhien.trycloudflare.com/#key=xxxx...
========================================================================
```
Hoặc chạy thẳng 1 dòng không cần menu:
```bash
python3 run.py host ./thu_muc_cua_ban
```

### Bước 2: Trên Máy 2 (Bên kia) — chọn 1 trong 2 cách

- **Cách A — Dán thẳng vào trình duyệt (nhanh nhất, không cần chạy script):**
  Mở Share URL trong trình duyệt. WebUI sẽ tự lấy `#key=...` để đăng nhập và xóa ngay key khỏi thanh địa chỉ; bạn có thể kéo-thả file upload (tự cắt chunk 8 MiB) hoặc bấm tải file về.

- **Cách B — Chạy `python3 run.py` (file nhiều GB / sync cả thư mục / tự động resume):**
  ```bash
  python3 run.py
  ```
  Chọn **`2`** rồi dán Share URL vào (hoặc chạy thẳng 1 dòng `python3 run.py "https://.../#key=..."`). Sau khi bắt tay thành công, chọn thao tác:
  - **`[1]`** Kéo toàn bộ thư mục về máy này (Sync Pull — tự bỏ qua file giống hệt, chỉ tải file mới/đổi)
  - **`[2]`** Đẩy 1 file hoặc cả thư mục lên máy Host (Push — hỗ trợ kéo-thả đường dẫn vào terminal)
  - **`[3]`** Tải 1 file cụ thể theo số thứ tự hoặc tên đường dẫn
  - **`[4]`** Xem lại danh sách file hiện có trên máy Host

### Tùy chỉnh bỏ qua file khi đồng bộ (`.bridgeignore`)
Mặc định tool bỏ qua `.git`, `node_modules`, `__pycache__`, `.venv`, `venv`, `.DS_Store`, `*.part`. Nếu muốn bỏ qua thêm thư mục/file khác, copy file mẫu [.bridgeignore.example](.bridgeignore.example) thành `.bridgeignore` trong thư mục cần đồng bộ.

---

## 3. Cơ chế kỹ thuật & Bảo mật

| Tính năng | Cơ chế xử lý trong `tunnel_file_bridge` |
|---|---|
| **Vượt giới hạn 100 MB của Cloudflare** | Tự cắt chunk **8 MiB** (tối đa **32 MiB**), gửi song song 4-16 luồng (`<= 16`, an toàn dưới ngưỡng 200 in-flight requests). |
| **Vượt timeout 100s của Cloudflare** | `POST /commit` ghép file bất đồng bộ (`202 Accepted` + polling `/status`), không bị `HTTP 524`. |
| **Instant Resume** | Push kiểm tra chunk đã có theo `upload_id`; Pull dùng `HEAD` + `GET Range: bytes=...` (`206 Partial Content`) lưu tiến độ `.part.meta.json`. |
| **Toàn vẹn 5 lớp** | Kiểm tra SHA-256 từng chunk (`X-Chunk-SHA256`) + toàn file + `os.fsync()` + atomic `os.replace()` + chặn Path Traversal & Tar-Slip. |
| **Bảo mật link chia sẻ** | `#key=...` nằm sau dấu `#` (URL fragment) nên trình duyệt không gửi lên server hay proxy log; CLI xác thực 2 chiều bằng Mutual HMAC-SHA256 + `ReplayCache` (TTL 120s). |
| **Smart Hybrid Sync** | File nhỏ `< 512 KiB` gom batch `tar+gzip` (hoặc `tar+zstd` nếu có); file `>= 512 KiB` chạy song song đa luồng; lưu cache hash tại `.bridge_state/hash_cache.json`. |

---

## 4. Khắc phục sự cố (Mạng nội bộ / Công ty)

1. **`cloudflared` treo hoặc timeout khi mở tunnel:** Do firewall công ty chặn **UDP port 7844** (QUIC). Tool mặc định ép `--protocol http2` để chạy qua **TCP 7844**. Kiểm tra mạng bằng `cloudflared tunnel diag`.
2. **Mạng đi qua Corporate `HTTP_PROXY` / `HTTPS_PROXY`:** [tunnels.py](bridge/tunnels.py) tự động thêm `127.0.0.1,localhost` vào `NO_PROXY` để `cloudflared` không đẩy traffic nội bộ qua proxy công ty.
3. **Công ty bật SSL Inspection (MITM):** Nếu proxy giải mã TLS trên port 7844, cần cài Root CA nội bộ vào trust store hệ điều hành hoặc nhờ IT ngoại lệ `*.argotunnel.com` và `*.cftunnel.com`.
4. **Lỗi DNS ở 2-3 giây đầu của Quick Tunnel:** Subdomain `*.trycloudflare.com` mới tạo cần 1-3 giây để cập nhật DNS; `BridgeClient` tự retry với exponential backoff.
5. **Chưa cài `cloudflared` / `ngrok`:** `run.py` cho phép chạy chế độ nội bộ (`none`) để truyền file nhanh qua mạng LAN / `localhost`.

---

## 5. Cấu trúc dự án, CLI nâng cao & Kiểm thử

```text
tunnel_file_bridge/
├── run.py                  # Entrypoint 1-script tương tác (Host / Connect)
├── bridge_cli.py           # Entrypoint CLI đầy đủ tham số cho script/CI
├── bridge/                 # Core server, client, security, manifest, tunnels, webui
├── tests/                  # Bộ kiểm thử đơn vị và end-to-end
├── .bridgeignore.example   # Mẫu file loại trừ khi đồng bộ thư mục
└── requirements.txt        # Ghi chú (0 package bắt buộc)
```

### Chế độ CLI nâng cao ([bridge_cli.py](bridge_cli.py))
Dùng khi cần tự động hóa trong script hoặc CI/CD:
```bash
# Kiểm tra môi trường (Python, cloudflared, ngrok, proxy)
python3 bridge_cli.py doctor

# Mở server với tham số tường minh
python3 bridge_cli.py serve --role inner --dir ./share_dir --secret "mat-khau-manh"

# Kéo đồng bộ thư mục bằng Share URL hoặc invite token
python3 bridge_cli.py sync --peer "https://.../#key=..." --role outer --dir ./local_sync --direction pull
python3 bridge_cli.py push --peer "https://.../#key=..." --role outer --src ./archive_5gb.tar --workers 6
python3 bridge_cli.py pull --peer "https://.../#key=..." --role outer --remote-path model.bin --dst ./model.bin
```

### Chạy kiểm thử
```bash
python3 -m unittest tests/test_run_script.py -v
# Hoặc chạy toàn bộ test suite nếu có pytest:
python3 -m pytest tests -v
```
