SWAN – Security Web Automation (OWASP Recon & Audit)

SWAN là công cụ tự động hoá thu thập thông tin và kiểm thử bảo mật web dựa trên các bước recon phổ biến (subdomain, DNS, HTTP tech fingerprint, port scan…) kết hợp một số mô-đun kiểm thử theo OWASP Top 10.

Tính năng chính

Recon: Amass/Subfinder → DNS/MassDNS → Nmap → HTTP tech detect.

OWASP modules:

--at1 A01 Broken Access Control

--at2 A02 Cryptographic Failures

--at3 A03 Injection/XSS (SQLmap & Dalfox)

--at5 A05 Security Misconfiguration

--at6 A06 Vulnerable/Outdated Components (OSV-based)

Xuất báo cáo Excel tổng hợp findings.

Tuỳ chọn sinh báo cáo AI dễ đọc (yêu cầu GOOGLE_API_KEY).

Chạy nhanh bằng Docker
Yêu cầu

Docker Engine

(Khuyến nghị) Đã login ghcr nếu kéo image private

Kéo image từ GHCR
docker pull ghcr.io/minhgle23/swan:1.0.4


Lưu ý: Nếu bạn vừa sửa mã nguồn (thêm --report-path), hãy dùng tag mới nhất mà bạn vừa build/push (vd. 1.0.4).

Chạy một domain, ghi báo cáo ra thư mục host
mkdir -p "$PWD/reports"

docker run --rm -it \
  -v "$PWD/reports:/app/results" \
  ghcr.io/minhgle23/swan:1.0.4 \
  --domain helperplace.com \
  --at1 --at2 --at3 --at5 --at6 \
  --report excel \
  --report-path /app/results


Báo cáo Excel (nếu có findings) sẽ nằm ở: ./reports/report_summary.xlsx

Nếu bật AI: file ai_summary.md sẽ nằm cùng thư mục.

Tuỳ chọn CLI
Bắt buộc chọn 1 trong 3:
  --domain DOMAIN            Domain gốc (vd: example.com)
  --domain-file FILE         File TXT, mỗi dòng 1 domain/URL/subdomain
  --url-root URL             Bỏ qua bước subdomain, crawl endpoints trực tiếp

Tuỳ chọn:
  --stop-at NAME             Dừng pipeline tại bước (vd: amass, httpx, ffuf)
  --ai-enable                Bật sinh báo cáo AI (cần GOOGLE_API_KEY)
  --ai-enable-key KEY        Truyền Google API Key nhanh (sẽ ghi vào .env)
  --custom-script PATH       Chạy script Python tuỳ chỉnh sau recon
  --report excel             Xuất báo cáo Excel
  --report-path PATH         Thư mục lưu báo cáo (mặc định: /app/results)

OWASP modules:
  --at1  --at2  --at3  --at5  --at6

Ví dụ khác

Nhiều domain từ file:

docker run --rm -it \
  -v "$PWD/reports:/app/results" \
  -v "$PWD/domains.txt:/app/domains.txt:ro" \
  ghcr.io/minhgle23/swan:1.0.4 \
  --domain-file /app/domains.txt \
  --at2 --at5 \
  --report excel \
  --report-path /app/results


Bật AI (không cần tạo .env thủ công):

docker run --rm -it \
  -v "$PWD/reports:/app/results" \
  ghcr.io/minhgle23/swan:1.0.4 \
  --domain example.com \
  --at1 --at2 \
  --ai-enable \
  --ai-enable-key "YOUR_GOOGLE_API_KEY" \
  --report excel \
  --report-path /app/results

Chạy local (không Docker)
Cài đặt
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

Chạy
python main.py \
  --domain example.com \
  --at1 --at2 --at3 --at5 --at6 \
  --report excel \
  --report-path ./results


Công cụ phụ thuộc một số binary (nmap, subfinder, httpx, ffuf, dalfox…). Docker image đã kèm sẵn; nếu chạy local bạn cần tự cài.

Build & Push Docker image (dành cho maintainer)
# Build
docker build -t ghcr.io/minhgle23/swan:1.0.4 .

# Login GHCR (ví dụ)
echo "<YOUR_GHCR_TOKEN>" | docker login ghcr.io -u <USER> --password-stdin

# Push
docker push ghcr.io/minhgle23/swan:1.0.4

# (Tuỳ chọn) latest
docker tag ghcr.io/minhgle23/swan:1.0.4 ghcr.io/minhgle23/swan:latest
docker push ghcr.io/minhgle23/swan:latest


Nếu gặp cảnh báo “legacy builder is deprecated”, cân nhắc cài buildx theo hướng dẫn Docker.

Kết quả & Báo cáo

Thư mục kết quả cấu hình qua --report-path (mặc định /app/results).

File Excel: report_summary.xlsx (chỉ tạo khi có findings).

Nếu bật AI (--ai-enable): ai_summary.md.

Biến môi trường

GOOGLE_API_KEY – bắt buộc khi dùng --ai-enable.
Có thể:

export sẵn trong môi trường, hoặc

truyền nhanh qua --ai-enable-key, tool sẽ tạo .env trong thư mục dự án.

Troubleshooting

main.py: error: unrecognized arguments: --report-path ...
→ Image bạn đang chạy chưa có phiên bản code mới. Build/pull lại tag mới (vd. 1.0.4) rồi chạy lại.

manifest unknown khi docker run ghcr.io/...:tag
→ Tag chưa push lên GHCR hoặc gõ sai tag. Kiểm tra docker images, docker push, hoặc dùng tag đúng.

Không thấy file report_summary.xlsx
→ Không có phát hiện nào ⇒ tool không tạo Excel. Kiểm tra log để biết số findings.

Permission lỗi khi mount volume
→ Đảm bảo thư mục host tồn tại và có quyền ghi: mkdir -p "$PWD/reports".

Cấu trúc (rút gọn)
.
├─ main.py
├─ pipeline.py
├─ report_tool.py
├─ tool_data_input.py / tool_data_output.py
├─ tools/ (sqlmap_tool, dalfox_tool, tech_leak, ...)
├─ attack/ (a01_access_control, a02_cryptographic_failures, a05_misconfiguration, ...)
└─ requirements.txt

Ghi chú pháp lý

Chỉ sử dụng SWAN cho phạm vi bạn được phép kiểm thử. Người dùng tự chịu trách nhiệm với hoạt động của mình.
