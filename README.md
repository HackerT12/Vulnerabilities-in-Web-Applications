🛡️ Vulnerabilities in Web Applications - Automation Framework
Dự án này là một Framework tự động hóa quá trình quét và phân tích lỗ hổng bảo mật ứng dụng Web. Mục tiêu của dự án là tối ưu hóa quy trình kiểm thử xâm nhập (Pentest) bằng cách kết hợp nhiều công cụ bảo mật vào một Pipeline xử lý duy nhất, đảm bảo tính nhất quán và hiệu quả trong việc phát hiện các lỗ hổng phổ biến.

🚀 Tính năng nổi bật
Automated Scanning Pipeline: Tự động hóa luồng công việc từ thu thập thông tin đến quét lỗ hổng thông qua mã nguồn Python.

Modular Architecture: Cấu trúc module hóa (tool_registry.py, tool_data.py) cho phép dễ dàng tích hợp thêm các công cụ bảo mật mới.

Security Tools Integration: Tích hợp các công cụ mạnh mẽ như Nuclei và các bộ Wordlists chuyên sâu cho tấn công Brute-force/Fuzzing.

Containerization: Sẵn sàng triển khai nhanh chóng với Docker, giúp đồng nhất môi trường chạy trên mọi hệ thống Linux/Windows.

Reporting Tool: Hỗ trợ xuất kết quả quét để phục vụ quá trình phân tích và báo cáo bảo mật.

🛠️ Công nghệ sử dụng
Ngôn ngữ lập trình: Python 3.x

DevOps & Tools: Git, Docker

Security: Nuclei, Web Vulnerability Research, Automation Scripting

OS: Tối ưu hóa cho môi trường Linux/Unix

📂 Cấu trúc thư mục
Plaintext

├── attack/                  # Chứa các script/logic thực hiện tấn công mô phỏng

├── tools/                   # Các công cụ hỗ trợ bổ trợ

├── toolsbin/                # Chứa các file thực thi (binary) như nuclei

├── wordlists/               # Danh sách từ điển cho quá trình fuzzing/brute-force

├── main.py                  # File khởi chạy chính của dự án

├── pipeline.py              # Quản lý luồng xử lý tự động

├── Dockerfile               # Cấu hình đóng gói ứng dụng vào Container

└── requirements.txt         # Danh sách các thư viện Python cần thiết

⚙️ Hướng dẫn cài đặt và Sử dụng
1. Cài đặt môi trường cục bộ

Yêu cầu máy tính đã cài đặt Python 3.8+ và Pip.

Clone dự án từ GitHub
git clone https://github.com/HackerT12/Vulnerabilities-in-Web-Applications.git

Di chuyển vào thư mục dự án 

cd Vulnerabilities-in-Web-Applications

Cài đặt các thư viện cần thiết

pip install -r requirements.txt

Clone dự án từ GitHub

git clone https://github.com/HackerT12/Vulnerabilities-in-Web-Applications.git

2. Chạy ứng dụng

Bash

python main.py

3. Triển khai bằng Docker (Khuyên dùng)
Nếu bạn muốn chạy dự án trong môi trường cô lập và chuyên nghiệp hơn:

Bash

Build Image từ Dockerfile
docker build -t web-vuln-scanner .


Chạy Container
docker run -it web-vuln-scanner

📝 Định hướng phát triển
Tích hợp thêm các công cụ như Subfinder, Amass để mở rộng phạm vi quét domain.

Phát triển giao diện Web Dashboard đơn giản để quản lý các báo cáo quét.

Tối ưu hóa Pipeline để chạy song song (Parallel scanning) tăng tốc độ xử lý.
