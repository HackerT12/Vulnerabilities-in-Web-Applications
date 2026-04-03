# ai_security_report.py
# Tạo báo cáo bảo mật "hành động được" bằng tiếng Việt, có kế hoạch khắc phục, checklist, acceptance criteria...
# - Dùng Gemini nếu có GOOGLE_API_KEY; nếu không có, vẫn sinh báo cáo fallback để không bị kẹt.
# - Chia lô khi quá nhiều findings để tránh prompt quá dài.
# - Đầu ra Markdown dễ đọc cho dev/QA/PM.
# - LƯU Ý: Luôn lưu file vào ./test_results (đường dẫn tương đối với project), chỉ thay đổi tên file.

from __future__ import annotations

import os
import sys
from pathlib import Path
from datetime import datetime
from typing import List

# Cho phép import các kiểu dữ liệu Finding/ToolDataOutputAttack trong dự án của bạn
sys.path.append(str(Path(__file__).resolve().parent.parent))
try:
    from tool_data_output import Finding, ToolDataOutputAttack  # type: ignore
except Exception:
    # Fallback type hints đơn giản để chạy test độc lập (không ảnh hưởng khi dùng trong dự án thật)
    class Finding:  # type: ignore
        def __init__(self, **kwargs):
            self.url = kwargs.get("url", "")
            self.vuln_type = kwargs.get("vuln_type", "")
            self.severity = kwargs.get("severity", "")
            self.owasp_group = kwargs.get("owasp_group", "")
            self.tool = kwargs.get("tool", "")
            self.param = kwargs.get("param", "")
            self.payload = kwargs.get("payload", "")
            self.description = kwargs.get("description", "")
            self.evidence = kwargs.get("evidence", "")
            self.solution = kwargs.get("solution", "")
            self.timestamp = kwargs.get("timestamp", "")

    class ToolDataOutputAttack:  # type: ignore
        def __init__(self, findings: List[Finding] | None = None):
            self.findings = findings or []

# Thư viện AI (tùy chọn). Nếu thiếu -> fallback.
AI_AVAILABLE = True
try:
    import google.generativeai as genai  # type: ignore
    from dotenv import load_dotenv  # type: ignore
except Exception:
    AI_AVAILABLE = False


# ------------------------- Helpers -------------------------
def _short(s: str | None, max_len: int = 300) -> str:
    if not s:
        return ""
    s = str(s).strip()
    return s if len(s) <= max_len else s[:max_len] + "…"

def _sev_rank(sev: str | None) -> int:
    s = (sev or "").lower()
    if s.startswith("crit"): return 0
    if s.startswith("high"): return 1
    if s.startswith("med"):  return 2
    if s.startswith("low"):  return 3
    return 4

def _batch_findings(findings: List[Finding], max_chars: int = 12000) -> List[List[Finding]]:
    """Chia findings thành nhiều lô để tránh prompt quá dài."""
    batches, cur, size = [], [], 0
    for f in findings:
        chunk_len = sum(len(_short(x, 300)) for x in [
            f.url, f.vuln_type, f.severity, f.owasp_group, f.description, f.evidence, f.solution, f.param, f.payload
        ]) + 220
        if cur and size + chunk_len > max_chars:
            batches.append(cur)
            cur, size = [], 0
        cur.append(f)
        size += chunk_len
    if cur:
        batches.append(cur)
    return batches


# ------------------------- Prompt Builder (thuần tiếng Việt) -------------------------
def _one_finding_block(idx: int, f: Finding) -> str:
    return (
        f"[Lỗ hổng #{idx}]\n"
        f"- Nhóm OWASP: {_short(getattr(f, 'owasp_group', ''))}\n"
        f"- Loại lỗ hổng: {_short(getattr(f, 'vuln_type', ''))}\n"
        f"- Mức độ nghiêm trọng: {_short(getattr(f, 'severity', ''))}\n"
        f"- URL bị ảnh hưởng: {_short(getattr(f, 'url', ''), 500)}\n"
        f"- Tham số (param): {_short(getattr(f, 'param', ''))}\n"
        f"- Payload minh họa: {_short(getattr(f, 'payload', ''), 600)}\n"
        f"- Mô tả kỹ thuật: {_short(getattr(f, 'description', ''))}\n"
        f"- Bằng chứng kỹ thuật: {_short(getattr(f, 'evidence', ''))}\n"
        f"- Gợi ý kỹ thuật ban đầu: {_short(getattr(f, 'solution', ''))}\n"
        f"- Thời gian phát hiện: {_short(getattr(f, 'timestamp', ''), 64)}\n\n"
    )

def generate_prompt(findings: List[Finding]) -> str:
    """
    Prompt 'hành động được' cho dev (thuần tiếng Việt).
    """
    findings_sorted = sorted(findings, key=lambda x: _sev_rank(getattr(x, "severity", "")))

    sla_block = (
        "Quy ước Ưu tiên & SLA theo Mức độ nghiêm trọng:\n"
        "- Critical/High → **P0**: bắt đầu ngay, SLA ≤ 72 giờ.\n"
        "- Medium → **P1**: SLA ≤ 14 ngày.\n"
        "- Low → **P2**: SLA ≤ 30–60 ngày.\n"
        "Hãy gán `Priority` (P0..P2) và nêu rõ **deadline** gợi ý theo SLA.\n"
    )

    header = (
        "Trả lời **bằng tiếng Việt**, đầu ra dạng **Markdown**.\n\n"
        "Bạn là Tech Lead bảo mật. Hãy soạn **báo cáo hành động** để đội dev có thể sửa ngay, không mơ hồ.\n\n"
        "YÊU CẦU CHUNG CHO TÀI LIỆU:\n"
        "• Mở đầu có mục **“Prioritized Remediation Plan”** liệt kê các hạng mục theo mức ưu tiên P0→P2 (kèm deadline gợi ý).\n"
        "• Với **mỗi lỗ hổng**, bắt buộc có các mục sau (giữ đúng tên mục, ngắn gọn, cụ thể, copy/paste được):\n"
        "  1) TÓM TẮT NGẮN & BỐI CẢNH\n"
        "  2) NGUYÊN NHÂN PHỔ BIẾN\n"
        "  3) RỦI RO/HẬU QUẢ\n"
        "  4) CÁCH TÁI HIỆN (Reproduce) — dùng URL/param/payload/evidence nếu có\n"
        "  5) KẾ HOẠCH KHẮC PHỤC (cụ thể, kèm ví dụ code/config phổ biến: Nginx/Apache, Node/Express, Python/Django/Flask, PHP, Spring Boot; "
        "     nếu stack không rõ → đưa mẫu tổng quát an toàn)\n"
        "  6) CHECKLIST HOÀN THÀNH (dạng [ ] có thể tick)\n"
        "  7) ACCEPTANCE CRITERIA (Gherkin: Given/When/Then)\n"
        "  8) LỆNH/QUY TRÌNH VERIFY (curl/httpie/headless; header cần thấy/không thấy, mã trả về,…)\n"
        "  9) ROLLOUT & ROLLBACK (triển khai an toàn, cách quay lại nếu sự cố)\n"
        "  10) MONITORING & ALERTING (log cần theo dõi, rule cảnh báo)\n"
        "  11) MẪU TICKET JIRA (Title, Priority, Description, Tasks, DoD, Labels, Estimate)\n"
        "  12) ƯỚC LƯỢNG NỖ LỰC & OWNER (vai trò phù hợp)\n\n"
        f"{sla_block}\n"
        "ĐẦU RA: Markdown, tiêu đề ngắn, câu ngắn gọn, tránh lý thuyết chung chung. "
        "Không dịch/tự ý đổi tên **code**, **header HTTP**, **tên sản phẩm**, **cấu hình**.\n\n"
        "DANH SÁCH LỖ HỔNG (DỮ LIỆU THÔ):\n"
    )

    body = []
    for i, f in enumerate(findings_sorted, 1):
        body.append(_one_finding_block(i, f))

    tail = (
        "\nHãy tạo **một tài liệu duy nhất** gồm:\n"
        "1) Mục tiêu & phương pháp tổng quan (2–4 câu).\n"
        "2) **Prioritized Remediation Plan** theo P0→P2 (dạng bảng/todolist, có phụ thuộc nếu có).\n"
        "3) Các mục chi tiết cho từng lỗ hổng đúng cấu trúc đã yêu cầu.\n"
        "4) Kết luận ngắn: rủi ro còn lại & roadmap hardening (1–2 dòng).\n"
        "Bắt đầu soạn thảo ngay dưới đây."
    )

    return header + "".join(body) + tail


# ------------------------- AI Call (có fallback) -------------------------
def _call_gemini(prompt: str) -> str:
    # Nếu thiếu thư viện AI → fallback
    if not AI_AVAILABLE:
        return ("[GHI CHÚ] Thiếu thư viện AI (google-generativeai/dotenv). "
                "Tạo bản tóm tắt fallback không dùng AI.\n\n" + prompt[:6000])

    # Tải API key từ .env (ở thư mục project root)
    env_path = Path(__file__).resolve().parent.parent / ".env"
    try:
        load_dotenv(dotenv_path=env_path)  # type: ignore
    except Exception:
        pass

    api_key = os.getenv("GOOGLE_API_KEY", "").strip()
    if not api_key:
        return ("[GHI CHÚ] Thiếu GOOGLE_API_KEY – tạo bản tóm tắt fallback không dùng AI.\n\n"
                + prompt[:6000])

    try:
        genai.configure(api_key=api_key)  # type: ignore
        model = genai.GenerativeModel("gemini-1.5-flash")  # type: ignore
        print("[→] Gọi Gemini để sinh mô tả AI...")
        resp = model.generate_content(prompt)  # type: ignore
        text = (getattr(resp, "text", "") or "").strip()
        return text if text else "[Lỗi] AI không trả nội dung."
    except Exception as e:
        return f"[Lỗi khi gọi AI]: {str(e)}"


# ------------------------- Public API -------------------------
def generate_report(findings: List[Finding], filename: str = "ai_summary.md") -> str:
    """
    Sinh báo cáo Markdown “hành động được” và LUÔN lưu vào ./test_results.
    - filename: tên file (vd: 'ai_summary.md' hoặc 'ai_summary.txt')
    - Trả về đường dẫn tuyệt đối tới file đã lưu.
    """
    if not findings:
        print(" Không có Finding nào để sinh báo cáo.")
        return ""

    batches = _batch_findings(findings)
    outputs = []
    for i, batch in enumerate(batches, 1):
        print(f"[*] Sinh phần báo cáo {i}/{len(batches)} (≈ {len(batch)} findings)...")
        prompt = generate_prompt(batch)
        part = _call_gemini(prompt)
        if len(batches) > 1:
            outputs.append(f"\n# Phần {i}\n")
        outputs.append(part)

    final_md = "\n\n".join(outputs).strip()

    # LUÔN lưu vào ./test_results
    results_dir = Path(__file__).resolve().parent.parent / "test_results"
    results_dir.mkdir(parents=True, exist_ok=True)
    out_path = results_dir / filename
    out_path.write_text(final_md, encoding="utf-8")

    print(f" Đã lưu báo cáo AI tại: {out_path}")
    return str(out_path)


# ------------------------- Local Test -------------------------
if __name__ == "__main__":
    sample_findings = [
        Finding(
            url="https://blog.example.com/login",
            vuln_type="access-control",
            severity="high",
            owasp_group="A01",
            tool="nuclei",
            param="",
            payload="/admin",
            description="Trang login có endpoint quản trị lộ public.",
            evidence="Header: X-Admin: true; /admin trả 200 cho user chưa auth.",
            solution="Chặn truy cập /admin bằng RBAC; bắt buộc login + role admin; deny-by-default.",
            timestamp=str(datetime.now())
        ),
        Finding(
            url="https://example.com",
            vuln_type="cookie-misconfig",
            severity="medium",
            owasp_group="A02",
            tool="header-check",
            param="Set-Cookie",
            payload="",
            description="Cookie phiên không có Secure/HttpOnly/SameSite.",
            evidence="Set-Cookie: sessionid=abc123",
            solution="Thêm Secure, HttpOnly, SameSite=Lax/Strict cho mọi cookie session.",
            timestamp=str(datetime.now())
        )
    ]
    # Test: luôn lưu ở ./test_results
    generate_report(sample_findings, filename="ai_summary_test.txt")
