from openpyxl import Workbook
from openpyxl.styles import Font
from collections import defaultdict
from tool_data_output import ToolDataOutputAttack, Finding
from datetime import datetime
from typing import Dict, Tuple
from pathlib import Path

# Gợi ý fix theo từng nhóm OWASP
FIX_SUGGESTIONS = {
    "A01": "Kiểm soát truy cập nghiêm ngặt, tránh lộ path admin.",
    "A02": "Áp dụng HTTPS, secure headers và cookie flags.",
    "A03": "Dùng prepared statements, lọc đầu vào.",
    "A05": "Tắt chức năng thừa, bảo vệ config file.",
    "A06": "Cập nhật thành phần, kiểm tra CVE.",
    "A07": "Áp dụng xác thực mạnh, kiểm soát session, bật MFA.",
}
# Chuẩn hóa vuln_type từ các module về khóa chuẩn để chấm điểm
NORMALIZE_VULN_TYPE = {
    # A01 – Broken Access Control
    "access-control": "access-control",
    "admin-panel-exposed": "admin-panel-exposed",
    "idor": "idor",
    "auth-bypass": "auth-bypass",
    "file-exposure": "files",
    "information-disclosure": "misconfiguration",

    # A02 – Cryptographic Failures
    "cookie-misconfig": "cookie-misconfig",
    "weak-cookie-flags": "cookie-misconfig",
    "hsts-missing": "hsts-missing",
    "missing-hsts": "hsts-missing",
    "http-no-redirect": "http-no-redirect",
    "missing-https-redirect": "http-no-redirect",
    "weak-tls": "weak-tls",
    "leaky-encoded-content": "vulnerabilities",

    # A03 – Injection
    "sqli": "sqli",
    "xss": "xss",
    "ssrf": "ssrf",
    "cmd-injection": "cmd-injection",
    "ldap-injection": "ldap-injection",

    # A05 – Security Misconfiguration
    "directory-listing": "directory-listing",
    "backup": "backup",
    "backup-file-exposed": "backup",
    "config-file-exposed": "files",
    "files": "files",
    "missing-security-header": "misconfiguration",
    "misconfiguration": "misconfiguration",

    # A06 – Vulnerable & Outdated Components
    "outdated-component": "outdated-component",
    "cve-detected": "cves",
    "cves": "cves",
    "vulnerabilities": "vulnerabilities",

    # A07 – Identification & Authentication Failures
    "default-login": "default-login",
    "weak-password-policy": "password",
    "password": "password",
    "session-issue": "session-misconfig",
    "session-misconfig": "session-misconfig",
}

# Mapping mặc định Likelihood/Impact theo OWASP (0–9)
DEFAULT_RISK_PROFILE: Dict[str, Tuple[int, int]] = {
    # A01 – Broken Access Control
    "access-control": (8, 8),
    "idor": (7, 7),
    "auth-bypass": (8, 9),
    "admin-panel-exposed": (6, 6),

    # A02 – Cryptographic Failures
    "cookie-misconfig": (6, 5),
    "hsts-missing": (5, 5),
    "http-no-redirect": (5, 4),
    "weak-tls": (5, 6),

    # A03 – Injection
    "sqli": (8, 9),
    "xss": (6, 6),
    "ssrf": (6, 8),
    "cmd-injection": (8, 9),
    "ldap-injection": (7, 8),

    # A05 – Security Misconfiguration
    "directory-listing": (5, 4),
    "backup": (5, 5),
    "files": (5, 5),
    "misconfiguration": (5, 5),

    # A06 – Vulnerable & Outdated Components
    "outdated-component": (6, 7),
    "cves": (6, 7),
    "vulnerabilities": (6, 7),

    # A07 – Identification & Authentication Failures
    "default-login": (7, 8),
    "password": (6, 7),
    "session-misconfig": (6, 7),
}
# Fallback theo nhóm OWASP nếu không khớp vuln_type
GROUP_FALLBACK: Dict[str, Tuple[int, int]] = {
    "A01": (7, 7),
    "A02": (5, 6),
    "A03": (7, 8),
    "A05": (5, 5),
    "A06": (6, 7),
    "A07": (6, 7),
}
def owasp_level_from_score(score: float) -> str:
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low"
def get_likelihood_impact(vuln_type: str, owasp_group: str) -> Tuple[int, int]:
    vt_raw = (vuln_type or "").strip().lower()
    vt = NORMALIZE_VULN_TYPE.get(vt_raw, vt_raw)  # chuẩn hóa về khóa chuẩn
    grp = (owasp_group or "").strip().upper()


    if vt in DEFAULT_RISK_PROFILE:
        return DEFAULT_RISK_PROFILE[vt]
    if grp in GROUP_FALLBACK:
        return GROUP_FALLBACK[grp]
    return (5, 5)
def _safe_save_workbook(wb: Workbook, filename: str) -> str:
    """
    Lưu workbook an toàn:
    1) Thử lưu đúng filename
    2) Nếu PermissionError (file đang bị khóa hoặc quyền trên drvfs):
       - thử lưu cùng thư mục với hậu tố timestamp
       - nếu vẫn lỗi, lưu về $HOME rồi in hướng dẫn copy
    """
    p = Path(filename)
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        wb.save(str(p))
        print(f" Báo cáo đã được lưu tại {p}")
        return str(p)
    except PermissionError:
        # thử đổi tên trong cùng thư mục
        alt = p.with_name(f"{p.stem}_{datetime.now().strftime('%Y%m%d_%H%M%S')}{p.suffix}")
        try:
            wb.save(str(alt))
            print(f" File đang bị khóa/không ghi đè được. Đã lưu bản mới: {alt}")
            return str(alt)
        except Exception:
            # fallback về HOME
            home_alt = Path.home() / f"{p.stem}_{datetime.now().strftime('%Y%m%d_%H%M%S')}{p.suffix}"
            wb.save(str(home_alt))
            print(f" Không ghi được vào {p}. Đã lưu tạm tại: {home_alt}")
            print(f"→ Hãy copy thủ công khi đã đóng ứng dụng đang giữ file:")
            print(f"  cp '{home_alt}' '{p}'")
            return str(home_alt)

class ReportTool:
    def __init__(self, output: ToolDataOutputAttack):
        self.output = output
    def generate_excel_report(self, filename="security_report.xlsx") -> str:
        wb = Workbook()
        # Sheet 1: Tổng quan
        ws_summary = wb.active
        ws_summary.title = "Tổng quan"
        enriched = []  # (Finding, likelihood, impact, risk_score, risk_level)
        for f in self.output.findings:
            lkh, imp = get_likelihood_impact(f.vuln_type, f.owasp_group)
            risk_score = round((lkh + imp) / 2, 2)
            risk_level = owasp_level_from_score(risk_score)
            enriched.append((f, lkh, imp, risk_score, risk_level))
        risk_count = {"High": 0, "Medium": 0, "Low": 0}
        for _, _, _, _, lvl in enriched:
            risk_count[lvl] += 1
        avg_risk = round(sum(r for _, _, _, r, _ in enriched) / max(len(enriched), 1), 2)
        overall_security = max(0, round(100 - (avg_risk / 9.0) * 100))
        ws_summary.append(["Mục", "Giá trị"])
        ws_summary.append(["Tổng số lỗi", len(self.output.findings)])
        ws_summary.append(["Số lỗi High (OWASP)", risk_count["High"]])
        ws_summary.append(["Số lỗi Medium (OWASP)", risk_count["Medium"]])
        ws_summary.append(["Số lỗi Low (OWASP)", risk_count["Low"]])
        ws_summary.append(["Điểm OWASP Risk trung bình (0–9)", avg_risk])
        ws_summary.append(["Điểm bảo mật tổng thể (0–100)", f"{overall_security} / 100"])
        category_map = defaultdict(list)
        for f, *_ in enriched:
            category_map[f.owasp_group].append(f)
        max_group = max(category_map.items(), key=lambda x: len(x[1]))[0] if category_map else "N/A"
        ws_summary.append(["Nhóm OWASP nhiều lỗi nhất", max_group])
        # Sheet 2: Phân loại OWASP
        ws_cats = wb.create_sheet("Phân loại OWASP")
        ws_cats.append(["Nhóm OWASP", "Tổng lỗi", "High", "Medium", "Low", "Gợi ý fix"])
        for cat in sorted(category_map):
            highs = meds = lows = 0
            for f in category_map[cat]:
                lkh, imp = get_likelihood_impact(f.vuln_type, f.owasp_group)
                lvl = owasp_level_from_score((lkh + imp) / 2)
                if lvl == "High":
                    highs += 1
                elif lvl == "Medium":
                    meds += 1
                else:
                    lows += 1
            ws_cats.append([
                cat,
                len(category_map[cat]),
                highs, meds, lows,
                FIX_SUGGESTIONS.get(cat, "")
            ])
        # Sheet 3: Chi tiết lỗi
        ws_detail = wb.create_sheet("Chi tiết lỗi")
        headers = [
            "Nhóm", "Vuln Type",
            "Likelihood (0–9)", "Impact (0–9)", "Risk Score (0–9)", "Risk Level (OWASP)",
            "Severity (tool)",
            "URL", "Param", "Payload", "Bằng chứng",
            "Mô tả", "Giải pháp", "Thời gian"
        ]
        ws_detail.append(headers)
        for f, lkh, imp, risk_score, risk_level in enriched:
            sev_display = (f.severity or "").strip().capitalize()
            ws_detail.append([
                f.owasp_group,
                f.vuln_type,
                lkh, imp, risk_score, risk_level,
                sev_display,
                f.url,
                f.param or "",
                f.payload or "",
                f.evidence or "",      # <- thêm evidence vào đây
                f.description,
                f.solution,
                f.timestamp
            ])
        for sheet in [ws_summary, ws_cats, ws_detail]:
            for cell in sheet[1]:
                cell.font = Font(bold=True)
        # Lưu an toàn
        return _safe_save_workbook(wb, filename)