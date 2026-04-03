import base64
import re
import string
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import List, Tuple, Dict, Optional, Set
from urllib.parse import urlparse

import requests

# Cho phép import theo layout project của bạn
sys.path.append(str(Path(__file__).resolve().parent.parent))
from tool_data_input import ToolInput
from tool_data_output import ToolDataOutputAttack, Finding
from tools.nmap import NmapTool


# ======================= REGEX & HẰNG SỐ =======================
# base64 chuẩn
BASE64_REGEX = re.compile(
    r"(?:[A-Za-z0-9+/]{4}){3,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?"
)
# base64url (dùng - _ thay cho + /)
BASE64URL_REGEX = re.compile(
    r"(?:[A-Za-z0-9_\-]{4}){3,}(?:[A-Za-z0-9_\-]{2}==|[A-Za-z0-9_\-]{3}=)?"
)
# hex chuỗi dài (khả nghi API key/secret…)
HEX_REGEX = re.compile(r"\b[a-fA-F0-9]{32,}\b")


ALLOWED_OK = {200, 204, 206, 301, 302, 307, 308}




# ======================= HELPERS =======================
def _final_headers_with_curl_or_requests(url: str, timeout: int = 8) -> tuple[int, str, dict]:
    """
    Trả về (status_code, location, headers_lowercase) của RESPONSE HIỆN TẠI (không follow redirect).
    Ưu tiên dùng curl; nếu thiếu curl → dùng requests.
    """
    # 1) thử curl -I
    try:
        proc = subprocess.run(
            ["curl", "-sI", "--max-redirs", "0", url, "-o", "-"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout + 2, text=True, encoding="utf-8", errors="replace"
        )
        raw = proc.stdout or ""
        status = 0
        location = ""
        hdrs: Dict[str, str] = {}
        for line in raw.splitlines():
            if line.startswith("HTTP/"):
                try:
                    status = int(line.split()[1])
                except Exception:
                    pass
            if ":" in line:
                k, v = line.split(":", 1)
                kk = k.strip().lower()
                vv = v.strip()
                hdrs[kk] = vv
                if kk == "location":
                    location = vv
        return status, location, hdrs
    except FileNotFoundError:
        pass  # không có curl
    except Exception:
        pass


    # 2) fallback requests
    try:
        r = requests.get(url, allow_redirects=False, timeout=timeout)
        loc = r.headers.get("Location", "") or r.headers.get("location", "")
        hdrs = {k.lower(): v for k, v in r.headers.items()}
        return r.status_code, loc, hdrs
    except Exception:
        return 0, "", {}




def _hosts_from_data(data: ToolInput) -> List[str]:
    """Lấy tập hostname từ alive_domains + domain gốc."""
    hosts = set()
    for u in (data.alive_domains or []):
        try:
            hosts.add(urlparse(u).hostname or "")
        except Exception:
            pass
    if data.domain:
        p = urlparse(data.domain)
        hosts.add((p.netloc or p.path or data.domain).strip("/"))
    return sorted(h for h in hosts if h)




def _preferred_base(domain: str, scheme_map: Optional[Dict[str, str]]) -> str:
    p = urlparse(domain)
    host = (p.netloc or p.path or domain).strip("/")
    scheme = (scheme_map or {}).get(host, p.scheme or "https")
    return f"{scheme}://{host}"




def _dedupe(findings: List[Finding]) -> List[Finding]:
    """Khử trùng lặp theo (url, vuln_type, description)."""
    seen: Set[Tuple[str, str, str]] = set()
    out: List[Finding] = []
    for f in findings:
        key = (f.url, (f.vuln_type or "").lower(), (f.description or "").strip().lower())
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out




def is_mostly_ascii_printable(s: str) -> bool:
    return all(c in string.printable for c in s) and not any(ord(c) > 127 for c in s)




def safe_base64_decode_once(s: str) -> str:
    # thử base64 chuẩn
    try:
        decoded = base64.b64decode(s, validate=False).decode("utf-8", errors="ignore").strip()
        if len(decoded) > 10 and decoded.isprintable() and decoded.count(" ") >= 2 and is_mostly_ascii_printable(decoded):
            return decoded
    except Exception:
        pass
    # thử base64url
    try:
        s2 = s.replace('-', '+').replace('_', '/')
        pad = (-len(s2)) % 4
        if pad:
            s2 += "=" * pad
        decoded = base64.b64decode(s2, validate=False).decode("utf-8", errors="ignore").strip()
        if len(decoded) > 10 and decoded.isprintable() and decoded.count(" ") >= 2 and is_mostly_ascii_printable(decoded):
            return decoded
    except Exception:
        pass
    return ""




# ======================= CHECKS =======================
def check_http_to_https_redirect(data: ToolInput) -> List[Finding]:
    """Kiểm tra http://host/ có redirect sang https:// đúng chuẩn không."""
    findings: List[Finding] = []
    for host in _hosts_from_data(data):
        http_url = f"http://{host}/"
        status, loc, _ = _final_headers_with_curl_or_requests(http_url, timeout=8)
        good = status in (301, 302, 307, 308) and loc.lower().startswith("https://")
        if not good:
            findings.append(Finding(
                url=http_url,
                vuln_type="missing-https-redirect",
                severity="low",
                owasp_group="A02",
                tool="curl/requests",
                description="Endpoint không redirect HTTP→HTTPS đúng chuẩn",
                evidence=f"Status={status or '(n/a)'}; Location={(loc or '(none)')}",
                solution="Cấu hình 301/302/307/308 từ HTTP sang HTTPS."
            ))
    return findings




def check_hsts_header(data: ToolInput) -> List[Finding]:
    """Thiếu HSTS trên endpoint HTTPS."""
    findings: List[Finding] = []
    bases = set()
    for u in (data.alive_domains or []):
        p = urlparse(u)
        if p.scheme and p.netloc:
            bases.add(f"{p.scheme}://{p.netloc}")
    if not bases and data.domain:
        bases.add(_preferred_base(data.domain, data.scheme_map))


    for base in sorted(bases):
        if not base.lower().startswith("https://"):
            continue
        try:
            _, _, hdrs = _final_headers_with_curl_or_requests(base, timeout=10)
            if "strict-transport-security" not in hdrs:
                findings.append(Finding(
                    url=base,
                    vuln_type="hsts-missing",
                    severity="medium",
                    owasp_group="A02",
                    tool="curl/requests",
                    description="Thiếu HSTS (Strict-Transport-Security) trên endpoint HTTPS",
                    evidence="Không có Strict-Transport-Security trong headers.",
                    solution="Thêm: Strict-Transport-Security: max-age=15552000; includeSubDomains; preload"
                ))
        except Exception as e:
            findings.append(Finding(
                url=base,
                vuln_type="hsts-check-error",
                severity="info",
                owasp_group="A02",
                tool="curl/requests",
                description="Lỗi khi kiểm tra HSTS",
                evidence=str(e),
                solution="Kiểm tra cấu hình reverse proxy/web server."
            ))
    return findings




def check_cookie_flags(data: ToolInput) -> List[Finding]:
    """Kiểm tra Secure/HttpOnly/SameSite cho Set-Cookie."""
    findings: List[Finding] = []
    bases = set()
    for u in (data.alive_domains or []):
        p = urlparse(u)
        if p.scheme and p.netloc:
            bases.add(f"{p.scheme}://{p.netloc}")
    if not bases and data.domain:
        bases.add(_preferred_base(data.domain, data.scheme_map))


    for base in sorted(bases):
        try:
            status, _, hdrs = _final_headers_with_curl_or_requests(base, timeout=10)
            # dựng list "key: value" để reuse logic cũ (không bắt buộc)
            set_cookie_lines = []
            for k, v in hdrs.items():
                if k == "set-cookie":
                    # có thể có nhiều set-cookie; tách theo comma không an toàn, nên giữ nguyên
                    set_cookie_lines.append(f"set-cookie: {v}")


            for line in set_cookie_lines:
                cookie_val = line.split(":", 1)[1].strip() if ":" in line else ""
                low = cookie_val.lower()
                issues = []
                is_https = base.lower().startswith("https://")
                has_secure = "secure" in low
                has_httponly = "httponly" in low
                has_samesite = "samesite" in low
                samesite_none = "samesite=none" in low


                if is_https and not has_secure:
                    issues.append("thiếu Secure")
                if not has_httponly:
                    issues.append("thiếu HttpOnly")
                if not has_samesite:
                    issues.append("thiếu SameSite")
                if samesite_none and not has_secure:
                    issues.append("SameSite=None nhưng thiếu Secure")


                if issues:
                    findings.append(Finding(
                        url=base,
                        vuln_type="weak-cookie-flags",
                        severity="medium",
                        owasp_group="A02",
                        tool="curl/requests",
                        description="Cookie không đặt đầy đủ flag bảo mật",
                        evidence=f"{cookie_val} | thiếu: {', '.join(issues)}",
                        solution="Thêm Secure, HttpOnly, và SameSite (nếu dùng None thì phải kèm Secure)."
                    ))
        except Exception as e:
            findings.append(Finding(
                url=base,
                vuln_type="cookie-check-error",
                severity="info",
                owasp_group="A02",
                tool="curl/requests",
                description="Lỗi khi kiểm tra cookie",
                evidence=str(e),
                solution="Đảm bảo endpoint trả về Set-Cookie hợp lệ."
            ))
    return findings




def check_sensitive_base64(data: ToolInput) -> List[Finding]:
    """
    Quét nội dung endpoint (tối đa ~150KB, chỉ text/json/xml/js) tìm base64/base64url/hex khả nghi.
    """
    findings: List[Finding] = []
    endpoints = (data.alive_endpoints or [])[:100]  # tránh quá nhiều
    for url in endpoints:
        try:
            r = requests.get(url, timeout=6, allow_redirects=True, stream=True)
            ctype = (r.headers.get("Content-Type") or "").lower()
            if not any(t in ctype for t in ("text/", "json", "xml", "javascript")):
                continue


            # đọc tối đa ~150KB
            buf, total = [], 0
            for chunk in r.iter_content(chunk_size=16384):
                try:
                    s = chunk.decode("utf-8", errors="ignore")
                except Exception:
                    s = ""
                buf.append(s)
                total += len(s)
                if total > 150_000:
                    break
            content = "".join(buf)


            base64_hits = BASE64_REGEX.findall(content) + BASE64URL_REGEX.findall(content)
            hex_hits = HEX_REGEX.findall(content)


            decoded_meaningful = []
            for b64 in base64_hits:
                d = safe_base64_decode_once(b64)
                if d:
                    decoded_meaningful.append(d)


            if decoded_meaningful or len(hex_hits) >= 2:
                findings.append(Finding(
                    url=url,
                    vuln_type="leaky-encoded-content",
                    severity="medium",
                    owasp_group="A02",
                    tool="requests",
                    description="Phát hiện nội dung khả nghi dạng base64/hex",
                    evidence=f"{len(decoded_meaningful)} base64 có nghĩa; {len(hex_hits)} chuỗi hex (>=32).",
                    solution="Không nhúng API key/mật khẩu/PII vào phản hồi; xử lý server-side, mã hóa/băm phù hợp."
                ))
        except Exception as e:
            findings.append(Finding(
                url=url,
                vuln_type="content-scan-error",
                severity="info",
                owasp_group="A02",
                tool="requests",
                description="Lỗi khi kiểm tra nội dung",
                evidence=str(e),
                solution="Đảm bảo endpoint ổn định và không chặn request."
            ))
    return findings




def check_tls_cert_nmap(data: ToolInput) -> List[Finding]:
    """Dùng kết quả Nmap (port_script_output) để phát hiện A02 TLS (issuer, expiry, ciphers…)."""
    tool = NmapTool()
    if data.port_script_output:
        return tool.parse_a02_crypto_findings(data.port_script_output)
    return []




# ======================= ENTRY =======================
def run(data: ToolInput) -> ToolDataOutputAttack:
    """
    Chạy toàn bộ kiểm tra A02 và trả về ToolDataOutputAttack(findings=[...]).
    """
    output = ToolDataOutputAttack()
    checkers = [
        check_http_to_https_redirect,
        check_hsts_header,
        check_cookie_flags,
        # check_sensitive_base64,
        check_tls_cert_nmap
    ]
    for checker in checkers:
        output.findings.extend(checker(data))
    output.findings = _dedupe(output.findings)
    return output