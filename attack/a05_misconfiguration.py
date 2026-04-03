import sys
import subprocess
from pathlib import Path
from typing import List, Tuple, Dict, Optional, Set
from urllib.parse import urlparse, urlsplit, urlunsplit
from datetime import datetime


import requests


sys.path.append(str(Path(__file__).resolve().parent.parent))
from tool_data_input import ToolInput
from tool_data_output import ToolDataOutputAttack, Finding


# ======================= HẰNG SỐ =======================
ALLOWED_OK = {200, 204, 206, 301, 302, 307, 308}


# Header nên có (đặt severity "low" để tránh FP)
SEC_HEADERS = [
    ("x-frame-options",           "Ngăn clickjacking (cấm nhúng iframe).",
                                  "Thêm: X-Frame-Options: DENY hoặc SAMEORIGIN."),
    ("content-security-policy",   "Kiểm soát nguồn nội dung (script/style/img...).",
                                  "Thêm header Content-Security-Policy phù hợp."),
    ("x-content-type-options",    "Ngăn MIME sniffing.",
                                  "Thêm: X-Content-Type-Options: nosniff."),
    # X-XSS-Protection đã lỗi thời nhưng vẫn kiểm ở mức thấp
    ("x-xss-protection",          "Bộ lọc XSS cho trình duyệt cũ.",
                                  "Thêm: X-XSS-Protection: 1; mode=block."),
    ("referrer-policy",           "Kiểm soát thông tin referrer.",
                                  "Thêm header Referrer-Policy phù hợp."),
    ("permissions-policy",        "Giới hạn quyền API trình duyệt.",
                                  "Thêm header Permissions-Policy phù hợp."),
    ("cache-control",             "Kiểm soát cache (tránh lộ dữ liệu).",
                                  "Thêm: Cache-Control: no-store, no-cache, must-revalidate."),
    ("pragma",                    "Tương thích HTTP/1.0 cho cache.",
                                  "Thêm: Pragma: no-cache."),
    ("cross-origin-resource-policy",
                                  "Giới hạn tài nguyên cross-origin.",
                                  "Thêm: Cross-Origin-Resource-Policy: same-origin."),
    ("cross-origin-embedder-policy",
                                  "Ngăn embed nội dung ngoài ý muốn.",
                                  "Thêm: Cross-Origin-Embedder-Policy: require-corp."),
    ("cross-origin-opener-policy",
                                  "Giảm tấn công cross-window.",
                                  "Thêm: Cross-Origin-Opener-Policy: same-origin."),
    # Expect-CT đã deprecated, bỏ qua để tránh noise
]


# ======================= HELPERS =======================
def _base_of(url: str) -> str:
    u = urlsplit(url)
    if not u.scheme or not u.netloc:
        return url
    return urlunsplit((u.scheme, u.netloc, "", "", ""))


def _preferred_base(domain: str, scheme_map: Optional[Dict[str, str]]) -> str:
    parsed = urlparse(domain)
    host = (parsed.netloc or parsed.path or domain).strip("/")
    scheme = (scheme_map or {}).get(host, parsed.scheme or "https")
    return f"{scheme}://{host}"


def _curl_get_headers(url: str, timeout: int = 12, extra_headers: Optional[List[str]] = None) -> str:
    """
    Lấy header cuối cùng sau redirect bằng curl -L -D -.
    Nếu không có curl → raise FileNotFoundError để caller fallback.
    """
    cmd = ["curl", "-sL", "--max-time", str(timeout), "-D", "-", "-o", "/dev/null",
           "-H", "Accept: text/html"]
    for h in (extra_headers or []):
        cmd += ["-H", h]
    cmd.append(url)
    proc = subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout + 2, text=True, encoding="utf-8", errors="replace"
    )
    return proc.stdout or ""


def _parse_last_header_block(header_text: str) -> Dict[str, str]:
    if not header_text:
        return {}
    # tách theo block response; lấy block cuối (sau -L)
    blocks = [b.strip("\r") for b in header_text.split("\n\n") if b.strip()]
    last = blocks[-1] if blocks else ""
    headers = {}
    for line in last.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return headers


def _requests_follow_headers(url: str, timeout: int = 12, extra_headers: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Fallback khi không có curl: dùng requests (tự follow redirect) trả về header cuối."""
    r = requests.get(url, timeout=timeout, allow_redirects=True, headers=extra_headers or {})
    # requests Headers là case-insensitive; convert về lower
    return {k.lower(): v for k, v in r.headers.items()}


def _get_final_headers(url: str, timeout: int = 12, origin: Optional[str] = None) -> Tuple[str, Dict[str, str]]:
    """
    Lấy (final_url, headers) với ưu tiên curl; nếu fail → requests.
    Cho phép gắn Origin tuỳ chọn để kiểm CORS.
    """
    extra = [f"Origin: {origin}"] if origin else None
    try:
        raw = _curl_get_headers(url, timeout=timeout, extra_headers=extra)
        hdrs = _parse_last_header_block(raw)
        return url, hdrs
    except FileNotFoundError:
        # curl không có → dùng requests
        hdrs = _requests_follow_headers(url, timeout=timeout, extra_headers=({"Origin": origin} if origin else None))
        return url, hdrs


def _flip_scheme(u: str) -> str:
    return u.replace("https://", "http://") if u.startswith("https://") else u.replace("http://", "https://")


def _dedupe(findings: List[Finding]) -> List[Finding]:
    seen: Set[Tuple[str, str, str]] = set()
    out: List[Finding] = []
    for f in findings:
        key = (f.url, (f.vuln_type or "").lower(), (f.description or "").strip().lower())
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


# ======================= CHECKS =======================
def _check_security_headers(target_url: str) -> List[Finding]:
    findings: List[Finding] = []
    now = datetime.now().isoformat()


    # thử https/http
    for attempt in range(2):
        final_url, headers = _get_final_headers(target_url, timeout=12)
        if not headers and attempt == 0:
            target_url = _flip_scheme(target_url)
            continue


        present = set(headers.keys())


        # Missing headers (severity thấp)
        for name, desc, solution in SEC_HEADERS:
            if name not in present:
                findings.append(Finding(
                    url=final_url, vuln_type="missing-security-header", severity="low",
                    owasp_group="A05", tool="curl/requests",
                    description=f"Thiếu header bảo mật: {name} – {desc}",
                    evidence=f"Header '{name}' không có trong phản hồi cuối.",
                    solution=solution, timestamp=now
                ))


        # HSTS: chỉ meaningful nếu endpoint là HTTPS
        if final_url.startswith("https://") and "strict-transport-security" not in present:
            findings.append(Finding(
                url=final_url, vuln_type="missing-security-header", severity="low",
                owasp_group="A05", tool="curl/requests",
                description="Thiếu HSTS (Strict-Transport-Security) trên endpoint HTTPS",
                evidence="Không có Strict-Transport-Security trong headers.",
                solution="Thêm: Strict-Transport-Security: max-age=15552000; includeSubDomains; preload",
                timestamp=now
            ))


        # Lộ thông tin phần mềm
        server = headers.get("server")
        if server:
            findings.append(Finding(
                url=final_url, vuln_type="misconfiguration", severity="low",
                owasp_group="A05", tool="curl/requests",
                description="Header Server để lộ thông tin phần mềm",
                evidence=f"Server: {server}",
                solution="Ẩn hoặc làm mờ Server header trong cấu hình reverse proxy/web server.",
                timestamp=now
            ))
        xpb = headers.get("x-powered-by")
        if xpb:
            findings.append(Finding(
                url=final_url, vuln_type="misconfiguration", severity="low",
                owasp_group="A05", tool="curl/requests",
                description="Lộ công nghệ qua X-Powered-By",
                evidence=f"X-Powered-By: {xpb}",
                solution="Loại bỏ X-Powered-By hoặc cấu hình ẩn.",
                timestamp=now
            ))


        break  # đã có headers hoặc đã thử 2 lần
    return findings


def _check_cors(target_url: str) -> List[Finding]:
    """
    Hai ca quan trọng:
    1) ACAO='*' + ACAC='true'  -> nguy hiểm (không được phép)
    2) Echo origin bất kỳ + ACAC='true' -> nguy hiểm (cho credentials với mọi origin)
    """
    findings: List[Finding] = []
    now = datetime.now().isoformat()


    # Lấy headers bình thường
    _, h_base = _get_final_headers(target_url, timeout=12)


    # Gửi với Origin giả
    fake_origin = "https://attacker.example"
    _, h_with_origin = _get_final_headers(target_url, timeout=12, origin=fake_origin)


    def low(s: Optional[str]) -> str:
        return (s or "").strip().lower()


    acao_base = low(h_base.get("access-control-allow-origin"))
    acac_base = low(h_base.get("access-control-allow-credentials"))
    acao = low(h_with_origin.get("access-control-allow-origin"))
    acac = low(h_with_origin.get("access-control-allow-credentials"))


    # Trường hợp 1: '*'+credentials
    if acao == "*" and acac == "true":
        findings.append(Finding(
            url=target_url, vuln_type="misconfiguration", severity="high",
            owasp_group="A05", tool="curl/requests",
            description="CORS nguy hiểm: ACAO='*' cùng ACAC=true",
            evidence=f"ACAO={acao}; ACAC={acac} (với Origin={fake_origin})",
            solution="Không dùng '*' khi bật credentials; đặt ACAO về origin cụ thể hoặc tắt ACAC.",
            timestamp=now
        ))


    # Trường hợp 2: echo origin bất kỳ + credentials
    if acao == fake_origin and acac == "true":
        findings.append(Finding(
            url=target_url, vuln_type="misconfiguration", severity="high",
            owasp_group="A05", tool="curl/requests",
            description="CORS nguy hiểm: Echo bất kỳ Origin + cho phép credentials",
            evidence=f"ACAO phản hồi = {fake_origin}; ACAC={acac}",
            solution="Chỉ whitelists origin tin cậy hoặc tắt ACAC; không echo tuỳ ý.",
            timestamp=now
        ))


    return findings


# ======================= ENTRY =======================
def run(data: ToolInput) -> ToolDataOutputAttack:
    print(" [A05] Security Misconfiguration – header/CORS checks")
    out = ToolDataOutputAttack()


    targets: List[str] = []
    if data.alive_domains:
        # lấy base (scheme://host) của từng alive domain
        bases = {_base_of(u) for u in data.alive_domains if u}
        targets.extend(sorted(bases))
    else:
        # fallback: dùng domain chính
        targets.append(_preferred_base(data.domain, data.scheme_map))


    all_findings: List[Finding] = []
    for t in targets:
        # Header & HSTS
        all_findings.extend(_check_security_headers(t))
        # CORS
        all_findings.extend(_check_cors(t))


    out.findings = _dedupe(all_findings)
    return out


# ======================= TEST =======================
if __name__ == "__main__":
    dummy = ToolInput(
        domain="demo.testfire.net",
        alive_domains=["https://demo.testfire.net"],  # nếu rỗng, sẽ fallback domain
        scheme_map={"demo.testfire.net": "http"}      # thử override scheme
    )
    res = run(dummy)
    print(f"\n[✓] Tổng cộng {len(res.findings)} findings.")
    for i, f in enumerate(res.findings, 1):
        print(f"\n#{i} [{f.owasp_group}] {f.vuln_type} - {f.url}")
        print(f"  • Severity : {f.severity}")
        print(f"  • Tool     : {f.tool}")
        print(f"  • Desc     : {f.description}")
        print(f"  • Evidence : {f.evidence}")
        print(f"  • Fix      : {f.solution}")
        print(f"  • Time     : {f.timestamp}")