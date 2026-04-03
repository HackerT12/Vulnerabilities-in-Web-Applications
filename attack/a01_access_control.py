import sys
import hashlib
import requests
from pathlib import Path
from typing import List, Tuple
from urllib.parse import urljoin, urlparse
from datetime import datetime

sys.path.append(str(Path(__file__).resolve().parent.parent))

from tool_data_input import ToolInput
from tool_data_output import ToolDataOutputAttack, Finding
from tools.ffuf_tool import (
    FfufPathTool,
    filter_ffuf_strict,
    parse_ffuf_output,
    filter_ffuf_results,       # dùng fallback chống soft-404
)

# ===== Helpers =====
ALLOWED_OK = {200, 204, 206, 301, 302, 307, 308}
SENSITIVE_EXTS = (
    ".bak", ".old", ".backup", ".swp", ".sql", ".zip", ".tar.gz", ".gz", ".7z",
    ".db", ".sqlite", ".dump", ".env", ".ini", ".log", ".conf", ".config", ".htaccess.bak"
)
ADMIN_BODY_KEYWORDS = (
    "login", "sign in", "signin", "đăng nhập", "password", "username",
    "admin", "dashboard", "control panel", "moderator", "cpanel"
)

def get_wordlist_path(filename: str) -> str:
    return str(Path(__file__).resolve().parent.parent / "wordlists" / filename)

def _normalize_domain_and_scheme(domain: str, scheme_map: dict) -> Tuple[str, str, str]:
    parsed = urlparse(domain)
    host = (parsed.netloc or parsed.path or domain).strip("/")
    scheme = scheme_map.get(host, parsed.scheme or "https")
    base_url = f"{scheme}://{host}/"
    return host, scheme, base_url

def _is_probably_html(resp: requests.Response) -> bool:
    ctype = (resp.headers.get("Content-Type") or "").lower()
    return ("text/html" in ctype) or ("application/xhtml" in ctype) or (ctype == "")

def _parse_robots(text: str) -> List[str]:
    paths = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("disallow:"):
            p = line.split(":", 1)[1].strip()
            if p and p != "/":
                paths.append(p)
    return paths[:10]

def _looks_sensitive(url: str) -> bool:
    u = url.lower()
    return any(u.endswith(ext) for ext in SENSITIVE_EXTS) or "/.git" in u or "/.svn" in u

def _body_hash(text: str) -> str:
    return hashlib.md5((text or "").encode("utf-8", errors="ignore")).hexdigest()

def _fetch_hash(url: str, timeout=6) -> Tuple[int, str, str]:
    """Return (status_code, content_type, body_hash_or_empty)."""
    try:
        r = requests.get(url, timeout=timeout, allow_redirects=True)
        return r.status_code, (r.headers.get("Content-Type") or "").lower(), _body_hash(r.text)
    except Exception:
        return 0, "", ""

def _looks_like_admin_page(text: str) -> bool:
    lt = (text or "").lower()
    return any(k in lt for k in ADMIN_BODY_KEYWORDS)

# ===== Main =====
def run(data: ToolInput) -> ToolDataOutputAttack:
    output = ToolDataOutputAttack()
    host, scheme, base_url = _normalize_domain_and_scheme(data.domain, data.scheme_map or {})

    # Precompute homepage hash (dùng cho chống soft-404 admin)
    home_sc, home_ct, home_hash = _fetch_hash(base_url.rstrip("/"), timeout=5)

    # ---------------- 1) Admin paths → admin-panel-exposed ----------------
    ffuf_admin = FfufPathTool().run(
        wordlist=get_wordlist_path("admin.txt"),
        data=data,
        base_path="/"
    )
    # lưu tín hiệu 401/403 & tên nhạy cảm (A05/low)
    blocked_signals = []
    for r in (ffuf_admin or []):
        if r.get("status") in (401, 403) and _looks_sensitive(r.get("url", "")):
            blocked_signals.append(r)

    filtered_admin = []
    if ffuf_admin:
        # strict filter bình thường
        filtered_admin = filter_ffuf_strict(ffuf_admin, domain=host, scheme=scheme)
        filtered_admin = [r for r in filtered_admin if r.get("status") in ALLOWED_OK]

        # Fallback chống soft-404: nếu strict cắt sạch, dùng deep filter theo baseline
        if not filtered_admin:
            rescue = filter_ffuf_results(ffuf_admin, base_url=f"{scheme}://{host}")
            # vẫn chỉ giữ status hợp lệ để parse
            filtered_admin = [r for r in rescue if r.get("status") in ALLOWED_OK]

        if filtered_admin:
            findings = parse_ffuf_output(
                filtered_admin,
                vuln_type="admin-panel-exposed",
                owasp_group="A01"
            )
            cleaned = []
            for f in findings:
                try:
                    r = requests.get(f.url, timeout=6, allow_redirects=True)
                    # chống soft-404: nội dung khác homepage & là html & có từ khoá admin/login
                    if r.status_code in (200, 204) and _is_probably_html(r):
                        if _body_hash(r.text) != home_hash and len(r.text) > 256 and _looks_like_admin_page(r.text):
                            cleaned.append(f)
                    elif r.status_code in (301, 302, 307, 308):
                        cleaned.append(f)  # redirect vẫn hữu ích để lần theo
                except Exception:
                    # nếu lỗi mạng, vẫn giữ để người dùng xem lại
                    cleaned.append(f)
            output.findings.extend(cleaned)

    # ---------------- 2) Backup/config files → backup ----------------
    ffuf_files = FfufPathTool().run(
        wordlist=get_wordlist_path("backup_files_only.txt"),
        data=data,
        base_path="/"
    )
    if ffuf_files:
        filtered_files = filter_ffuf_strict(ffuf_files, domain=host, scheme=scheme)
        if not filtered_files:
            rescue = filter_ffuf_results(ffuf_files, base_url=f"{scheme}://{host}")
            filtered_files = rescue  # để kiểm tra content-type phía dưới

        # vẫn ưu tiên status hợp lệ khi parse
        filtered_files_ok = [r for r in filtered_files if r.get("status") in ALLOWED_OK]
        if filtered_files_ok:
            findings = parse_ffuf_output(
                filtered_files_ok,
                vuln_type="backup",
                owasp_group="A01"
            )
            # Ưu tiên file “đúng chất” backup
            prioritized = []
            for f in findings:
                try:
                    r = requests.get(f.url, timeout=6, allow_redirects=False, stream=True)
                    ctype = (r.headers.get("Content-Type") or "").lower()
                    if any(x in ctype for x in ["text/plain", "application/sql", "zip", "gzip", "xml", "json"]):
                        prioritized.append(f)
                    else:
                        if r.status_code in (200, 206) and int(r.headers.get("Content-Length") or "0") > 512:
                            prioritized.append(f)
                except Exception:
                    prioritized.append(f)
            output.findings.extend(prioritized)
        robot_files = FfufPathTool().run(
            wordlist=get_wordlist_path("robot_sitemap_only.txt"),
            data=data,
            base_path="/"
        )
        if robot_files:
            filtered_files = filter_ffuf_strict(robot_files, domain=host, scheme=scheme)
            if not filtered_files:
                rescue = filter_ffuf_results(robot_files, base_url=f"{scheme}://{host}")
                filtered_files = rescue  # để kiểm tra content-type phía dưới

            # vẫn ưu tiên status hợp lệ khi parse
            filtered_files_ok = [r for r in filtered_files if r.get("status") in ALLOWED_OK]
            if filtered_files_ok:
                findings = parse_ffuf_output(
                    filtered_files_ok,
                    vuln_type="information-disclosure",
                    owasp_group="A01"
                )
                # Ưu tiên robots/sitemap “đúng chất”
                prioritized = []
                for f in findings:
                    try:
                        r = requests.get(f.url, timeout=6, allow_redirects=False, stream=True)
                        ctype = (r.headers.get("Content-Type") or "").lower()
                        # robots.txt thường text/plain; sitemap thường xml/gzip
                        if any(x in ctype for x in [
                            "text/plain",
                            "application/xml", "text/xml", "application/sitemap+xml",
                            "application/gzip", "application/x-gzip", "gzip",
                            "xml", "json"
                        ]):
                            prioritized.append(f)
                        else:
                            # nếu không khớp content-type nhưng nội dung đủ lớn và trả về OK/partial
                            if r.status_code in (200, 206) and int(r.headers.get("Content-Length") or "0") > 512:
                                prioritized.append(f)
                    except Exception:
                        # nếu lỗi network vẫn giữ lại để xem xét thủ công
                        prioritized.append(f)
                output.findings.extend(prioritized)
        ffuf_admin = FfufPathTool().run(
            wordlist=get_wordlist_path("directory.txt"),
            data=data,
            base_path="/"
        )
        output.ffuf_raw_results = ffuf_admin
        if ffuf_admin:
            filtered_admin = filter_ffuf_strict(ffuf_admin, domain=data.domain, scheme=scheme)
            if not filtered_admin:
                rescue = filter_ffuf_results(ffuf_admin, base_url=f"{scheme}://{data.domain}")
                filtered_admin = rescue  # fallback để kiểm tra content-type/nội dung
            # chỉ parse các status hợp lệ
            filtered_admin_ok = [r for r in filtered_admin if r.get("status") in ALLOWED_OK]
            if filtered_admin_ok:
                findings = parse_ffuf_output(
                    filtered_admin_ok,
                    vuln_type="directory-listing",
                    owasp_group="A05"
                )
                # Ưu tiên endpoint đúng chất "directory index"
                prioritized = []
                for f in findings:
                    try:
                        r = requests.get(f.url, timeout=6, allow_redirects=False)
                        ctype = (r.headers.get("Content-Type") or "").lower()
                        is_probable = False
                        # directory listing thường là text/html (Apache/NGINX autoindex) hoặc đôi khi text/plain
                        if "text/html" in ctype or "text/plain" in ctype:
                            sample = r.text[:8192].lower()
                            markers = (
                                "index of /",                 # Apache autoindex
                                "directory listing for",      # Python/others
                                "parent directory",           # liên kết lên thư mục cha
                                "last modified", "size", "description"  # cột mặc định
                            )
                            if any(m in sample for m in markers):
                                is_probable = True
                        # fallback: nội dung đủ lớn và trả về OK/Partial
                        if not is_probable and r.status_code in (200, 206) and int(r.headers.get("Content-Length") or "0") > 1024:
                            is_probable = True
                        if is_probable:
                            prioritized.append(f)
                    except Exception:
                        # lỗi mạng thì vẫn giữ lại để xem xét thủ công
                        prioritized.append(f)
                if prioritized:
                    output.findings.extend(prioritized)
    # ---------------- 2b) Tín hiệu blocked (401/403 + tên nhạy cảm) → A05/low ----------------
    for r in blocked_signals:
        url = r.get("url", "")
        status = r.get("status")
        output.findings.append(Finding(
            url=url,
            vuln_type="misconfiguration",
            severity="low",
            owasp_group="A05",
            tool="ffuf",
            param=r.get("input", "") or "",
            payload="",
            description=f"Tên file/đường dẫn nhạy cảm tồn tại nhưng bị chặn truy cập (HTTP {status}).",
            evidence=f"URL: {url} | Status: {status} | Length: {r.get('length', '?')}",
            solution="Đổi tên/xóa hoặc di chuyển ra ngoài webroot; tránh lưu file backup trong webroot; siết rule deny.",
            timestamp=r.get("time", "") or datetime.now().isoformat()
        ))

    return output