# tools/nmap.py
import sys
import re
import subprocess
from pathlib import Path
from typing import List, Dict, Tuple, Optional
from datetime import datetime as dt, timezone
from collections import defaultdict
import json
import os
import platform
import shutil

# Cho phép import module trong project
sys.path.append(str(Path(__file__).resolve().parent.parent))

from tools.base_tool import BaseTool
from tool_data_input import ToolInput
from tool_data_output import ToolDataOutputScan, Finding


# ===== Helpers =====

_PORT_LINE = re.compile(r"^(\d+)/tcp\s+open\s+(\S+)", re.IGNORECASE)


def _url_from(ip: str, port: int, service: Optional[str]) -> str:
    """
    Suy luận scheme từ port/service và sinh URL hiển thị.
    - https nếu port=443/8443 hoặc service chứa https/ssl/tls
    - Ẩn :port với cổng chuẩn (80, 443, 8443)
    """
    svc = (service or "").lower()
    is_https = (port == 443) or (port == 8443) or ("https" in svc) or ("ssl/" in svc) or ("tls" in svc)
    scheme = "https" if is_https else "http"
    if (is_https and port in (443, 8443)) or (not is_https and port == 80):
        return f"{scheme}://{ip}"
    return f"{scheme}://{ip}:{port}"


def _split_bar_line(raw: str) -> Tuple[int, str]:
    """
    Phân tích 1 dòng Nmap script bắt đầu bằng '| ...'.
    Trả về (indent_spaces_after_bar, content_sans_prefix).
    Ví dụ: "|   TLSv1.0:" -> (3, "TLSv1.0:")
    """
    if not raw.lstrip().startswith("|"):
        return (0, raw)
    try:
        after = raw.split("|", 1)[1]
    except Exception:
        return (0, raw)
    spaces = len(after) - len(after.lstrip(" "))
    return (spaces, after.lstrip(" ").rstrip())


def _collect_script_block(lines: List[str], anchor: str) -> List[str]:
    """
    Gom block script (vd: ssl-enum-ciphers) từ danh sách 'raw' lines có cả dấu '|'.
    Thuật toán:
      - Tìm dòng có nội dung bắt đầu bằng '<anchor>:' ở cùng mức indent (sau '|')
      - Sau khi bắt đầu, thu thập các dòng tiếp theo miễn còn là dòng '|' và có indent >= indent_anchor
        (dòng khác script cùng mức ':' sẽ dừng)
    Kết quả trả về là danh sách 'content đã bỏ tiền tố | và khoảng trắng'.
    """
    out: List[str] = []
    started = False
    anchor_l = anchor.lower().rstrip(":")
    indent_anchor = None

    for raw in lines:
        if not raw.strip().startswith("|"):
            if started:
                break
            continue

        indent, content = _split_bar_line(raw)
        low = content.lower()

        if not started:
            if low.startswith(anchor_l + ":"):
                started = True
                indent_anchor = indent
                out.append(content)
            continue

        if indent < (indent_anchor or 0):
            break
        if indent == indent_anchor and content.endswith(":") and not low.startswith(anchor_l + ":"):
            break

        out.append(content)

    return out


def _parse_kv_block(lines: List[str]) -> Dict[str, str]:
    kv: Dict[str, str] = {}
    for ln in lines:
        s = ln.strip()
        if ": " in s:
            k, v = s.split(": ", 1)
            kv[k.strip().lower()] = v.strip()
    return kv


def _try_parse_dt(s: str):
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%b %d %H:%M:%S %Y %Z"):
        try:
            return dt.strptime(s, fmt)
        except Exception:
            pass
    return None


def _resolve_nmap_cmd() -> List[str]:
    """
    Thứ tự ưu tiên:
      1) toolsbin/Nmap/nmap.exe
      2) toolsbin/nmap.exe
      3) toolsbin/nmap
      4) 'nmap' trong PATH
      5) (Windows) 'wsl nmap'
    """
    base = Path(__file__).resolve().parent.parent / "toolsbin"
    candidates = [
        base / "Nmap" / "nmap.exe",
        base / "nmap.exe",
        base / "nmap",
    ]
    for p in candidates:
        if p.exists():
            return [str(p)]

    which = shutil.which("nmap")
    if which:
        return [which]

    if platform.system().lower().startswith("win"):
        return ["wsl", "nmap"]

    return ["nmap"]


def _dedupe_findings(rows: List[Finding]) -> List[Finding]:
    """Khử trùng lặp theo (url, vuln_type, description)."""
    seen = set()
    out = []
    for f in rows:
        key = (f.url, (f.vuln_type or "").lower(), (f.description or "").strip().lower())
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


class NmapTool(BaseTool):
    def name(self) -> str:
        return "Nmap"

    def run(self, data: ToolInput, debug: bool = False) -> ToolDataOutputScan:
        print("[*] Running NmapTool...")

        output = ToolDataOutputScan()
        if not data.resolved_ips:
            print("[!] No IPs to scan.")
            return output

        open_ports: List[Tuple[str, int, str]] = []
        port_service_map: Dict[str, List[Tuple[int, str]]] = defaultdict(list)
        # Lưu 'raw' line của script (giữ dấu '|') để phân tích ngữ cảnh indent
        port_script_output: Dict[str, Dict[int, List[str]]] = defaultdict(lambda: defaultdict(list))

        nmap_argv = _resolve_nmap_cmd()
        if debug:
            print(f"[i] Using nmap binary: {' '.join(nmap_argv)}")

        for ip in data.resolved_ips:
            try:
                print(f"[>] Scanning {ip} with Nmap...")
                cmd = nmap_argv + [
                    "-Pn", "--top-ports", "200",
                    "--script=http-title,ssl-cert,http-headers,ssl-enum-ciphers,http-methods",
                    ip,
                ]
                result = subprocess.run(cmd, capture_output=True, text=True, check=True)

                if debug:
                    print("\n[>] RAW NMAP OUTPUT:")
                    print(result.stdout)

                current_port: Optional[int] = None

                for line in result.stdout.splitlines():
                    m = _PORT_LINE.match(line)
                    if m:
                        port = int(m.group(1))
                        service = m.group(2)
                        open_ports.append((ip, port, service))
                        port_service_map[ip].append((port, service))
                        current_port = port
                        continue

                    if current_port is not None and line.strip().startswith("|"):
                        port_script_output[ip][current_port].append(line.rstrip())

            except subprocess.CalledProcessError as e:
                print(f"[!] Nmap scan failed for {ip}: {e}")

        output.open_ports = open_ports
        output.port_service_map = dict(port_service_map)
        output.port_script_output = {ip: dict(ports) for ip, ports in port_script_output.items()}

        if not debug:
            print("\n[📦] port_script_output (counts):")
            print(json.dumps(
                {ip: {str(p): len(entries) for p, entries in ports.items()}
                 for ip, ports in output.port_script_output.items()},
                indent=2
            ))

        print(f"\n[✓] Found {len(open_ports)} open ports on {len(port_service_map)} IP(s).")
        return output

    # ===== Parsers =====

    def parse_a02_crypto_findings(self, port_script_output: dict) -> List[Finding]:
        findings: List[Finding] = []

        for ip, port_data in port_script_output.items():
            for port, raw_lines in port_data.items():
                # Gom block
                cert_block   = _collect_script_block(raw_lines, "ssl-cert")
                cipher_block = _collect_script_block(raw_lines, "ssl-enum-ciphers")

                cert_info = _parse_kv_block([_split_bar_line(x)[1] for x in cert_block])
                url = _url_from(ip, int(port), None)

                # Issuer (chỉ báo info)
                issuer = (cert_info.get("issuer") or "").strip()
                if issuer:
                    findings.append(Finding(
                        url=url, vuln_type="vulnerabilities", severity="low", owasp_group="A02", tool="nmap",
                        description=f"Thông tin CA: {issuer}",
                        evidence=f"Issuer: {issuer}",
                        solution="Đảm bảo auto-renew chứng chỉ ổn định.",
                        timestamp=dt.now().isoformat(),
                    ))

                # Hạn chứng chỉ
                not_after = cert_info.get("not valid after") or cert_info.get("notafter")
                if not_after:
                    ex = _try_parse_dt(not_after)
                    if ex and ex.replace(tzinfo=timezone.utc) < dt.now(timezone.utc):
                        findings.append(Finding(
                            url=url, vuln_type="weak-tls", severity="high", owasp_group="A02", tool="nmap",
                            description="Chứng chỉ TLS đã hết hạn",
                            evidence=f"Expired at: {not_after}",
                            solution="Gia hạn/cấp mới chứng chỉ và cấu hình auto-renew.",
                            timestamp=dt.now().isoformat(),
                        ))

                # Thuật toán chữ ký yếu
                sig_alg = (cert_info.get("signature algorithm") or "").lower()
                if any(w in sig_alg for w in ["md5", "sha1"]):
                    findings.append(Finding(
                        url=url, vuln_type="weak-tls", severity="medium", owasp_group="A02", tool="nmap",
                        description=f"Thuật toán chữ ký yếu: {sig_alg}",
                        evidence=f"Signature Algorithm: {sig_alg}",
                        solution="Dùng SHA-256 trở lên.",
                        timestamp=dt.now().isoformat(),
                    ))

                # ===== TLS versions & weak ciphers (đã gộp) =====
                cipher_lines = [_split_bar_line(x)[1] for x in cipher_block]
                blob = "\n".join(cipher_lines).lower()

                has_tls10 = bool(re.search(r"\b(?:tlsv?1[._]?0|tls10)\b", blob))
                has_tls11 = bool(re.search(r"\b(?:tlsv?1[._]?1|tls11)\b", blob))

                legacy_list = []
                if has_tls10: legacy_list.append("TLS 1.0")
                if has_tls11: legacy_list.append("TLS 1.1")

                if legacy_list:
                    legacy_ev = [ln.strip() for ln in cipher_lines
                                 if ln.lower().lstrip().startswith(("tlsv1.0", "tls1.0", "tlsv1.1", "tls1.1"))]
                    findings.append(Finding(
                        url=url, vuln_type="weak-tls", severity="high", owasp_group="A02", tool="nmap",
                        description=f"Hỗ trợ phiên bản TLS lỗi thời: {', '.join(legacy_list)}",
                        evidence="\n".join(dict.fromkeys(legacy_ev)) or "Phát hiện trong ssl-enum-ciphers",
                        solution="Tắt TLS 1.0/1.1; chỉ hỗ trợ TLS 1.2+.",
                        timestamp=dt.now().isoformat(),
                    ))

                weak_keywords = ("rc4", "null", "export", "3des", "md5", "des-cbc", "cbc")
                weak_lines = []
                for ln in cipher_lines:
                    if any(k in ln.lower() for k in weak_keywords):
                        weak_lines.append(ln.strip())
                weak_lines = list(dict.fromkeys(weak_lines))

                if weak_lines:
                    desc = "Cipher yếu trong cấu hình TLS"
                    if legacy_list:
                        desc += " (trên phiên bản TLS lỗi thời)"
                    findings.append(Finding(
                        url=url, vuln_type="weak-tls", severity="medium", owasp_group="A02", tool="nmap",
                        description=desc,
                        evidence="\n".join(weak_lines[:10]),
                        solution="Chỉ cho phép AEAD (AES-GCM, CHACHA20-POLY1305); loại CBC/RC4/EXPORT.",
                        timestamp=dt.now().isoformat(),
                    ))

        return findings

    def parse_a05_misconfig_findings(self, port_script_output: dict) -> List[Finding]:
        findings: List[Finding] = []

        expected_headers = {
            "x-content-type-options": "chống MIME-sniffing",
            "x-frame-options": "ngăn clickjacking",
            "x-xss-protection": "bảo vệ XSS (legacy)",
            "strict-transport-security": "buộc HTTPS (HSTS)",
            "content-security-policy": "kiểm soát nguồn nội dung",
            "referrer-policy": "kiểm soát referrer",
            "permissions-policy": "giới hạn quyền API trình duyệt",
        }

        for ip, port_data in port_script_output.items():
            for port, raw_lines in port_data.items():
                url = _url_from(ip, int(port), None)
                content_lines = [_split_bar_line(ln)[1] if ln.strip().startswith('|') else ln for ln in raw_lines]
                raw_text = "\n".join(content_lines).lower()
                is_https = url.startswith("https://")

                # Thiếu security headers
                for header, desc in expected_headers.items():
                    if header == "strict-transport-security" and not is_https:
                        continue
                    if header not in raw_text:
                        findings.append(Finding(
                            url=url, vuln_type="misconfiguration", severity="medium", owasp_group="A05", tool="nmap",
                            description=f"Thiếu header bảo mật: {header}",
                            evidence="Header không tồn tại trong phản hồi HTTP",
                            solution=f"Thêm header `{header}` để {desc}.",
                            timestamp=dt.now().isoformat(),
                        ))

                # Header Server & X-Powered-By
                for line in content_lines:
                    low = line.lower()
                    if low.startswith("server:"):
                        server_info = line.split(":", 1)[-1].strip()
                        if any(v in server_info.lower() for v in ["apache", "nginx", "php", "iis", "tomcat", "openresty"]):
                            findings.append(Finding(
                                url=url, vuln_type="misconfiguration", severity="low", owasp_group="A05", tool="nmap",
                                description="Header Server để lộ thông tin phần mềm",
                                evidence=f"Server: {server_info}",
                                solution="Ẩn hoặc làm mờ Server header trong cấu hình.",
                                timestamp=dt.now().isoformat(),
                            ))
                    if low.startswith("x-powered-by:"):
                        findings.append(Finding(
                            url=url, vuln_type="misconfiguration", severity="low", owasp_group="A05", tool="nmap",
                            description="Lộ công nghệ qua X-Powered-By",
                            evidence=line.strip(),
                            solution="Xóa hoặc ẩn header X-Powered-By.",
                            timestamp=dt.now().isoformat(),
                        ))

                # HTTP methods nguy hiểm
                for line in content_lines:
                    if "supported methods" in line.lower():
                        match = re.search(r"(?i)supported methods:\s*(.+)", line)
                        if match:
                            methods = [m.strip().upper() for m in match.group(1).split(",")]
                            dangerous = [m for m in methods if m in ["PUT", "DELETE", "TRACE", "CONNECT"]]
                            if dangerous:
                                findings.append(Finding(
                                    url=url, vuln_type="misconfiguration", severity="medium", owasp_group="A05", tool="nmap",
                                    description=f"HTTP methods nguy hiểm được hỗ trợ: {', '.join(dangerous)}",
                                    evidence=f"Supported Methods: {', '.join(methods)}",
                                    solution="Vô hiệu hóa PUT/DELETE/TRACE/CONNECT nếu không cần thiết.",
                                    timestamp=dt.now().isoformat(),
                                ))

        return findings

    def parse_a06_vuln_components_findings(self, port_script_output: dict) -> List[Finding]:
        findings: List[Finding] = []
        version_pattern = re.compile(
            r"(apache|nginx|php|iis|tomcat|express|openresty|python|java|gunicorn)/?([0-9][0-9\.]*)?",
            re.IGNORECASE,
        )

        for ip, port_data in port_script_output.items():
            for port, raw_lines in port_data.items():
                url = _url_from(ip, int(port), None)
                content_lines = [_split_bar_line(ln)[1] if ln.strip().startswith('|') else ln for ln in raw_lines]

                for line in content_lines:
                    l = line.lower()
                    m = version_pattern.search(l)
                    if m:
                        component = m.group(1).capitalize()
                        version = m.group(2) or "?"
                        findings.append(Finding(
                            url=url, vuln_type="outdated-component", severity="medium", owasp_group="A06", tool="nmap",
                            description=f"Có thể dùng {component} {version} (cần xác minh bản vá)",
                            evidence=line.strip(),
                            solution=f"Đối chiếu CVE cho {component} {version}, cập nhật nếu cần.",
                            timestamp=dt.now().isoformat(),
                        ))

        return findings

    def parse_all_findings(self, port_script_output: dict, port_service_map: Optional[dict] = None) -> List[Finding]:
        out: List[Finding] = []
        out.extend(self.parse_a02_crypto_findings(port_script_output))
        out.extend(self.parse_a05_misconfig_findings(port_script_output))
        out.extend(self.parse_a06_vuln_components_findings(port_script_output))
        return _dedupe_findings(out)


# ===== Local test =====
if __name__ == "__main__":
    import socket

    domain = os.environ.get("NMAP_TEST_DOMAIN", "testphp.vulnweb.com")
    offline = os.environ.get("NMAP_OFFLINE", "0") == "1"

    tool = NmapTool()

    if offline:
        print("[i] OFFLINE sample mode")
        sample = [
            # Thả vào đây vài dòng sample '| ssl-enum-ciphers:' nếu muốn test parser không cần nmap
        ]
        fake = {"1.2.3.4": {443: sample}}
        f = tool.parse_all_findings(fake)
        print("\n=== FINDINGS (OFFLINE) ===")
        for x in f:
            print(f"[{x.owasp_group}] {x.severity} {x.vuln_type} @ {x.url} -> {x.description}")
        sys.exit(0)

    # Online test
    try:
        ip = socket.gethostbyname(domain)
        print(f"[i] Domain {domain} -> {ip}")
    except Exception as e:
        print(f"[x] DNS resolve error: {e}")
        sys.exit(1)

    data = ToolInput(domain=domain, resolved_ips=[ip])
    scan_output = tool.run(data, debug=True)
    findings = tool.parse_all_findings(scan_output.port_script_output)

    print("\n=== FINDINGS ===")
    for f in findings:
        print(f"🔍 [{f.owasp_group}] {f.vuln_type} - {f.url}")
        print(f"• Severity: {f.severity}")
        print(f"• Tool: {f.tool}")
        print(f"• Description: {f.description}")
        print(f"• Evidence: {f.evidence}")
        print(f"• Solution: {f.solution}")
        print(f"• Timestamp: {f.timestamp}")
        print("-" * 60)
