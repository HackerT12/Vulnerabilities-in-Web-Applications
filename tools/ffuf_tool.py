# tools/ffuf_tool.py
from collections import Counter
import sys
from pathlib import Path
import subprocess
import json
from datetime import datetime
from urllib.parse import urlparse, urlsplit, urlunsplit, unquote
from typing import List, Dict, Tuple
import hashlib
import re

import requests

sys.path.append(str(Path(__file__).resolve().parent.parent))
from tool_data_input import ToolInput
from tool_data_output import Finding


# =========================
# Auto-resolve ffuf binary
# =========================
def _resolve_ffuf_cmd() -> str:
    """
    Tự chọn binary:
    - toolsbin/ffuf.exe (Windows)
    - toolsbin/ffuf (Linux/Docker)
    - hoặc 'ffuf' trong PATH
    """
    base = Path(__file__).resolve().parent.parent / "toolsbin"
    for cand in ("ffuf.exe", "ffuf"):
        p = base / cand
        if p.exists():
            return str(p)
    return "ffuf"  # fallback PATH


# =========================
# Common paths
# =========================
def get_tool_path(tool_name: str) -> str:
    return str(Path(__file__).resolve().parent.parent / "toolsbin" / tool_name)

def get_wordlist_path(name: str) -> str:
    return str(Path(__file__).resolve().parent.parent / "wordlists" / name)

def get_result_path(name: str) -> Path:
    return Path(__file__).resolve().parent.parent / "test_results" / name


# =========================
# URL helpers
# =========================
def _base_of(url: str) -> Tuple[str, str]:
    """
    Trả về (scheme, host) từ một URL hoặc domain thô.
    Nếu đầu vào chỉ là 'example.com' → ('', 'example.com').
    """
    u = urlsplit(url)
    if u.scheme and u.netloc:
        return (u.scheme, u.netloc)
    # không có scheme: cố parse như hostname
    parsed = urlparse(url if "://" in url else f"//{url}", scheme="")
    host = parsed.hostname or url.strip().split("/")[0]
    return ("", host or "")


# ============================================================
# (GỘP) ffuf_filter: baseline + lọc kết quả + deduplicate
# ============================================================
SENSITIVE_KEYWORDS = ["admin", "login", "dashboard", "panel", "manage", "cp"]
SUSPICIOUS_STATUS = [401, 403, 500]
ERROR_PATTERNS = [
    r"not\s+found",
    r"404\s+error",
    r"access\s+denied",
    r"unauthorized",
    r"you\s+do\s+not\s+have\s+permission",
    r"page\s+not\s+available",
    r"error\s+occurred"
]

def get_baseline_content(base_url: str) -> dict:
    fake_url = base_url.rstrip('/') + "/thispagedoesnotexist_abc123.html"
    try:
        r = requests.get(fake_url, timeout=5)
        return {
            "length": len(r.text),
            "words": len(r.text.split()),
            "lines": len(r.text.splitlines()),
            "body_hash": hashlib.md5(r.text.encode()).hexdigest(),
            "content": r.text.lower()
        }
    except Exception as e:
        print(f"[!] Lỗi khi lấy baseline từ {fake_url}: {e}")
        return {}

def filter_ffuf_results(results: List[Dict], base_url: str) -> List[Dict]:
    """
    Lọc kết quả ffuf bằng cách:
      - loại trùng theo length phổ biến (nghi FP đồng loạt)
      - so sánh với baseline 404 của site
      - bỏ các trang có thông báo lỗi quen thuộc
      - ưu tiên giữ URL có keyword nhạy cảm hoặc status đáng ngờ
    """
    filtered = []
    baseline = get_baseline_content(base_url)

    if not results:
        print("[!] Không có kết quả đầu vào để lọc.")
        return []

    try:
        results = [json.loads(line) if isinstance(line, str) else line for line in results]
    except Exception as e:
        print("[!] Lỗi khi xử lý kết quả đầu vào (không phải dạng dict):", e)
        return []

    length_counter = Counter(
        entry.get("length") for entry in results if isinstance(entry, dict) and "length" in entry
    )
    if length_counter:
        most_common_length, count = length_counter.most_common(1)[0]
        total = len(results)
        if count > 1 and (count / float(total)) >= 0.7:
            print(f"[!] Phát hiện {count}/{total} kết quả có length = {most_common_length}, nghi FP → loại bỏ nhóm này.")
            results = [r for r in results if r.get("length") != most_common_length]

    for entry in results:
        if not isinstance(entry, dict):
            continue
        url = entry.get("url", "")
        try:
            r = requests.get(url, timeout=5, allow_redirects=True)
            body = r.text
            body_hash = hashlib.md5(body.encode()).hexdigest()
            content_lower = body.lower()

            # so với baseline
            if body_hash == baseline.get("body_hash"):
                continue
            if len(body) == baseline.get("length") and content_lower == baseline.get("content"):
                continue
            if any(re.search(p, content_lower) for p in ERROR_PATTERNS):
                continue

            keep = False
            if any(keyword in url.lower() for keyword in SENSITIVE_KEYWORDS):
                keep = True
            elif entry.get("status") in SUSPICIOUS_STATUS:
                keep = True

            if keep:
                entry["body_hash"] = body_hash
                filtered.append(entry)
        except Exception as e:
            print(f"[!] Lỗi xử lý {url}: {e}")

    return filtered

def deduplicate_findings(findings: List[dict]) -> List[dict]:
    seen = set()
    unique = []
    for f in findings:
        norm_url = unquote(f.get("url", "")).rstrip("/")
        if norm_url and norm_url not in seen:
            seen.add(norm_url)
            unique.append(f)
    return unique


# ============================================================
# (GỘP) ffuf_parser: chuyển raw ffuf → Finding
# ============================================================
def parse_ffuf_output(
    ffuf_result: list,
    vuln_type: str = "access-control",
    owasp_group: str = "A01"
) -> list:
    """
    Chuyển đổi output từ FFUF thành danh sách Finding chuẩn.
    - Chỉ báo cáo status 200, 206, 302 là truy cập được.
    - 401/403 thường là có bảo vệ → bỏ qua báo cáo.
    """
    result = []

    for entry in ffuf_result:
        status = entry.get("status", 0)
        url = entry.get("url", "")
        param = entry.get("input", "") or entry.get("word", "") or ""

        if status not in [200, 206, 302]:
            continue

        severity = "low"  # mặc định low cho 3 nhóm phổ biến

        if vuln_type == "access-control":
            description = f"Endpoint quản trị hoặc đăng nhập nhạy cảm: {url}"
            solution = "Áp dụng kiểm soát truy cập nghiêm ngặt và xác thực cho các endpoint quản trị."
        elif vuln_type == "file-exposure":
            description = f"File backup hoặc file cấu hình bị lộ: {url}"
            solution = "Xóa hoặc bảo vệ các file nhạy cảm không nên public."
        elif vuln_type == "directory-listing":
            description = f"Thư mục cho phép liệt kê nội dung (Directory Listing): {url}"
            solution = "Tắt autoindex trên web server (Apache/nginx), kiểm soát quyền truy cập thư mục."
        else:
            description = f"Phát hiện endpoint nhạy cảm: {url}"
            solution = "Xem xét thêm kiểm soát truy cập hoặc xác thực phù hợp."

        f = Finding(
            url=url,
            vuln_type=vuln_type,
            severity=severity,
            owasp_group=owasp_group,
            tool="ffuf",
            param=param,
            payload="",
            description=description,
            evidence=f"Status: {status} | Length: {entry.get('length', '?')} | Raw: {entry.get('raw', '')[:100]}...",
            solution=solution,
            timestamp=entry.get("time", "")
        )
        result.append(f)

    return result


# ============================================================
# FfufPathTool: chạy ffuf + hỗ trợ multi-domain từ alive_domains
# ============================================================
class FfufPathTool:
    def _build_targets(self, data: ToolInput, base_path: str) -> List[Tuple[str, str, str]]:
        """
        Trả về danh sách mục tiêu [(scheme, host, fuzz_url)].
        Ưu tiên:
          1) alive_domains (giữ đúng scheme của từng URL nếu có)
          2) nếu không có alive_domains → dùng data.domain + scheme_map
        """
        targets: List[Tuple[str, str, str]] = []

        base_path = base_path if base_path.endswith("/") else base_path + "/"

        if data.alive_domains:
            seen_hosts = set()
            for u in data.alive_domains:
                scheme_u, host_u = _base_of(u)
                if not host_u or host_u in seen_hosts:
                    continue
                seen_hosts.add(host_u)

                # Nếu không có scheme trong URL, tra scheme_map; mặc định https
                if not scheme_u:
                    scheme_u = (data.scheme_map or {}).get(host_u, "https")

                fuzz_url = f"{scheme_u}://{host_u.rstrip('/')}{base_path}FUZZ"
                targets.append((scheme_u, host_u, fuzz_url))
        else:
            # fallback một domain
            parsed = urlparse(data.domain)
            clean_domain = parsed.hostname if parsed.scheme else data.domain
            scheme = (data.scheme_map or {}).get(clean_domain, "https")
            fuzz_url = f"{scheme}://{clean_domain.rstrip('/')}{base_path}FUZZ"
            targets.append((scheme, clean_domain, fuzz_url))

        return targets

    def run(self, wordlist: str, data: ToolInput, base_path: str = "/") -> list[dict]:
        """
        Fuzz endpoint ẩn bằng FFUF cho nhiều host nếu có.
        Trả về list dict: {url,status,input,length,words,lines,raw,time,target_host}
        """
        assert data, "Thiếu ToolInput!"
        wordlist_path = Path(wordlist)
        if not wordlist_path.exists():
            print(f" Không tìm thấy wordlist: {wordlist_path}")
            return []

        ffuf_cmd = _resolve_ffuf_cmd()
        out_dir = get_result_path("ffuf_output_path.json").parent
        out_dir.mkdir(parents=True, exist_ok=True)

        targets = self._build_targets(data, base_path)
        if not targets:
            print(" Không có mục tiêu để fuzz.")
            return []

        all_results: List[dict] = []

        for scheme, host, fuzz_url in targets:
            print(f"[*] Fuzzing PATH: {fuzz_url} (host={host}) với wordlist: {wordlist_path}")

            # Đặt tên file kết quả theo host để tránh ghi đè
            out_path = out_dir / f"ffuf_{host.replace(':','_')}_path.json"

            cmd = [
                ffuf_cmd,
                "-u", fuzz_url,
                "-w", str(wordlist_path),
                "-of", "json",
                "-o", str(out_path),
                "-mc", "200,204,206,301,302,307,401,403",
                "-t", "20",
            ]

            try:
                result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                if result.returncode != 0:
                    err = (result.stderr or "").strip()
                    print(f" FFUF lỗi ({host}): {err}")
                    continue

                if not out_path.exists():
                    print(f" Không tìm thấy file output cho host {host}: {out_path}")
                    continue

                with out_path.open("r", encoding="utf-8") as f:
                    ffuf_json = json.load(f)

                raw_results = []
                for res in ffuf_json.get("results", []):
                    raw_results.append({
                        "url": res.get("url"),
                        "status": res.get("status"),
                        "input": res.get("input", {}).get("FUZZ", ""),
                        "length": res.get("length"),
                        "words": res.get("words"),
                        "lines": res.get("lines"),
                        "raw": json.dumps(res, ensure_ascii=False),
                        "time": datetime.now().strftime("%Y-%m-%dT%H:%M"),
                        "target_host": host
                    })

                print(f"[✓] FFUF ({host}) tìm được {len(raw_results)} endpoint.")
                for r in raw_results:
                    print(f"- {r['url']} | Status: {r['status']} | Length: {r['length']}")

                all_results.extend(raw_results)

            except Exception as e:
                print(f" Lỗi FFUF ({host}): {e}")
                continue

        return all_results

    def name(self):
        return "FfufPath"


def get_baseline_length(domain: str, scheme: str = "https") -> int:
    test_url = f"{scheme}://{domain}/__404__test__"
    try:
        resp = requests.get(test_url, timeout=5)
        return len(resp.text.strip())
    except:
        return -1


def filter_ffuf_strict(raw_results: list[dict], domain: str, scheme: str = "https") -> list[dict]:
    """
    Lọc nhanh false-positive dựa trên:
      - baseline length (độ dài trang 404 giả)
      - nhóm length xuất hiện nhiều nhất (>80% tổng số)
    Chỉ lọc khi số lượng kết quả > 15.
    Giữ lại TẤT CẢ kết quả KHÔNG thuộc các nhóm nghi FP.
    """
    if not raw_results:
        return []

    total = len(raw_results)
    # Nếu ít hơn hoặc bằng 15 kết quả thì bỏ qua bước lọc
    if total <= 15:
        print(f"[i] Chỉ có {total} kết quả → bỏ qua lọc FP.")
        return raw_results

    # Lấy baseline length; -1 nghĩa là không xác định được baseline
    baseline_len = get_baseline_length(domain, scheme)

    # Thu thập các length hợp lệ
    lengths = [r.get("length") for r in raw_results if isinstance(r, dict) and r.get("length") is not None]
    if not lengths:
        return raw_results

    count_by_len = Counter(lengths)
    (top_len, top_count) = count_by_len.most_common(1)[0]
    top_ratio = top_count / total if total else 0.0

    print(f"[i] Baseline length: {baseline_len}, Phổ biến nhất: {top_len} ({top_count}/{total} ~ {int(top_ratio*100)}%)")

    # Xác định các length nghi FP
    fp_lengths = set()
    if baseline_len is not None and baseline_len >= 0:
        fp_lengths.add(baseline_len)
    if top_ratio > 0.8:
        print(f"[!] Độ dài {top_len} chiếm {int(top_ratio*100)}% → nghi FP đồng loạt. Sẽ loại nhóm này.")
        fp_lengths.add(top_len)

    # Lọc: GIỮ tất cả kết quả không thuộc các length nghi FP
    filtered = [r for r in raw_results if r.get("length") not in fp_lengths]

    if not filtered:
        print("[!] Sau khi loại các nhóm nghi FP, không còn kết quả nào → khả năng cao toàn bộ là false positive.")
        return []

    print(f"[✓] Còn lại {len(filtered)} kết quả sau khi lọc fall positive (đã loại lengths: {sorted(fp_lengths) if fp_lengths else '[]'}).")
    return filtered
if __name__ == "__main__":
    print("\n====== TEST FUZZ PATH (multi-domain) ======")
    data = ToolInput(
        domain="helperplace.com",
        alive_domains=[
            "https://api.helperplace.com",
            "https://chat.helperplace.com",
            "https://cdn.helperplace.com",
            "https://betaapi.helperplace.com",
            "https://api2.helperplace.com",
            "https://beta.helperplace.com",
            "https://manage.helperplace.com",
            "https://app.helperplace.com",
            "https://www.helperplace.com",
            "https://helperplace.com",
        ],
        scheme_map={
            "api.helperplace.com": "https",
            "chat.helperplace.com": "https",
            "cdn.helperplace.com": "https",
            "betaapi.helperplace.com": "https",
            "api2.helperplace.com": "https",
            "beta.helperplace.com": "https",
            "manage.helperplace.com": "https",
            "app.helperplace.com": "https",
            "www.helperplace.com": "https",
            "helperplace.com": "https",
        }
    )

    # Chọn wordlist muốn fuzz (đổi tên nếu bạn dùng wordlist khác)
    wordlist_path = get_wordlist_path("backup_files_only.txt")

    ffuf_result = FfufPathTool().run(wordlist=wordlist_path, data=data, base_path="/")
    print(f"\n[✓] Đã ghi output JSON theo từng host tại: {get_result_path('ffuf_output_path.json').parent}")

    print("\n[*] Kết quả FFUF trước khi lọc strict (gộp):")
    for r in ffuf_result:
        print(f"- {r['url']} | Status: {r['status']} | Length: {r['length']} | Host: {r.get('target_host')}")

    # Khuyến nghị: lọc theo từng host để baseline chính xác hơn
    hosts = sorted(set(r.get("target_host") for r in ffuf_result if r.get("target_host")))
    for host in hosts:
        host_results = [r for r in ffuf_result if r.get("target_host") == host]
        host_scheme = data.scheme_map.get(host, "https")
        print(f"\n--- Lọc strict cho host: {host} (scheme={host_scheme}) ---")
        filtered_results = filter_ffuf_strict(host_results, domain=host, scheme=host_scheme)

        print(f"[✓] Sau lọc strict ({host}):")
        for r in filtered_results:
            print(f"- {r['url']} | Status: {r['status']} | Length: {r['length']}")

        if filtered_results:
            base_url = f"{host_scheme}://{host}"
            deep_filtered = filter_ffuf_results(filtered_results, base_url=base_url)
            print(f"[✓] Sau lọc sâu ({host}): {len(deep_filtered)}")
            for r in deep_filtered:
                print(f"- {r['url']} | Status: {r['status']} | Length: {r['length']}")

