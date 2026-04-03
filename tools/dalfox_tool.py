# tools/dalfox_tool.py
import sys
import re
import time
import tempfile
import subprocess
from pathlib import Path
from typing import List, Tuple, Dict, Optional, Iterable
from urllib.parse import urlparse, parse_qs, unquote, urljoin, urlencode, urlsplit, parse_qsl
from datetime import datetime

import requests
from bs4 import BeautifulSoup

# Cho phép import các class Tool* của bạn
sys.path.append(str(Path(__file__).resolve().parent.parent))
from report_tool import ReportTool
from tools.base_tool import BaseTool  # type: ignore
from tool_data_input import ToolInput  # type: ignore
from tool_data_output import ToolDataOutputAttack, Finding  # type: ignore


def list_params(url: str) -> List[str]:
    try:
        q = parse_qsl(urlsplit(url).query, keep_blank_values=True)
        seen = set()
        out: List[str] = []
        for k, _ in q:
            if k not in seen:
                seen.add(k)
                out.append(k)
        return out
    except Exception:
        return []


XSS_SUSPECT_NAMES = {
    "q", "s", "search", "id", "name", "title", "msg", "message",
    "comment", "keyword", "term", "query", "page", "user", "uid",
    "cat", "tag", "ref", "redir", "next", "return", "url", "path"
}


def pick_param_order_xss(url: str) -> List[str]:
    """
    Ưu tiên tham số theo “mùi” XSS:
    1) Tên nghi vấn XSS (q, search, msg, comment, ...)
    2) Tham số có giá trị không rỗng
    3) Phần còn lại
    """
    try:
        pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
        sus = [k for k, _ in pairs if k.lower() in XSS_SUSPECT_NAMES]
        non_empty = [k for k, v in pairs if (v or "").strip() != ""]
        rest = [k for k, _ in pairs]
        seen, ordered = set(), []
        for bucket in (sus, non_empty, rest):
            for k in bucket:
                if k not in seen:
                    seen.add(k)
                    ordered.append(k)
        return ordered
    except Exception:
        return list_params(url)


class DalfoxTool(BaseTool):
    """
    Dalfox XSS scanner (runner tối giản, chống lỗi Excel):
      - PASS-1: per-URL, ưu tiên top-k param “có mùi”.
      - PASS-2: batch theo host (dalfox file -w).
      - Nếu 1 URL đã ra finding → dừng URL đó (stop-current-URL).
      - Dedup theo (url,param), giữ severity cao nhất.
      - Sanitize chuỗi trước khi tạo Finding để an toàn khi xuất Excel.
      - Runner gọi: `dalfox url "<URL>" --no-color` (+ `-p` khi chọn param, + `-d` khi POST).
    """

    def __init__(self,
                 profile: str = "pipeline",           # "pipeline" | "evidence"
                 enable_post_scan: bool = True,       # có quét form POST hay không
                 findings_cap_per_domain: int = 25,   # dừng sớm khi đủ bằng chứng
                 host_cap_per_host: int = 40,         # tối đa URL/host cho mỗi pass
                 top_k_params_pass1: int = 2          # chỉ test N param ưu tiên ở pass-1
                 ):
        super().__init__()

        self.profile = profile
        self.enable_post_scan = enable_post_scan
        self.findings_cap_per_domain = findings_cap_per_domain
        self.host_cap_per_host = host_cap_per_host
        self.top_k_params_pass1 = max(1, top_k_params_pass1)

        # Tham số theo profile (timeout/throttle cơ bản)
        if profile == "evidence":
            self.max_get = 200
            self.max_post = 120
            self.proc_timeout = 300
            self.throttle_s = 0.0
        else:
            self.max_get = 100
            self.max_post = 40
            self.proc_timeout = 180
            self.throttle_s = 0.08  # 80 ms

        # HTTP crawl
        self.http_timeout = 10
        self.ua = "DalfoxTool/1.7"  # chỉ dùng khi crawl form

        # Ưu tiên severity
        self.priority = {"high": 3, "medium": 2, "low": 1, "info": 0}

        # Param bỏ qua
        self.ignore_params = {
            "csrf", "csrf_token", "xsrf", "auth", "session", "sid",
            "gclid", "fbclid", "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content"
        }

        # Header tùy chỉnh cho crawl (không truyền vào dalfox runner để giữ lệnh tối giản)
        self.extra_headers: Dict[str, str] = {}

        # Thư mục tạm để batch file
        self.tmp_dir = Path(__file__).resolve().parent.parent / "test_results"
        self.tmp_dir.mkdir(parents=True, exist_ok=True)

    def name(self):
        return "Dalfox"

    # =========================
    # Entry point
    # =========================
    def run(self, data: ToolInput, debug: bool = False) -> ToolDataOutputAttack:
        print("[*] Running DalfoxTool (runner tối giản, stop-current-URL)...")
        output = ToolDataOutputAttack()
        endpoints: List[str] = data.alive_endpoints or []

        # 1) Lọc URL tĩnh/không hợp lệ
        filtered = self.pre_filter(endpoints)

        # 2) GET candidates
        get_candidates = self.filter_xss_get_candidates(filtered)

        # 3) Giới hạn per host
        get_candidates = self._cap_per_host(get_candidates, self.host_cap_per_host)

        # 4) POST candidates (tùy chọn)
        post_candidates: List[Tuple[str, str]] = []
        if self.enable_post_scan:
            post_candidates = self.extract_forms(filtered)

        print(f"[✓] GET nghi ngờ: {len(get_candidates)}; POST nghi ngờ: {len(post_candidates)}.")

        # ---------- PASS-1 (per-URL, -p top-k param) ----------
        pass1_remaining: List[str] = []
        for url in get_candidates[: self.max_get]:
            if self._hit_cap(output):
                break

            ordered = [p for p in pick_param_order_xss(url) if p.lower() not in self.ignore_params]
            topk = ordered[: self.top_k_params_pass1] if ordered else None

            print(f"\n[→] XSS GET (PASS-1): {url} | -p {','.join(topk) if topk else '(auto)'}")
            raw1 = self.run_dalfox(url, debug=debug, selected_params=topk)
            if self.analyze_and_stop_current(raw1, original_url=url, output=output, debug=debug):
                time.sleep(self.throttle_s)
                continue

            pass1_remaining.append(url)
            time.sleep(self.throttle_s)

        # ---------- PASS-2 (batch per host, bỏ -p) ----------
        if pass1_remaining and not self._hit_cap(output):
            print("\n[→] PASS-2 batch theo host ...")
            for host, urls in self._group_by_host(pass1_remaining).items():
                if self._hit_cap(output):
                    break
                urls = urls[: self.host_cap_per_host]
                print(f"  • Host {host}: {len(urls)} URL (batch)")

                batch_out = self.run_dalfox_batch(urls, debug=debug)
                url2finds = self._parse_poc_grouped_by_url(batch_out)
                for original_url, finds in url2finds.items():
                    if self._hit_cap(output):
                        break
                    if not finds:
                        continue
                    best = max(finds, key=lambda f: self.priority.get(f.severity, 0))
                    output.findings.append(best)
                time.sleep(self.throttle_s)

        # ---------- POST (tùy chọn, vẫn stop-current-URL) ----------
        if self.enable_post_scan and not self._hit_cap(output):
            for url, post_data in post_candidates[: self.max_post]:
                if self._hit_cap(output):
                    break
                print(f"\n[→] XSS POST: {url}")
                raw1 = self.run_dalfox(url, is_post=True, post_data=post_data, debug=debug)
                if self.analyze_and_stop_current(raw1, original_url=url, output=output, debug=debug):
                    time.sleep(self.throttle_s)
                    continue
                time.sleep(self.throttle_s)

        # Dedup theo (url,param) và giữ severity cao nhất
        output.findings = self._dedup_keep_highest(output.findings)
        return output

    # =========================
    # Pre-filters & form parsing
    # =========================
    def pre_filter(self, urls: List[str]) -> List[str]:
        skip_exts = (
            ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".ico",
            ".svg", ".webp", ".woff", ".woff2", ".ttf", ".pdf",
            ".zip", ".gz", ".tar", ".7z", ".mp4", ".mp3"
        )
        out = []
        for url in urls:
            if not url.startswith(("http://", "https://")):
                continue
            parsed = urlparse(url)
            if any(parsed.path.lower().endswith(ext) for ext in skip_exts):
                continue
            out.append(url)
        return out

    def filter_xss_get_candidates(self, urls: List[str]) -> List[str]:
        candidates = []
        for url in urls:
            if "?" in url and re.search(r"[?&]\w+=[^&]+", url):
                q = parse_qs(urlparse(url).query)
                if q and not all(k.lower() in self.ignore_params for k in q.keys()):
                    candidates.append(url)
        return candidates

    def extract_forms(self, urls: List[str]) -> List[Tuple[str, str]]:
        post_targets: Dict[str, str] = {}
        sess = requests.Session()
        sess.headers.update({"User-Agent": self.ua, **self.extra_headers})
        for url in urls:
            try:
                resp = sess.get(url, timeout=self.http_timeout)
                ct = (resp.headers.get("Content-Type") or "").lower()
                if "text/html" not in ct:
                    continue
                soup = BeautifulSoup(resp.text, "html.parser")
                for form in soup.find_all("form", method=lambda x: x and x.lower() == "post"):
                    action = (form.get("action") or "").strip() or urlparse(url).path
                    full_url = urljoin(url, action)

                    items: List[Tuple[str, str]] = []
                    for inp in form.find_all("input"):
                        n = inp.get("name")
                        t = (inp.get("type") or "").lower()
                        if not n or t in ("submit", "button", "image", "file", "reset", "checkbox", "radio"):
                            continue
                        if n.lower() in self.ignore_params:
                            continue
                        items.append((n, inp.get("value") or "test"))
                    for ta in form.find_all("textarea"):
                        n = ta.get("name")
                        if n and n.lower() not in self.ignore_params:
                            items.append((n, ta.text or "test"))
                    for sel in form.find_all("select"):
                        n = sel.get("name")
                        if not n or n.lower() in self.ignore_params:
                            continue
                        opt = sel.find("option", selected=True) or sel.find("option")
                        val = (opt.get("value") if opt and opt.get("value") is not None
                               else (opt.text if opt else "1"))
                        items.append((n, (val if val != "" else "1")))

                    if items:
                        data = urlencode({k: v for k, v in items}, doseq=True)
                        if full_url not in post_targets:
                            post_targets[full_url] = data
            except Exception:
                continue
        return list(post_targets.items())

    # =========================
    # Dalfox runners (tối giản)
    # =========================
    def _resolve_dalfox_cmd(self) -> List[str]:
        """
        Tìm dalfox theo thứ tự:
          1) toolsbin/dalfox(.exe)
          2) 'dalfox' trên PATH (Docker/WSL/Host)
        Trả về list argv đầu (vd: ["C:/.../dalfox.exe"] hoặc ["dalfox"])
        """
        base = Path(__file__).resolve().parent.parent / "toolsbin"
        for name in ("dalfox", "dalfox.exe"):
            cand = base / name
            if cand.exists():
                return [str(cand)]
        # fallback PATH
        return ["dalfox"]

    def run_dalfox(self, url: str, is_post: bool = False, post_data: str = "",
                   debug: bool = False, selected_params: Optional[List[str]] = None) -> str:
        cmd = self._resolve_dalfox_cmd()
        args = cmd + ["url", url, "--no-color"]  # luôn tắt màu để output sạch cho regex/Excel

        # Chỉ thêm -p khi có top-k param chọn lọc
        if selected_params:
            for p in selected_params:
                args += ["-p", p]

        # POST body
        if is_post and post_data:
            args += ["-d", post_data]

        if debug:
            print(f"[CMD] {' '.join(args)}")

        try:
            res = subprocess.run(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=False,
                timeout=self.proc_timeout
            )
            raw = res.stdout or b""
            try:
                out = raw.decode("utf-8")
            except UnicodeDecodeError:
                out = raw.decode("utf-8", "ignore")
            if debug:
                print("\n[DALFOX RAW OUTPUT]\n" + out)
            return out
        except subprocess.TimeoutExpired:
            print(f"[!] Hết thời gian khi kiểm tra: {url}")
            return ""
        except Exception as e:
            print(f"[!] Lỗi khi chạy dalfox: {e}")
            return ""

    def run_dalfox_batch(self, urls: List[str], debug: bool = False) -> str:
        """
        Batch theo host: tạo file URL và chạy 'dalfox file -w <file>'.
        """
        if not urls:
            return ""
        cmd = self._resolve_dalfox_cmd()

        # Ghi file tạm
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False, dir=self.tmp_dir, suffix=".txt") as tf:
            for u in urls:
                tf.write(u.strip() + "\n")
            path_list = tf.name

        args = cmd + ["file", "-w", path_list, "--no-color"]

        if debug:
            print(f"[CMD] {' '.join(args)}")

        try:
            res = subprocess.run(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=False,
                timeout=self.proc_timeout
            )
            raw = res.stdout or b""
            try:
                out = raw.decode("utf-8")
            except UnicodeDecodeError:
                out = raw.decode("utf-8", "ignore")
            if debug:
                print("\n[DALFOX RAW OUTPUT - BATCH]\n" + out)
            return out
        except subprocess.TimeoutExpired:
            print("[!] Hết thời gian khi chạy batch.")
            return ""
        except Exception as e:
            print(f"[!] Lỗi khi chạy dalfox batch: {e}")
            return ""

    # =========================
    # Excel-safe sanitizer
    # =========================
    def _clean_for_excel(self, s: str, limit: int = 4000) -> str:
        """
        Làm sạch chuỗi để an toàn khi ghi Excel:
          - Loại bỏ ANSI escape codes
          - Loại bỏ control characters không in được (trừ '\n')
          - Giới hạn chiều dài để tránh vượt limit cell (~32,767)
        """
        if not s:
            return ""
        # Bỏ ANSI escape codes nếu còn sót
        ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
        s = ansi_escape.sub('', s)

        # Giữ lại ký tự in được + xuống dòng
        s = "".join(ch for ch in s if ch == "\n" or (32 <= ord(ch) < 127) or (ord(ch) >= 160))

        # Giới hạn độ dài
        if len(s) > limit:
            s = s[:limit] + "...(truncated)"
        return s

    # =========================
    # Result analysis
    # =========================
    def analyze_and_stop_current(self, result: str, original_url: str, output: ToolDataOutputAttack, debug: bool=False) -> bool:
        if not result or not result.strip():
            return False
        findings = self._parse_poc_regex(result, original_url)
        if not findings:
            if debug and "[POC]" not in result:
                print("[!] Không thấy dòng [POC] trong output.")
            return False
        best = max(findings, key=lambda f: self.priority.get(f.severity, 0))
        output.findings.append(best)
        print("[→] Có finding → dừng URL hiện tại.")
        return True

    def _parse_poc_regex(self, raw: str, original_url: str) -> List[Finding]:
        findings: List[Finding] = []
        poc_re = re.compile(
            r'\[POC\]\[(?P<tag>[VGRU])\]\[(?P<method>GET|POST)\]\[(?P<xtype>[^\]]+)\]\s+"?(?P<url>https?://[^\s"\r\n]+)"?',
            re.IGNORECASE
        )
        level_map = {
            "V": ("high",   "verified"),
            "R": ("medium", "reflected"),
            "G": ("medium", "grep-match"),
            "U": ("low",    "union-based"),
        }

        for m in poc_re.finditer(raw or ""):
            tag = m.group("tag").upper()
            xss_type_raw = m.group("xtype")
            poc_url = m.group("url")

            severity, confidence = level_map.get(tag, ("info", "unknown"))

            parsed = urlparse(unquote(poc_url))
            qs = parse_qs(parsed.query)
            if qs:
                param, values = next(iter(qs.items()))
                payload = values[0] if values else ""
            else:
                payload_guess = parsed.fragment or parsed.path
                param = self._first_param_name(original_url) or "(dom)"
                payload = payload_guess or "(dom)"

            # Excel-safe fields
            xss_type = self._clean_for_excel(xss_type_raw)
            f = Finding(
                url=self._clean_for_excel(original_url),
                vuln_type="xss",
                severity=severity,
                owasp_group="A03",
                tool="dalfox",
                param=self._clean_for_excel(param or ""),
                payload=self._clean_for_excel(payload),
                description=self._clean_for_excel(f"[{confidence.upper()}] XSS dạng {xss_type}"),
                evidence=self._clean_for_excel(m.group(0).strip()),
                solution="Escape output, bật Content-Security-Policy, và validate/encode input người dùng.",
                timestamp=datetime.now().isoformat()
            )
            findings.append(f)
        return findings

    def _parse_poc_grouped_by_url(self, raw: str) -> Dict[str, List[Finding]]:
        """
        Dùng cho batch: gom finding theo original_url (best-effort).
        """
        grouped: Dict[str, List[Finding]] = {}
        if not raw:
            return grouped

        poc_re = re.compile(
            r'\[POC\]\[(?P<tag>[VGRU])\]\[(?P<method>GET|POST)\]\[(?P<xtype>[^\]]+)\]\s+"?(?P<url>https?://[^\s"\r\n]+)"?',
            re.IGNORECASE
        )

        for m in poc_re.finditer(raw or ""):
            tag = m.group("tag").upper()
            xss_type_raw = m.group("xtype")
            poc_url = m.group("url")
            severity, confidence = {
                "V": ("high", "verified"),
                "R": ("medium", "reflected"),
                "G": ("medium", "grep-match"),
                "U": ("low", "union-based"),
            }.get(tag, ("info", "unknown"))

            base = self._strip_payload_from_poc(poc_url)
            original_url = base or poc_url

            parsed = urlparse(unquote(poc_url))
            qs = parse_qs(parsed.query)
            if qs:
                param, values = next(iter(qs.items()))
                payload = values[0] if values else ""
            else:
                payload_guess = parsed.fragment or parsed.path
                param = self._first_param_name(original_url) or "(dom)"
                payload = payload_guess or "(dom)"

            # Excel-safe fields
            xss_type = self._clean_for_excel(xss_type_raw)
            f = Finding(
                url=self._clean_for_excel(original_url),
                vuln_type="xss",
                severity=severity,
                owasp_group="A03",
                tool="dalfox",
                param=self._clean_for_excel(param or ""),
                payload=self._clean_for_excel(payload),
                description=self._clean_for_excel(f"[{confidence.upper()}] XSS dạng {xss_type}"),
                evidence=self._clean_for_excel(m.group(0).strip()),
                solution="Escape output, bật Content-Security-Policy, và validate/encode input người dùng.",
                timestamp=datetime.now().isoformat()
            )
            grouped.setdefault(original_url, []).append(f)

        return grouped

    def _strip_payload_from_poc(self, poc_url: str) -> str:
        """Cắt payload khỏi POC URL để suy ra original_url gần đúng."""
        try:
            u = urlsplit(poc_url)
            q = parse_qsl(u.query, keep_blank_values=True)
            q_no_payload = [(k, "") for k, _ in q]
            query = "&".join([f"{k}=" for k, _ in q_no_payload]) if q_no_payload else ""
            base = f"{u.scheme}://{u.netloc}{u.path}"
            if query:
                base = base + "?" + query
            return base
        except Exception:
            return poc_url

    def _first_param_name(self, url: str) -> Optional[str]:
        try:
            q = urlparse(url).query
            params = list(parse_qs(q).keys())
            return params[0] if params else None
        except Exception:
            return None

    def _dedup_keep_highest(self, findings: List[Finding]) -> List[Finding]:
        rank = self.priority
        best: Dict[Tuple[str, str], Finding] = {}
        for f in findings:
            key = (f.url, (f.param or "").strip())
            if key not in best or rank.get(f.severity, 0) > rank.get(best[key].severity, 0):
                best[key] = f
        return list(best.values())

    def _hit_cap(self, output: ToolDataOutputAttack) -> bool:
        return self.findings_cap_per_domain > 0 and len(output.findings) >= self.findings_cap_per_domain

    # =========================
    # Helpers: host grouping / capping
    # =========================
    def _group_by_host(self, urls: Iterable[str]) -> Dict[str, List[str]]:
        groups: Dict[str, List[str]] = {}
        for u in urls:
            host = urlparse(u).netloc.lower()
            groups.setdefault(host, []).append(u)
        return groups

    def _cap_per_host(self, urls: List[str], cap: int) -> List[str]:
        if cap <= 0:
            return urls
        groups = self._group_by_host(urls)
        capped: List[str] = []
        for _, items in groups.items():
            capped.extend(items[:cap])
        return capped


# -----------------------------
# Local test
# -----------------------------
# -----------------------------
# Local test
# -----------------------------
if __name__ == "__main__":
    # Import phục vụ xuất báo cáo
    from report_tool import ReportTool
    from datetime import datetime
    from pathlib import Path

    # Dữ liệu test mẫu
    test_input = ToolInput(
        alive_endpoints=[

            "http://testphp.vulnweb.com/AJAX/showxml.php",
            "http://testphp.vulnweb.com/search.php?test=query",
            "http://testphp.vulnweb.com/listproducts.php?cat=2",
            "http://testphp.vulnweb.com/listproducts.php?artist=2",
            "http://testphp.vulnweb.com/listproducts.php?artist=3",
            "http://testphp.vulnweb.com/userinfo.php",
        ]
    )

    # Chạy DalfoxTool
    tool = DalfoxTool(
        profile="pipeline",
        enable_post_scan=True,
        findings_cap_per_domain=25,
        host_cap_per_host=40,
        top_k_params_pass1=2
    )
    result = tool.run(test_input, debug=False)

    # In kết quả ra console
    if not result.findings:
        print("\n[✓] Không phát hiện XSS.")
    else:
        print("\n[REPORT] XSS findings:")
        for idx, f in enumerate(result.findings, 1):
            print(f"\n--- #{idx} ---")
            print(f"URL:        {f.url}")
            print(f"Param:      {f.param}")
            print(f"Payload:    {f.payload}")
            print(f"Severity:   {f.severity}")
            print(f"OWASP:      {f.owasp_group}")
            print(f"Tool:       {f.tool}")
            print(f"Desc:       {f.description}")
            print(f"Evidence:   {f.evidence}")
            print(f"Time:       {f.timestamp}")

    # Xuất báo cáo Excel
    try:
        report_dir = Path(__file__).resolve().parent.parent / "reports"
        report_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        xlsx_path = report_dir / f"dalfox_report_{ts}.xlsx"

        saved_path = ReportTool(result).generate_excel_report(str(xlsx_path))
        print(f"\n[✓] Excel report saved to: {saved_path}")
    except Exception as e:
        print(f"\n[!] Lỗi tạo Excel: {e}")

