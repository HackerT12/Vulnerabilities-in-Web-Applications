# tools/sqlmap_tool.py
import sys
import re
import time
import subprocess
from pathlib import Path
from typing import List, Tuple, Optional
from urllib.parse import (
    urlparse, urljoin, urlencode,
    urlsplit, parse_qsl
)
from datetime import datetime

import requests
from bs4 import BeautifulSoup

# Cho phép import các class Tool* của bạn
sys.path.append(str(Path(__file__).resolve().parent.parent))
from tools.base_tool import BaseTool  # type: ignore
from tool_data_input import ToolInput  # type: ignore
from tool_data_output import ToolDataOutputAttack, Finding  # type: ignore


SUSPECT_PARAM_NAMES = {
    "id", "cat", "page", "artist", "pid", "uid", "gid",
    "item", "no", "num", "product", "order", "bid", "cid"
}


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


def pick_param_order(url: str) -> List[str]:
    """
    Sắp xếp tham số để test nhanh ra kết quả:
    1) Param có giá trị số
    2) Tên nghi vấn (id, cat, page, ...)
    3) Phần còn lại
    """
    try:
        pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
        nums = [k for k, v in pairs if v.isdigit()]
        sus = [k for k, _ in pairs if k.lower() in SUSPECT_PARAM_NAMES]
        rest = [k for k, _ in pairs]
        seen, ordered = set(), []
        for bucket in (nums, sus, rest):
            for k in bucket:
                if k not in seen:
                    seen.add(k)
                    ordered.append(k)
        return ordered
    except Exception:
        return list_params(url)


class SqlmapTool(BaseTool):
    """
    Evidence-first & stop-current-URL:
      - Ưu tiên ra kết quả nhanh; khi một URL có finding thì bỏ qua các param còn lại của URL đó.
      - Mỗi URL GET: thử lần lượt từng param theo thứ tự "có mùi".
      - 2 tầng: FAST (EU ngắn) -> CONFIRM (BEUST vừa).
      - Resume session (không flush), giãn nhịp nhẹ chống rate-limit.
      - Timeout gọn: FAST GET 45s / POST 60s; CONFIRM GET 120s / POST 150s.
    """

    def __init__(self):
        super().__init__()
        # Cấu hình tầng
        self.fast_level = 1
        self.fast_risk = 1
        self.fast_time = 3
        self.confirm_level = 2
        self.confirm_risk = 2
        self.confirm_time = 5
        self.threads = 3

        # Timeout
        self.fast_timeout_get = 45
        self.fast_timeout_post = 60
        self.confirm_timeout_get = 120
        self.confirm_timeout_post = 150

        # Delay nhẹ để ổn định
        self.per_host_delay = 0.3

        # Resume session
        outdir = Path(__file__).resolve().parent.parent / "test_results"
        outdir.mkdir(parents=True, exist_ok=True)
        self.sqlmap_output_dir = str(outdir)

    def name(self):
        return "Sqlmap"

    # -----------------------------
    # Entry point
    # -----------------------------
    def run(self, data: ToolInput, debug: bool = False) -> ToolDataOutputAttack:
        print("[*] Running SqlmapTool (Evidence-first, stop-current-URL)...")
        output = ToolDataOutputAttack()
        endpoints: List[str] = data.alive_endpoints or []

        filtered_endpoints = self.pre_filter(endpoints)
        get_candidates = self.filter_sqli_get_candidates(filtered_endpoints)
        post_candidates = self.extract_forms(filtered_endpoints)

        print(f"[✓] Sẽ kiểm tra {len(get_candidates)} GET và {len(post_candidates)} POST.")

        # GET: duyệt theo param; nếu có finding thì bỏ qua URL này -> sang URL tiếp theo
        for url in get_candidates:
            params = pick_param_order(url)
            if not params:
                continue
            found_for_url = False
            for p in params:
                print(f"\n[→] GET sqlmap (FAST): {url}  |  -p {p}")
                res = self.run_sqlmap_fast(url, param=p, is_post=False, debug=debug)
                if self.analyze_and_maybe_stop(res, url, output):
                    found_for_url = True
                    break  # bỏ qua param khác của URL này

                print(f"[→] GET sqlmap (CONFIRM): {url}  |  -p {p}")
                res = self.run_sqlmap_confirm(url, param=p, is_post=False, debug=debug)
                if self.analyze_and_maybe_stop(res, url, output):
                    found_for_url = True
                    break

                time.sleep(self.per_host_delay)

            if found_for_url:
                print(f"[→] ĐÃ CÓ PHÁT HIỆN → BỎ QUA CÁC PARAM KHÁC CỦA URL NÀY (stop-current-URL).")
                continue

        # POST: nếu có finding cho POST này thì bỏ qua, sang POST tiếp theo
        for url, post_data in post_candidates:
            print(f"\n[→] POST sqlmap (FAST): {url}")
            res = self.run_sqlmap_fast(url, is_post=True, post_data=post_data, debug=debug)
            if self.analyze_and_maybe_stop(res, url, output):
                print(f"[→] ĐÃ CÓ PHÁT HIỆN → BỎ QUA POST NÀY (stop-current-URL).")
                continue

            print(f"[→] POST sqlmap (CONFIRM): {url}")
            res = self.run_sqlmap_confirm(url, is_post=True, post_data=post_data, debug=debug)
            if self.analyze_and_maybe_stop(res, url, output):
                print(f"[→] ĐÃ CÓ PHÁT HIỆN → BỎ QUA POST NÀY (stop-current-URL).")
                continue

            time.sleep(self.per_host_delay)

        return output

    # -----------------------------
    # Pre-filters & form extraction
    # -----------------------------
    def pre_filter(self, urls: List[str]) -> List[str]:
        """Loại URL tĩnh (css, js, hình...), chỉ giữ http/https."""
        skip_exts = (
            ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".ico",
            ".svg", ".woff", ".ttf", ".pdf", ".zip", ".gz", ".tar", ".7z"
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

    def filter_sqli_get_candidates(self, urls: List[str]) -> List[str]:
        """GET có query param dạng key=value."""
        candidates = []
        for url in urls:
            if "?" in url and re.search(r"[?&]\w+=[^&]+", url):
                candidates.append(url)
        return candidates

    def extract_forms(self, urls: List[str]) -> List[Tuple[str, str]]:
        """
        Dò form POST từ danh sách trang, chuyển thành (url, data) để bắn với sqlmap.
        Dedup mạnh: giữ 1 form đại diện cho mỗi action URL (hoặc theo URL+tập param).
        """
        sess = requests.Session()
        sess.headers.update({"User-Agent": "Mozilla/5.0 (sqlmap-prober)"})

        # 1) Giữ duy nhất theo URL action -> data (giữ form đầu tiên bắt gặp)
        action_to_data: dict[str, str] = {}

        # (tuỳ chọn) nếu muốn “giữ theo URL + tập tên param” thì dùng dict dưới thay cho action_to_data
        # action_params_to_data: dict[tuple[str, tuple[str, ...]], str] = {}

        for page_url in urls:
            try:
                resp = sess.get(page_url, timeout=10)
                if "text/html" not in (resp.headers.get("Content-Type") or "").lower():
                    continue
                soup = BeautifulSoup(resp.text, "html.parser")

                for form in soup.find_all("form", method=lambda x: x and x.lower() == "post"):
                    action_raw = (form.get("action") or "").strip() or urlsplit(page_url).path
                    full_url = urljoin(page_url, action_raw)

                    items: list[tuple[str, str]] = []

                    # input
                    for inp in form.find_all("input"):
                        n = inp.get("name")
                        t = (inp.get("type") or "").lower()
                        if not n or t in ("submit", "button", "image", "file", "reset", "checkbox", "radio"):
                            continue
                        items.append((n, inp.get("value") or "test"))
                    # textarea
                    for ta in form.find_all("textarea"):
                        n = ta.get("name")
                        if n:
                            items.append((n, ta.text or "test"))
                    # select
                    for sel in form.find_all("select"):
                        n = sel.get("name")
                        if not n:
                            continue
                        opt = sel.find("option", selected=True) or sel.find("option")
                        val = (opt.get("value") if opt and opt.get("value") is not None
                            else (opt.text if opt else "1"))
                        items.append((n, (val if val != "" else "1")))

                    if not items:
                        continue

                    # Chuẩn hóa: sort theo tên param để dữ liệu ổn định
                    items.sort(key=lambda kv: kv[0].lower())
                    data = urlencode({k: v for k, v in items}, doseq=True)

                    # ---- Dedup kiểu 1: theo URL action (giữ form đại diện đầu tiên) ----
                    if full_url not in action_to_data:
                        action_to_data[full_url] = data

                    # ---- (Tuỳ chọn) Dedup kiểu 2: theo URL + tập tên param ----
                    # key = (full_url, tuple(sorted([k for k, _ in items], key=str.lower)))
                    # if key not in action_params_to_data:
                    #     action_params_to_data[key] = data

            except Exception:
                continue

        # Trả về theo kiểu đã chọn:
        return list(action_to_data.items())
        # hoặc nếu dùng kiểu 2:
        # return [(u, d) for (u, _), d in action_params_to_data.items()]


    # -----------------------------
    # Sqlmap runners (FAST / CONFIRM)
    # -----------------------------
    def _resolve_sqlmap_cmd(self) -> List[str]:
        local_py = Path(__file__).resolve().parent.parent / "toolsbin" / "sqlmap" / "sqlmap.py"
        if local_py.exists():
            return ["python", str(local_py)]
        return ["sqlmap"]

    def _common_args(self, url: str, is_post: bool, post_data: str, param: Optional[str]) -> List[str]:
        args = [
            "-u", url,
            "--batch", "--smart",
            "--disable-coloring",
            "--random-agent",
            "--keep-alive",          # ổn định kết nối
            "--parse-errors",        # lôi lỗi DBMS giúp phát hiện nhanh error-based
            f"--threads={self.threads}",
            f"--output-dir={self.sqlmap_output_dir}",
            "--timeout=20",          # giảm flake nhưng không quá lâu
            "--retries=1",
        ]
        if param:
            args += ["-p", param]
        if is_post and post_data:
            args += ["--data", post_data, "--method", "POST"]
        return args

    def _run(self, args: List[str], timeout_sec: int, debug: bool) -> str:
        try:
            # Capture BYTES để tránh UnicodeDecodeError trên Windows
            res = subprocess.run(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT if debug else subprocess.DEVNULL,
                text=False,                 # BYTES
                timeout=timeout_sec
            )
            raw = res.stdout or b""
            try:
                out = raw.decode("utf-8")
            except UnicodeDecodeError:
                out = raw.decode("utf-8", "ignore")
            if debug:
                print("\n[SQLMAP RAW OUTPUT]\n" + out)
            return out
        except subprocess.TimeoutExpired:
            print(f"[!] Timeout {timeout_sec}s.")
            return ""
        except Exception as e:
            print(f"[!] Lỗi chạy sqlmap: {e}")
            return ""

    def run_sqlmap_fast(self, url: str, param: Optional[str] = None,
                        is_post: bool = False, post_data: str = "", debug: bool = False) -> str:
        base = self._resolve_sqlmap_cmd()
        args = base + self._common_args(url, is_post, post_data, param) + [
            "--technique=EU",
            f"--level={self.fast_level}",
            f"--risk={self.fast_risk}",
            f"--time-sec={self.fast_time}",
        ]
        to = self.fast_timeout_post if is_post else self.fast_timeout_get
        return self._run(args, to, debug)

    def run_sqlmap_confirm(self, url: str, param: Optional[str] = None,
                           is_post: bool = False, post_data: str = "", debug: bool = False) -> str:
        base = self._resolve_sqlmap_cmd()
        args = base + self._common_args(url, is_post, post_data, param) + [
            "--technique=BEUST",
            f"--level={self.confirm_level}",
            f"--risk={self.confirm_risk}",
            f"--time-sec={self.confirm_time}",
        ]
        to = self.confirm_timeout_post if is_post else self.confirm_timeout_get
        return self._run(args, to, debug)

    # -----------------------------
    # Analyze & stop-current-URL
    # -----------------------------
    def analyze_and_maybe_stop(self, result: str, url: str, output: ToolDataOutputAttack) -> bool:
        if not result or not result.strip():
            return False

        out_low = result.lower()
        if not self.detect_possible_sqli(out_low):
            print("[-] Không phát hiện SQLi thực sự.")
            return False

        # Param/payload/DBMS/technique
        param = self.extract_param_first(result) or ""
        payload = self.extract_payload_first(result) or ""
        m_dbms = (
            re.search(r"(?i)back-end dbms is\s*'([^']+)'", result)
            or re.search(r"(?i)the back-end dbms is:\s*([^\r\n]+)", result)
        )
        dbms = (m_dbms.group(1).strip() if m_dbms and m_dbms.lastindex else
                (m_dbms.group(0).split(":", 1)[-1].strip() if m_dbms else ""))

        techs = []
        for key in ["boolean-based blind", "error-based", "time-based", "time-based blind",
                    "union query", "stacked queries"]:
            if key in out_low:
                techs.append("time-based blind" if key == "time-based" else key)
        technique = ", ".join(sorted(set(techs))) if techs else ""
        sev = "high" if any(k in out_low for k in ["time-based", "stacked queries", "union query", "is vulnerable"]) else "medium"

        ev = f"Param: {param or 'n/a'} | Tech: {technique or 'n/a'} | DBMS: {dbms or 'n/a'}"
        finding = Finding(
            url=url,
            vuln_type="sqli",
            severity=sev,
            owasp_group="A03",
            tool="sqlmap",
            param=param,
            payload=payload,
            description="Sqlmap xác nhận SQL Injection (stop-current-URL).",
            evidence=ev,
            solution="Dùng prepared statements/ORM, validate & sanitize input, giảm quyền DB, cân nhắc WAF.",
            timestamp=datetime.now().isoformat()
        )
        output.findings.append(finding)
        print("[✓] ĐÃ CÓ PHÁT HIỆN → BỎ QUA CÁC PARAM KHÁC CỦA URL NÀY (stop-current-URL).")
        return True  # dừng kiểm tra các param khác của URL hiện tại

    def detect_possible_sqli(self, output: str) -> bool:
        keywords = [
            "is vulnerable", "injection point", "parameter appears to be",
            "sql injection vulnerability", "sqlmap was able to fingerprint",
            "the back-end dbms is", "payload:", "type: boolean-based blind",
            "type: error-based", "type: time-based blind", "type: stacked queries",
            "type: union query", "parameter is vulnerable", "back-end dbms",
            "exploitable", "sqlmap resumed the following injection point",
            "heuristic (parsing) test shows that", "the injection point is valid",
            "database management system", "sqlmap identified the following injection point"
        ]
        return any(keyword in output for keyword in keywords)

    def extract_param_first(self, result: str) -> str:
        m = re.search(r"(?i)Parameter:\s*([^\s(]+)", result)
        return m.group(1) if m else ""

    def extract_payload_first(self, result: str) -> str:
        m = re.search(r"(?i)Payload:\s*(.+)", result)
        return m.group(1).strip() if m else ""


# -----------------------------
# Local test
# -----------------------------
if __name__ == "__main__":
    endpoints = [
        "http://testphp.vulnweb.com/Mod_Rewrite_Shop/RateProduct-2.html",
        "http://testphp.vulnweb.com/Mod_Rewrite_Shop/BuyProduct-2/",
        "http://testphp.vulnweb.com",
        "http://testphp.vulnweb.com/secured/newuser.php",
        "http://testphp.vulnweb.com/hpp/params.php?p=valid&pp=12",
        "http://testphp.vulnweb.com/showimage.php?file",
        "http://testphp.vulnweb.com/Mod_Rewrite_Shop/Details/network-attached-storage-dlink/1/",
        "http://testphp.vulnweb.com/Mod_Rewrite_Shop/",
        "http://testphp.vulnweb.com/hpp/",
        "http://testphp.vulnweb.com/Mod_Rewrite_Shop/Details/web-camera-a4tech/2/",
        "http://testphp.vulnweb.com/index.php",
        "http://testphp.vulnweb.com/disclaimer.php",
        "http://testphp.vulnweb.com/AJAX/index.php",
        "http://testphp.vulnweb.com/cart.php",
        "http://testphp.vulnweb.com/Mod_Rewrite_Shop/BuyProduct-1/",
        "http://testphp.vulnweb.com/Mod_Rewrite_Shop/RateProduct-1.html",
        "http://testphp.vulnweb.com/product.php?pic=2",
        "http://testphp.vulnweb.com/AJAX/styles.css",
        "http://testphp.vulnweb.com/Mod_Rewrite_Shop/RateProduct-3.html",
        "http://testphp.vulnweb.com/Mod_Rewrite_Shop/Details/color-printer/3/",
        "http://testphp.vulnweb.com/hpp/?pp=12",
        "http://testphp.vulnweb.com/Mod_Rewrite_Shop/BuyProduct-3/",
        "http://testphp.vulnweb.com/listproducts.php?artist=1",
        "http://testphp.vulnweb.com/AJAX/showxml.php",
        "http://testphp.vulnweb.com/search.php?test=query",
        "http://testphp.vulnweb.com/guestbook.php",
        "http://testphp.vulnweb.com/Templates/main_dynamic_template.dwt.php",
        "http://testphp.vulnweb.com/listproducts.php?cat=2",
        "http://testphp.vulnweb.com/listproducts.php?artist=2",
        "http://testphp.vulnweb.com/listproducts.php?artist=3",
        "http://testphp.vulnweb.com/artists.php",
        "http://testphp.vulnweb.com/listproducts.php?cat=4",
        "http://testphp.vulnweb.com/product.php?pic=5",
        "http://testphp.vulnweb.com/product.php?pic=1",
        "http://testphp.vulnweb.com/artists.php?artist=3",
        "http://testphp.vulnweb.com/product.php?pic=4",
        "http://testphp.vulnweb.com/listproducts.php?cat=3",
        "http://testphp.vulnweb.com/login.php",
        "http://testphp.vulnweb.com/product.php?pic=6",
        "http://testphp.vulnweb.com/artists.php?artist=2",
        "http://testphp.vulnweb.com/categories.php",
        "http://testphp.vulnweb.com/artists.php?artist=1",
        "http://testphp.vulnweb.com/product.php?pic=3",
        "http://testphp.vulnweb.com/listproducts.php?cat=1",
        "http://testphp.vulnweb.com/showimage.php?file=./pictures/1.jpg",
        "http://testphp.vulnweb.com/showimage.php?file=./pictures/2.jpg&size=160",
        "http://testphp.vulnweb.com/showimage.php?file=./pictures/3.jpg&size=160",
        "http://testphp.vulnweb.com/showimage.php?file=./pictures/2.jpg",
        "http://testphp.vulnweb.com/signup.php",
        "http://testphp.vulnweb.com/showimage.php?file=./pictures/4.jpg",
        "http://testphp.vulnweb.com/showimage.php?file=./pictures/5.jpg&size=160",
        "http://testphp.vulnweb.com/style.css",
        "http://testphp.vulnweb.com/showimage.php?file=./pictures/3.jpg",
        "http://testphp.vulnweb.com/showimage.php?file=./pictures/6.jpg&size=160",
        "http://testphp.vulnweb.com/showimage.php?file=./pictures/4.jpg&size=160",
        "http://testphp.vulnweb.com/showimage.php?file=./pictures/6.jpg",
        "http://testphp.vulnweb.com/showimage.php?file=./pictures/1.jpg&size=160",
        "http://testphp.vulnweb.com/showimage.php?file=./pictures/5.jpg",
        "http://testphp.vulnweb.com/userinfo.php",
    ]

    # Lưu ý: pre_filter() sẽ tự loại tệp tĩnh như .css
    test_data = ToolInput(alive_endpoints=endpoints)

    tool = SqlmapTool()
    # debug=False để chạy gọn, True nếu bạn muốn in toàn bộ stdout của sqlmap
    result = tool.run(test_data, debug=False)

    if not result.findings:
        print("\n[✓] Không phát hiện SQL Injection.")
    else:
        print("\n🔎 [BÁO CÁO SQL INJECTION]:")
        for idx, f in enumerate(result.findings, 1):
            print(f"\n--- Finding #{idx} ---")
            print(f"URL:         {f.url}")
            print(f"Tham số:     {f.param}")
            print(f"Payload:     {f.payload}")
            print(f"Mức độ:      {f.severity}")
            print(f"Nhóm OWASP:  {f.owasp_group}")
            print(f"Công cụ:     {f.tool}")
            print(f"Mô tả:       {f.description}")
            print(f"Bằng chứng:  {f.evidence}")
            print(f"Giải pháp:   {f.solution}")
            print(f"Thời gian:   {f.timestamp}")
