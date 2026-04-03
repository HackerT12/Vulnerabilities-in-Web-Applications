import sys
import os
import json
import tempfile
import subprocess
from pathlib import Path
from typing import List, Dict, Tuple
from urllib.parse import urlparse

# Cho phép import các class Tool* của bạn
sys.path.append(str(Path(__file__).resolve().parent.parent))

from tools.base_tool import BaseTool
from tool_data_input import ToolInput
from tool_data_output import ToolDataOutputScan


# =========================
# Helpers
# =========================
def _resolve_httpx_cmd() -> str:
    """
    Tự chọn binary:
    - toolsbin/httpx.exe (Windows)
    - toolsbin/httpx (Linux/Docker)
    - hoặc 'httpx' trong PATH
    """
    base = Path(__file__).resolve().parent.parent / "toolsbin"
    for cand in ["httpx.exe", "httpx"]:
        p = base / cand
        if p.exists():
            return str(p)
    return "httpx"  # fallback PATH


def _safe_unlink(path: str):
    try:
        os.unlink(path)
    except Exception:
        pass


# =========================
# Core Module
# =========================
class HttpxTool(BaseTool):
    def name(self) -> str:
        return "httpx"

    def run(self, data: ToolInput, debug: bool = False) -> ToolDataOutputScan:
        """
        - Nếu có data.urls  -> lọc alive endpoints (Httpx 2)
        - Nếu có resolved_subdomains -> lọc alive domains + detect tech/CDN (Httpx 1)
        """
        if data.urls:
            print("[*] HttpxTool: lọc endpoint sống từ URL (Httpx 2)...")
            return detect_alive_endpoints(data, debug=debug)
        elif data.resolved_subdomains or data.subdomains:
            print("[*] HttpxTool: lọc domain sống + phân tích tech/CDN (Httpx 1)...")
            return detect_alive_domains_with_tech(data, print_tech=True, debug=debug)
        else:
            print("[!] HttpxTool không có input phù hợp (urls hoặc resolved_subdomains/subdomains).")
            return ToolDataOutputScan()


# =========================
# Httpx 1: Alive domains + Tech/CDN
# =========================
def detect_alive_domains_with_tech(
    data: ToolInput,
    print_tech: bool = True,
    debug: bool = False,
    timeout_sec: int = 7
) -> ToolDataOutputScan:
    input_domains = data.resolved_subdomains or data.subdomains or []
    if not input_domains:
        return ToolDataOutputScan()

    with tempfile.NamedTemporaryFile(mode="w+", delete=False, encoding="utf-8") as f:
        f.write("\n".join(input_domains))
        input_path = f.name

    try:
        cmd = [
            _resolve_httpx_cmd(),
            "-json", "-l", input_path,
            "-cdn", "-tech-detect",
            "-follow-redirects",
            "-timeout", str(timeout_sec),
            "-status-code",
            "-title",
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", check=True)
        stdout = result.stdout or ""
        if debug:
            print("\n[HTTPX RAW OUTPUT]\n" + stdout)
    except FileNotFoundError:
        print(" Không tìm thấy httpx. Hãy đặt binary vào toolsbin/ hoặc cài httpx vào PATH.")
        stdout = ""
    except subprocess.CalledProcessError as e:
        print(f" Httpx lỗi: {e}")
        stdout = e.stdout or ""
    finally:
        _safe_unlink(input_path)

    alive_domains: List[str] = []
    scheme_map: Dict[str, str] = {}
    cdn_domains: List[str] = []
    tech_detect: Dict[str, List[str]] = {}
    seen_urls = set()

    for line in stdout.strip().splitlines():
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue

        url = obj.get("url")
        if not url or url in seen_urls:
            continue
        seen_urls.add(url)

        alive_domains.append(url)

        parsed = urlparse(url)
        if parsed.hostname and parsed.scheme:
            scheme_map[parsed.hostname] = parsed.scheme

        if obj.get("cdn"):
            cdn_domains.append(url)

        tech_detect[url] = obj.get("tech", []) or []

        if print_tech:
            title = obj.get("title") or ""
            sc = obj.get("status_code")
            tstr = f" | {title}" if title else ""
            scstr = f" [{sc}]" if sc is not None else ""
            techs = ", ".join(tech_detect[url]) if tech_detect[url] else "(Không xác định)"
            print(f"[+] {url}{scstr}{tstr}\n    ↪ Tech: {techs}")

    # Dedupe CDN list
    cdn_domains = list(dict.fromkeys(cdn_domains))

    return ToolDataOutputScan(
        alive_domains=alive_domains,
        scheme_map=scheme_map,
        cdn_domains=cdn_domains,
        tech_detect=tech_detect
    )


# =========================
# Httpx 2: Alive endpoints
# =========================
def detect_alive_endpoints(
    data: ToolInput,
    debug: bool = False,
    timeout_sec: int = 7
) -> ToolDataOutputScan:
    urls = data.urls or []
    if not urls:
        return ToolDataOutputScan()

    with tempfile.NamedTemporaryFile(mode="w+", delete=False, encoding="utf-8") as f:
        f.write("\n".join(urls))
        input_path = f.name

    try:
        cmd = [
            _resolve_httpx_cmd(),
            "-json", "-l", input_path,
            "-follow-redirects",
            "-timeout", str(timeout_sec),
            "-status-code",
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", check=True)
        stdout = result.stdout or ""
        if debug:
            print("\n[HTTPX RAW OUTPUT]\n" + stdout)
    except FileNotFoundError:
        print(" Không tìm thấy httpx. Hãy đặt binary vào toolsbin/ hoặc cài httpx vào PATH.")
        stdout = ""
    except subprocess.CalledProcessError as e:
        print(f" Httpx lỗi: {e}")
        stdout = e.stdout or ""
    finally:
        _safe_unlink(input_path)

    alive_endpoints: List[str] = []
    seen = set()

    for line in stdout.strip().splitlines():
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue

        url = obj.get("url")
        sc = obj.get("status_code")
        if not url or url in seen:
            continue

        # Lọc theo mã "sống" phổ biến để giảm nhiễu
        if sc in (200, 201, 202, 204, 301, 302, 307, 308):
            alive_endpoints.append(url)
            seen.add(url)

    return ToolDataOutputScan(alive_endpoints=alive_endpoints)


# =========================
# Local test
# =========================
if __name__ == "__main__":
    # Test 1: Httpx 1 – detect alive domains + tech
    print("🔍 [Test 1] detect_alive_domains_with_tech()")
    data1 = ToolInput(resolved_subdomains=[
        "testphp.vulnweb.com"
    ])
    res1 = detect_alive_domains_with_tech(data1, print_tech=True, debug=False)
    print(f" Alive domains: {res1.alive_domains}")
    print(f"🧠 CDN detected: {res1.cdn_domains}")
    print(f"🔬 Tech detection: {res1.tech_detect}")
    print(f"🗺  Scheme map: {res1.scheme_map}")

    # Test 2: Httpx 2 – detect alive endpoints
    print("\n🔍 [Test 2] detect_alive_endpoints()")
    data2 = ToolInput(urls=[
        "http://testphp.vulnweb.com/"
    ])
    res2 = detect_alive_endpoints(data2, debug=False)
    print(f" Alive endpoints: {res2.alive_endpoints}")
