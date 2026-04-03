import sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parent.parent))

import subprocess
from typing import List, Set
from tools.base_tool import BaseTool
from tool_data_input import ToolInput
from tool_data_output import ToolDataOutputScan


def _resolve_katana_cmd() -> str:
    """
    Tự chọn binary:
    - toolsbin/katana.exe (Windows)
    - toolsbin/katana (Linux/Docker)
    - hoặc 'katana' trong PATH
    """
    base = Path(__file__).resolve().parent.parent / "toolsbin"
    for cand in ("katana.exe", "katana"):
        p = base / cand
        if p.exists():
            return str(p)
    return "katana"  # fallback PATH


class KatanaTool(BaseTool):
    def name(self) -> str:
        return "Katana"

    def run(
        self,
        data: ToolInput,
        depth: int = 3,
        js_crawl: bool = True,
        form_detect: bool = True,
        tech_detect: bool = True,
        timeout_sec: int = 120
    ) -> ToolDataOutputScan:
        """
        Crawl URL bằng katana từ danh sách alive_domains.
        Trả về ToolDataOutputScan với trường urls (chưa lọc tình trạng sống/chết).
        """
        print("[*] Running KatanaTool...")
        out = ToolDataOutputScan()

        domains = data.alive_domains or []
        if not domains:
            print(" Không có domain sống để crawl.")
            return out

        katana_cmd = _resolve_katana_cmd()
        all_links: Set[str] = set()

        print("[✓] Danh sách domain Katana sẽ crawl:")
        for u in domains:
            print(" -", u)

        for url in domains:
            cmd: List[str] = [
                katana_cmd,
                "-u", url,
                "-silent",
                "-depth", str(max(1, depth)),
            ]
            if js_crawl:
                cmd.append("-jc")
            if form_detect:
                cmd.append("-fx")
            if tech_detect:
                cmd.append("-td")

            try:
                print(f"[→] Crawling: {url}")
                # chạy và đọc stdout, không cần màu/log
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="ignore",
                    timeout=timeout_sec,
                    check=True
                )
                stdout = result.stdout or ""
                for line in stdout.splitlines():
                    s = line.strip()
                    if s:
                        all_links.add(s)
                        print(" [+]", s)
            except subprocess.TimeoutExpired:
                print(f"⏱️ Katana timeout ({timeout_sec}s) với {url}")
            except FileNotFoundError:
                print(f"❌ Không tìm thấy katana binary. Hãy đặt trong toolsbin/ hoặc cài vào PATH.")
                break
            except subprocess.CalledProcessError as e:
                err = (e.stderr or "").strip()
                print(f"[-] Katana lỗi với {url}: {err[:400] if err else e}")
            except Exception as e:
                print(f" Lỗi khi chạy katana với {url}: {e}")

        out.urls = sorted(all_links)
        print(f"\n[✓] Katana thu được: {len(out.urls)} URL (sẽ lọc sống/chết bằng httpx ở bước sau).")
        return out


# ======= Local test =======
if __name__ == "__main__":
    test_alive_domains = [
        "https://demo.testfire.net/"
    ]
    data = ToolInput(alive_domains=test_alive_domains)
    tool = KatanaTool()
    res = tool.run(data, depth=3)

    print("\n--- KẾT QUẢ KATANA ---")
    print(f"Tổng URL: {len(res.urls)}")
    for u in res.urls[:50]:
        print("-", u)
    if len(res.urls) > 50:
        print(f"... (+{len(res.urls)-50} nữa)")
