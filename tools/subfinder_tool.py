import sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parent.parent))

import subprocess
from typing import List
from tools.base_tool import BaseTool
from tool_data_input import ToolInput
from tool_data_output import ToolDataOutputScan


def _resolve_subfinder_cmd() -> str:
    """
    Tự chọn binary:
    - toolsbin/subfinder.exe (Windows)
    - toolsbin/subfinder (Linux/Docker)
    - hoặc 'subfinder' trong PATH
    """
    base = Path(__file__).resolve().parent.parent / "toolsbin"
    for cand in ("subfinder.exe", "subfinder"):
        p = base / cand
        if p.exists():
            return str(p)
    return "subfinder"  # fallback PATH


class SubfinderTool(BaseTool):
    def run(self, data: ToolInput) -> ToolDataOutputScan:
        print("[*] Running SubfinderTool...")
        output = ToolDataOutputScan()

        domain = (data.domain or "").strip()
        if not domain:
            print(" Không có domain đầu vào.")
            return output

        cmd: List[str] = [
            _resolve_subfinder_cmd(),
            "-d", domain,
            "-silent",
            "-all",        # bật tất cả nguồn để đầy đủ (có thể bỏ nếu muốn nhanh hơn)
        ]

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=True
            )
            lines = [ln.strip() for ln in (result.stdout or "").splitlines() if ln.strip()]
            subdomains = sorted(set(lines))  # dedupe + sort gọn gàng
            output.subdomains = subdomains
            print(f"[✓] Subfinder tìm được {len(subdomains)} subdomain.")
        except FileNotFoundError:
            print(" Không tìm thấy 'subfinder'. Hãy đặt binary vào toolsbin/ hoặc cài vào PATH.")
        except subprocess.CalledProcessError as e:
            print("[-] Lỗi khi chạy subfinder:", e)

        return output

    def name(self):
        return "Subfinder"


# =============== Local test ===============
if __name__ == "__main__":
    import sys
    domain = sys.argv[1] if len(sys.argv) > 1 else "testphp.vulnweb.com"

    tool = SubfinderTool()
    res = tool.run(ToolInput(domain=domain))

    subs = res.subdomains or []
    print(f"\n--- SUBFINDER RESULT ---")
    print(f"Domain: {domain}")
    print(f"Total: {len(subs)}")
    for s in subs[:50]:
        print("-", s)
    if len(subs) > 50:
        print(f"... (+{len(subs)-50} more)")
