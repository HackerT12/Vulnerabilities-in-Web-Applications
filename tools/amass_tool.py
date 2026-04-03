import sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parent.parent))

import subprocess
from typing import List
from tools.base_tool import BaseTool
from tool_data_input import ToolInput
from tool_data_output import ToolDataOutputScan


def _resolve_amass_cmd() -> str:
    """
    Tự chọn binary:
    - toolsbin/amass.exe (Windows)
    - toolsbin/amass (Linux/Docker)
    - hoặc 'amass' trong PATH
    """
    base = Path(__file__).resolve().parent.parent / "toolsbin"
    for cand in ("amass.exe", "amass"):
        p = base / cand
        if p.exists():
            return str(p)
    return "amass"  # fallback PATH


class AmassTool(BaseTool):
    def run(self, data: ToolInput) -> ToolDataOutputScan:
        print("[*] Running AmassTool...")
        output = ToolDataOutputScan()

        domain = (data.domain or "").strip()
        if not domain:
            print(" Không có domain đầu vào.")
            return output

        cmd: List[str] = [
            _resolve_amass_cmd(),
            "enum",
            "-passive",
            "-d", domain,
        ]

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=True
            )
            subdomains = result.stdout.strip().splitlines()
            output.subdomains = subdomains
            print(f"[✓] Amass tìm được {len(subdomains)} subdomain.")
        except FileNotFoundError:
            print(" Không tìm thấy 'amass'. Hãy đặt binary vào toolsbin/ hoặc cài vào PATH.")
        except subprocess.CalledProcessError as e:
            print("[-] Lỗi khi chạy amass:", e)

        return output

    def name(self):
        return "Amass"
# =============== Local test ===============
if __name__ == "__main__":
    import sys
    from tool_data_input import ToolInput

    domain = sys.argv[1] if len(sys.argv) > 1 else "testphp.vulnweb.com"
    tool = AmassTool()
    res = tool.run(ToolInput(domain=domain))

    subs = res.subdomains or []
    print(f"\n--- AMASS RESULT ---")
    print(f"Domain: {domain}")
    print(f"Total: {len(subs)}")
    for s in subs[:50]:
        print("-", s)
    if len(subs) > 50:
        print(f"... (+{len(subs)-50} more)")
