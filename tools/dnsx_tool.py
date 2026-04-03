import sys
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parent.parent))

import subprocess
from tools.base_tool import BaseTool
from tool_data_input import ToolInput
from tool_data_output import ToolDataOutputScan


def _resolve_dnsx_cmd() -> str:
    """
    Tự chọn binary:
    - toolsbin/dnsx (Linux/Docker)
    - toolsbin/dnsx.exe (Windows)
    - hoặc 'dnsx' trong PATH
    """
    base = Path(__file__).resolve().parent.parent / "toolsbin"
    for cand in ("dnsx", "dnsx.exe"):
        p = base / cand
        if p.exists():
            return str(p)
    return "dnsx"  # fallback PATH


class DnsxTool(BaseTool):
    def run(self, data: ToolInput) -> ToolDataOutputScan:
        print("[*] Running DnsxTool...")
        output = ToolDataOutputScan()

        subs = data.subdomains or []
        if not subs:
            print(" Không có subdomain đầu vào để kiểm tra.")
            return output

        cmd = [
            _resolve_dnsx_cmd(),
            "-silent",          # chỉ in host hợp lệ
            # "-a", "-resp"     # mở nếu muốn lấy kèm IP/response
        ]

        try:
            result = subprocess.run(
                cmd,
                input="\n".join(subs),
                capture_output=True,
                text=True,
                check=True
            )
            lines = [ln.strip() for ln in (result.stdout or "").splitlines() if ln.strip()]
            # dedupe + sort
            resolved = sorted(set(lines))
            output.resolved_subdomains = resolved

            if resolved:
                print(f" Dnsx lọc được {len(resolved)} subdomain DNS sống.")
            else:
                print(" Không có subdomain nào DNS OK.")
        except FileNotFoundError:
            print(" Không tìm thấy 'dnsx'. Hãy đặt binary vào toolsbin/ hoặc cài vào PATH.")
        except subprocess.CalledProcessError as e:
            print("[-] Lỗi khi chạy dnsx:", e)

        return output

    def name(self):
        return "Dnsx"


# ======= Local test =======
if __name__ == "__main__":
    test_subs = ["www.google.com", "www.facebook.com", "notreal.abc.test"]
    data = ToolInput(domain="google.com", subdomains=test_subs)
    result = DnsxTool().run(data)

    print("\n🎯 Subdomain DNS sống:")
    for sub in result.resolved_subdomains or []:
        print(" -", sub)
