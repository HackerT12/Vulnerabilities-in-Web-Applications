# tools/nuclei_tool.py
import sys
import subprocess
import json
from pathlib import Path

# Thêm đường dẫn project
sys.path.append(str(Path(__file__).resolve().parent.parent))

from tools.base_tool import BaseTool
from tool_data_input import ToolInput
from tool_data_output import ToolDataOutputAttack


class NucleiTool(BaseTool):
    def name(self):
        return "Nuclei (WSL)"

    def run(self, data: ToolInput) -> ToolDataOutputAttack:
        output = ToolDataOutputAttack()

        if not data.alive_domains:
            print(" Không có alive_domains để quét.")
            return output

        # Lưu alive_domains ra file bên Windows
        targets_path = Path("alive_domains.txt").absolute()
        targets_path.write_text("\n".join(data.alive_domains), encoding="utf-8")

        # File kết quả JSONL bên Windows
        jsonl_path = Path("nuclei_results.jsonl").absolute()

        # Chuyển sang path dạng WSL
        wsl_targets = f"/mnt/{targets_path.drive.lower().strip(':')}{targets_path.as_posix()[2:]}"
        wsl_jsonl = f"/mnt/{jsonl_path.drive.lower().strip(':')}{jsonl_path.as_posix()[2:]}"

        # Lệnh nuclei chạy trong WSL
        cmd = [
            "wsl", "nuclei",
            "-l", wsl_targets,
            "-severity", "info,low",
            "-jsonl",
            "-jle", wsl_jsonl
        ]

        print(f"[*] Running on WSL: {' '.join(cmd)}")

        # Chạy và in realtime
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for line in process.stdout:
            print(line, end="")
        process.wait()

        # Đọc JSONL và in ra JSON thuần
        if jsonl_path.exists():
            json_lines = [
                json.loads(line)
                for line in jsonl_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            print("\n=== JSON Output ===")
            print(json.dumps(json_lines, indent=2, ensure_ascii=False))
        else:
            print(" Không tìm thấy file kết quả JSONL.")

        return output


if __name__ == "__main__":
    # Test nhanh
    sample_alive = ["https://www.helperplace.com"]
    ti = ToolInput(domain="www.helperplace.com", alive_domains=sample_alive)
    NucleiTool().run(ti)
