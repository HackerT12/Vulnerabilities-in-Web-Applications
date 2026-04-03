import argparse
import os
import sys
from datetime import datetime
from pathlib import Path
import time
from urllib.parse import urlparse


from pipeline import run_pipeline, clean_domain
from tool_data_input import ToolInput
from tools.dalfox_tool import DalfoxTool
from attack.a01_access_control import run as run_a01
from attack.a02_cryptographic_failures import run as run_a02
from attack.a05_misconfiguration import run as run_a05


from tools.sqlmap_tool import SqlmapTool
from tools.tech_leak import OsvVersionAwareCveCheckerTool
from tool_data_output import Finding
from report_tool import ReportTool




def load_from_file(path: str) -> list[str]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return [line.strip() for line in f if line.strip()]
    except Exception as e:
        print(f" Lỗi khi đọc file {path}: {e}")
        return []




def save_log(path: str, lines: list[str]):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(lines) if isinstance(lines, list) else str(lines)
    Path(path).write_text(content, encoding="utf-8")
    try:
        line_count = len(lines)
    except TypeError:
        line_count = 1
    print(f"[✓] {datetime.now().strftime('%H:%M:%S')} → Ghi {line_count} dòng vào {path}")




def build_scheme_map(urls: list[str]) -> dict:
    """hostname -> scheme"""
    mp = {}
    for u in urls or []:
        p = urlparse(u)
        if p.hostname and p.scheme:
            mp[p.hostname] = p.scheme
    return mp




def main():
    start_time = time.time()
    BASE_DIR = Path(__file__).resolve().parent
    result_dir = BASE_DIR / "test_results"
    result_dir.mkdir(parents=True, exist_ok=True)


    all_findings: list[Finding] = []


    parser = argparse.ArgumentParser(description="Security Automation Tool")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--domain', help="Domain gốc (ví dụ: example.com)")
    parser.add_argument('--stop-at', default='', help="Tên bước muốn dừng lại trong pipeline (vd: amass, httpx, ffuf)")
    parser.add_argument('--ai-enable', action='store_true')
    parser.add_argument('--ai-enable-key', help="Google API Key để bật tính năng AI")
    parser.add_argument('--custom-script', help="Đường dẫn đến file Python tùy chỉnh (chạy sau recon)")
    parser.add_argument('--report', choices=["excel"], help="Xuất báo cáo findings")
    parser.add_argument(
        "--report-path",
        default="./results",
        help="Thư mục lưu báo cáo (mặc định: /app/results)"
    )
    # Các cờ tấn công OWASP
    parser.add_argument('--at1', action='store_true', help='A01 - Broken Access Control')
    parser.add_argument('--at2', action='store_true', help='A02 - Cryptographic Failures')
    parser.add_argument('--at3', action='store_true', help='A03 - Injection/XSS')
    parser.add_argument('--at4', action='store_true')
    parser.add_argument('--at5', action='store_true', help='A05 - Security Misconfiguration')
    parser.add_argument('--at6', action='store_true', help='A06 - Vulnerable/Outdated Components')


    args = parser.parse_args()


    # AI key
    if args.ai_enable and not (args.ai_enable_key or os.getenv("GOOGLE_API_KEY")):
        print(" Bạn đã bật --ai-enable nhưng không có GOOGLE_API_KEY. Truyền bằng --ai-enable-key hoặc set env.")
        sys.exit(1)
    if args.ai_enable_key:
        env_path = BASE_DIR / ".env"
        with open(env_path, "w", encoding="utf-8") as f:
            f.write(f"GOOGLE_API_KEY={args.ai_enable_key.strip()}")
        print("[✓] Đã tạo file .env với GOOGLE_API_KEY.")
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except Exception:
        pass  # không bắt buộc


    # ===== NHIỀU DOMAIN TỪ FILE =====








    # ===== DOMAIN ĐƠN LẺ =====
    if args.domain:
        domain = clean_domain(args.domain)
        if not domain:
            print(" Domain không hợp lệ.")
            return
        data_input = run_pipeline(domain=domain, result_dir=result_dir, stop_at=args.stop_at)
        # Custom script (tuỳ chọn)
        if args.custom_script:
            script_path = Path(args.custom_script)
            if script_path.exists():
                import importlib.util
                spec = importlib.util.spec_from_file_location("custom_module", str(script_path))
                custom_module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(custom_module)
                if hasattr(custom_module, "run_custom_tool"):
                    print(f"\nChạy custom tool từ {script_path.name}...")
                    custom_module.run_custom_tool(data_input)
                else:
                    print(f"File {script_path.name} không chứa hàm 'run_custom_tool(data_input)'")
            else:
                print(f"Script không tồn tại: {args.custom_script}")


        # Modules
        if args.at1:
            print("\n==> Chạy A01...")
            scheme_map = build_scheme_map(data_input.alive_domains)
            ti = ToolInput(domain=data_input.domain, scheme_map=scheme_map)
            result_a01 = run_a01(ti)
            all_findings.extend(result_a01.findings)
            print(f"Tổng findings A01: {len(result_a01.findings)}")


        if args.at2:
            print("\n==> Chạy A02 - Cryptographic Failures...")
            scheme_map = build_scheme_map(data_input.alive_domains)
            full_input = ToolInput(
                alive_domains=data_input.alive_domains,
                alive_endpoints=data_input.alive_endpoints,
                port_script_output=data_input.port_script_output,
                scheme_map=scheme_map
            )
            result_a02 = run_a02(full_input)
            all_findings.extend(result_a02.findings)
            print(f"[✓] Tổng findings A02: {len(result_a02.findings)}")




        if args.at3:
            print("\n==> Chạy A03... (SQL Injection Blackbox)")
            try:
                a03_sql = SqlmapTool().run(data_input)
            except Exception as e:
                print(f" Lỗi khi chạy SqlmapTool: {e}")
                from tool_data_output import ToolDataOutputAttack
                a03_sql = ToolDataOutputAttack()


            if a03_sql.findings:
                print("\n[BÁO CÁO SQL INJECTION]")
                for i, f in enumerate(a03_sql.findings, 1):
                    print(f"\n--- Finding #{i} ---")
                    print(f"URL: {f.url}\nParam: {f.param}\nPayload: {f.payload}\nSeverity: {f.severity}\nOWASP: {f.owasp_group}\nTool: {f.tool}\nMô tả: {f.description}\nGiải pháp: {f.solution}\nThời gian: {f.timestamp}")
            else:
                print("Không phát hiện SQLi.")


            print("\n==> Chạy A03... (XSS với Dalfox)")
            try:
                a03_xss = DalfoxTool().run(data_input)
            except Exception as e:
                print(f" Lỗi khi chạy DalfoxTool: {e}")
                from tool_data_output import ToolDataOutputAttack
                a03_xss = ToolDataOutputAttack()


            if a03_xss.findings:
                print("\n[BÁO CÁO XSS]")
                for i, f in enumerate(a03_xss.findings, 1):
                    print(f"\n--- Finding #{i} ---")
                    print(f"URL: {f.url}\nParam: {f.param}\nPayload: {f.payload}\nSeverity: {f.severity}\nOWASP: {f.owasp_group}\nTool: {f.tool}\nMô tả: {f.description}\nGiải pháp: {f.solution}\nThời gian: {f.timestamp}")
            else:
                print("Không phát hiện XSS.")


            # luôn extend kể cả khi 1 tool lỗi
            all_findings.extend(a03_sql.findings)
            all_findings.extend(a03_xss.findings)
            sys.stdout.flush()


        if args.at5:
            print("\n==> Chạy A05 – Security Misconfiguration...")
            if not getattr(data_input, "scheme_map", None):
                data_input.scheme_map = build_scheme_map(data_input.alive_domains)
            result_a05 = run_a05(data_input)
            all_findings.extend(result_a05.findings)
            if result_a05.findings:
                print(f"\n=== FINAL FINDINGS (A05) – {len(result_a05.findings)} lỗi ===")
                for i, f in enumerate(result_a05.findings, 1):
                    print(f"\n[{i}] {f.vuln_type} - {f.url}\nSeverity: {f.severity}\nOWASP: {f.owasp_group}\nTool: {f.tool}\nDesc: {f.description}\nEvidence: {f.evidence}\nSolution: {f.solution}\nTime: {f.timestamp}")
            else:
                print(" Không phát hiện lỗ hổng A05.")


        if args.at6:
            print("\n==> Chạy A06... (Kiểm tra CVE theo công nghệ lộ ra)")
            tool = OsvVersionAwareCveCheckerTool()        
            tool.run(data=data_input, report_dir=result_dir)
    # ===== Report =====
    if args.report == "excel" and all_findings:
        from tool_data_output import ToolDataOutputAttack
        output = ToolDataOutputAttack(findings=all_findings)
        save_path = result_dir / "report_summary.xlsx"
        ReportTool(output).generate_excel_report(str(save_path))
        print(f"Báo cáo Excel đã lưu tại: {save_path}")


        if args.ai_enable:
            print("\n==> Sinh báo cáo AI dễ hiểu cho người không chuyên...")
            try:
                from tools.ai_security_report import generate_report
                generate_report(all_findings, filename="ai_summary.md")
            except Exception as e:
                print("Không thể sinh báo cáo AI:", e)
    end_time = time.time()
    elapsed = end_time - start_time
    print(f"\nThời gian chạy tổng: {elapsed:.2f} giây")






if __name__ == "__main__":
    main()