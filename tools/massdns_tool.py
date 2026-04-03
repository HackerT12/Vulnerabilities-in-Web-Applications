import sys
import re
import subprocess
import platform
import shutil
import socket
from pathlib import Path

# import project deps
sys.path.append(str(Path(__file__).resolve().parent.parent))
from tools.base_tool import BaseTool
from tool_data_input import ToolInput
from tool_data_output import ToolDataOutputScan


# ----------------- Helpers -----------------
def _resolve_massdns_native() -> str | None:
    base = Path(__file__).resolve().parent.parent / "toolsbin"
    candidates = [base / "massdns.exe", base / "massdns"]
    path_bin = shutil.which("massdns")
    if path_bin:
        candidates.append(Path(path_bin))

    is_windows = platform.system().lower().startswith("win")
    for p in candidates:
        p = Path(p)
        if not p.exists():
            continue
        if is_windows and p.suffix.lower() != ".exe":
            continue  # skip ELF on Windows
        return str(p)
    if not is_windows and path_bin:
        return path_bin
    return None


def _has_wsl() -> bool:
    return platform.system().lower().startswith("win") and shutil.which("wsl") is not None


def _to_wsl_path(p: Path) -> str:
    p = p.resolve()
    # try wslpath
    try:
        r = subprocess.run(["wsl", "wslpath", "-a", str(p)], capture_output=True, text=True, timeout=5)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except Exception:
        pass
    # fallback simple mapping
    return f"/mnt/{p.drive[0].lower()}{p.as_posix()[2:]}" if p.drive else p.as_posix()


def _resolve_dnsx_cmd() -> str | None:
    base = Path(__file__).resolve().parent.parent / "toolsbin"
    for cand in ("dnsx.exe", "dnsx"):
        p = base / cand
        if p.exists():
            return str(p)
    return shutil.which("dnsx")


def _parse_massdns_simple(path: Path):
    """Parse file massdns -o S: 'domain. A 1.2.3.4' hoặc 'domain. AAAA ::1'."""
    ip4 = re.compile(r"^([A-Za-z0-9\.-]+)\.\s+A\s+(\d+\.\d+\.\d+\.\d+)$")
    ip6 = re.compile(r"^([A-Za-z0-9\.-]+)\.\s+AAAA\s+([0-9a-fA-F:]+)$")
    ips = set()
    mapping = {}
    try:
        with path.open("r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                m4 = ip4.match(s)
                m6 = ip6.match(s)
                if m4:
                    d, ip = m4.group(1), m4.group(2)
                elif m6:
                    d, ip = m6.group(1), m6.group(2)
                else:
                    continue
                ips.add(ip)
                mapping[d] = ip  # giữ IP cuối nếu nhiều
    except FileNotFoundError:
        pass
    return sorted(ips), mapping


def _parse_dnsx_a(text: str):
    """Parse 'dnsx -silent -a' -> mỗi dòng 'domain ip'."""
    ips = set()
    mapping = {}
    for line in (text or "").splitlines():
        s = line.strip()
        if not s or " " not in s:
            continue
        parts = s.split()
        if len(parts) < 2:
            continue
        domain, ip = parts[0], parts[-1]
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip) or ":" in ip:
            ips.add(ip)
            mapping[domain.rstrip(".")] = ip
    return sorted(ips), mapping


# ----------------- Tool -----------------
class MassdnsTool(BaseTool):
    def name(self):
        return "Massdns"

    def run(self, data: ToolInput) -> ToolDataOutputScan:
        print("[*] Running MassdnsTool...")
        out = ToolDataOutputScan()

        hosts = data.resolved_subdomains or []
        if not hosts:
            print(" Không có subdomain sống để resolve.")
            return out

        # Clean -> hostname + '.' (khuyến nghị massdns)
        targets = []
        for h in hosts:
            h = (h or "").strip()
            if h.startswith("http://"):
                h = h[7:]
            elif h.startswith("https://"):
                h = h[8:]
            h = h.split("/")[0]
            if h and not h.endswith("."):
                h += "."
            if h:
                targets.append(h)

        base_dir = Path(__file__).resolve().parent.parent
        result_dir = base_dir / "test_results"
        wordlist_dir = base_dir / "wordlists"
        result_dir.mkdir(parents=True, exist_ok=True)

        input_path = result_dir / "massdns_input.txt"
        output_path = result_dir / "massdns_output.txt"
        resolvers = wordlist_dir / "resolvers.txt"

        if not resolvers.exists():
            print(f" Không tìm thấy resolver list: {resolvers}")
            return out

        input_path.write_text("\n".join(targets), encoding="utf-8")

        # 1) Try native massdns
        mdns = _resolve_massdns_native()
        if mdns:
            try:
                cmd = [mdns, "-r", str(resolvers), "-o", "S", "-w", str(output_path), str(input_path)]
                r = subprocess.run(cmd, capture_output=True, text=True)
                if r.returncode != 0:
                    print(" massdns(native) trả mã lỗi:", (r.stderr or "").strip()[:300])
                ips, m = _parse_massdns_simple(output_path)
                if ips:
                    out.resolved_ips = ips
                    out.resolved_ip_map = m
                    print(f"[✓] Resolve bằng massdns (native): {len(ips)} IP.")
                    return out
            except OSError as e:
                # lỗi kiến trúc (WinError 193/216) → bỏ qua, thử WSL
                print(f"ℹ️ massdns(native) không chạy: {e}")

        # 2) Try WSL massdns (Windows only)
        if _has_wsl():
            try:
                # Ưu tiên 'massdns' trong WSL PATH; nếu không có, thử '~/massdns/bin/massdns'
                wsl_bin = ["wsl", "massdns"]
                r_test = subprocess.run(wsl_bin + ["-h"], capture_output=True, text=True)
                if r_test.returncode != 0:
                    wsl_bin = ["wsl", "~/massdns/bin/massdns"]

                cmd = wsl_bin + [
                    "-r", _to_wsl_path(resolvers),
                    "-o", "S",
                    "-w", _to_wsl_path(output_path),
                    _to_wsl_path(input_path),
                ]
                r = subprocess.run(cmd, capture_output=True, text=True)
                if r.returncode != 0:
                    print(" massdns(WSL) trả mã lỗi:", (r.stderr or "").strip()[:300])
                ips, m = _parse_massdns_simple(output_path)
                if ips:
                    out.resolved_ips = ips
                    out.resolved_ip_map = m
                    print(f"[✓] Resolve bằng massdns (WSL): {len(ips)} IP.")
                    return out
            except Exception as e:
                print(f" massdns(WSL) không chạy: {e}")

        # 3) Fallback dnsx
        dnsx = _resolve_dnsx_cmd()
        if dnsx:
            try:
                r = subprocess.run(
                    [dnsx, "-silent", "-a"],
                    input="".join(h.rstrip(".") + "\n" for h in targets),
                    capture_output=True,
                    text=True,
                    check=True
                )
                ips, m = _parse_dnsx_a(r.stdout or "")
                if ips:
                    out.resolved_ips = ips
                    out.resolved_ip_map = m
                    print(f"[✓] Resolve bằng dnsx: {len(ips)} IP.")
                    return out
            except Exception as e:
                print(f" dnsx không chạy: {e}")

        # 4) Fallback socket
        ips = set()
        m = {}
        for host_dot in targets:
            host = host_dot.rstrip(".")
            try:
                _n, _a, ip_list = socket.gethostbyname_ex(host)
                if ip_list:
                    ip = ip_list[-1]
                    ips.add(ip)
                    m[host] = ip
            except Exception:
                continue
        out.resolved_ips = sorted(ips)
        out.resolved_ip_map = m
        print(f"[✓] Resolve bằng socket: {len(out.resolved_ips)} IP.")
        return out


# ----------------- Local test -----------------
if __name__ == "__main__":
    fake = [
        "http://testphp.vulnweb.com/",
        "https://www.google.com/",
        "www.facebook.com",
    ]
    data = ToolInput(domain="example.com", resolved_subdomains=fake)
    res = MassdnsTool().run(data)

    print("\n🎯 List IP resolve được:")
    print(res.resolved_ips or [])
    print("\n🎯 Mapping subdomain -> IP:")
    for sub, ip in (res.resolved_ip_map or {}).items():
        print(f" - {sub:30} {ip}")
