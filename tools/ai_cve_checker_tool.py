# tools/ai_cve_checker_tool.py
import sys
import os
import json
import re
from pathlib import Path
from typing import Dict, List, Optional

import requests
import google.generativeai as genai
from openpyxl import Workbook
from openpyxl.styles import Font, Alignment

# Cho phép import module trong project
sys.path.append(str(Path(__file__).resolve().parent.parent))
from tools.base_tool import BaseTool
from tool_data_input import ToolInput
from tool_data_output import ToolDataOutputAttack


class AiCveCheckerTool(BaseTool):
    """
    Lấy CVE chỉ từ OSV.dev theo "công nghệ" detect được (httpx/katana), sau đó nhờ Gemini tóm tắt.
    - Không fallback NVD.
    - Không kiểm tra GOOGLE_API_KEY trong module (giả định đã cấu hình ở main.py).
    - Có thể chạy độc lập: __main__ sẽ tự load .env và genai.configure().
    """

    # ====== Cấu hình resolver OSV (tích hợp ngay trong file này) ======
    UBUNTU_LTS_ECOS = ["Ubuntu:24.04:LTS", "Ubuntu:22.04:LTS", "Ubuntu:20.04:LTS",
                       "Ubuntu:18.04:LTS", "Ubuntu:16.04:LTS", "Ubuntu:14.04:LTS"]
    DEBIAN_ECOS = ["Debian:12", "Debian:11", "Debian:10"]
    ALPINE_ECOS = ["Alpine:v3.20", "Alpine:v3.19", "Alpine:v3.18", "Alpine:v3.17",
                   "Alpine:v3.16", "Alpine:v3.15", "Alpine:v3.14"]

    # Map upstream phổ biến
    UPSTREAM_MAP: Dict[str, str] = {
        # npm
        "jquery": "npm", "react": "npm", "vue": "npm", "angular": "npm",
        "lodash": "npm", "bootstrap": "npm", "moment": "npm",
        # PyPI
        "django": "PyPI", "flask": "PyPI", "requests": "PyPI", "numpy": "PyPI",
        # Maven
        "log4j": "Maven", "log4j-core": "Maven", "spring-core": "Maven", "guava": "Maven",
        "commons-collections": "Maven", "commons-io": "Maven",
        # Go
        "gin": "Go", "cobra": "Go",
        # Ruby
        "rails": "RubyGems", "nokogiri": "RubyGems",
    }

    # Nhóm thường là gói do distro đóng sẵn (thử theo distro trước)
    DISTRO_FIRST: set = {
        "nginx", "openssl", "php", "apache", "httpd", "apache2",
        "mysql", "mariadb", "postgresql", "redis", "memcached"
    }

    def name(self) -> str:
        return "AiCveCheckerTool"

    # -------------------------- Public API -------------------------- #
    def run(self, data: ToolInput, report_dir: Optional[Path] = None) -> ToolDataOutputAttack:
        print("[*] Running AiCveCheckerTool...")
        output = ToolDataOutputAttack()

        # Thu thập danh sách công nghệ duy nhất
        tech_set = set()
        for techs in (data.tech_detect or {}).values():
            tech_set.update(techs or [])
        tech_list = sorted(tech_set)

        if not tech_list:
            print("⚠️ Không có công nghệ nào để phân tích (tech_detect rỗng).")
            return output

        print(f"[✓] Check CVE {len(tech_list)} công nghệ...")

        cve_summary: Dict[str, dict] = {}
        risk_ranking: Dict[str, int] = {}
        migration_recommendations: Dict[str, str] = {}

        for tech in tech_list:
            result = self._analyze_tech(tech)
            cve_summary[tech] = result
            if isinstance(result, dict):
                rs = result.get("risk_score", 0)
                try:
                    rs = int(rs)
                except Exception:
                    rs = 0
                rs = max(0, min(100, rs))
                risk_ranking[tech] = rs
                rec = result.get("recommendation")
                if isinstance(rec, str) and rec.strip():
                    migration_recommendations[tech] = rec.strip()

        result_all = {
            "known_cves": cve_summary,
            "risk_ranking": sorted(
                [{"tech": t, "risk_score": s} for t, s in risk_ranking.items()],
                key=lambda x: x["risk_score"],
                reverse=True
            ),
            "migration_recommendation": migration_recommendations
        }

        # Ghi ra file
        base_dir = Path(__file__).resolve().parent.parent
        result_dir = report_dir or (base_dir / "test_results")
        result_dir.mkdir(parents=True, exist_ok=True)

        json_path = result_dir / "ai_cve_summary.json"
        excel_path = result_dir / "ai_cve_summary.xlsx"

        json_path.write_text(json.dumps(result_all, ensure_ascii=False, indent=2), encoding="utf-8")
        self._export_to_excel(result_all, excel_path)

        print(f"[✓] Ghi kết quả JSON: {json_path}")
        print(f"[✓] Xuất Excel báo cáo: {excel_path}")

        output.ai_cve_info = result_all
        return output

    # -------------------------- Internals -------------------------- #
    def _analyze_tech(self, tech: str) -> dict:
        # 1) Lấy CVE-ID từ OSV.dev bằng resolver tích hợp
        cve_ids = self._resolve_osv_ids(tech)
        if not cve_ids:
            return {"cves": [], "risk_score": 0, "recommendation": "Không tìm thấy CVE từ OSV"}

        # 2) Gọi Gemini (API key đã được cấu hình ở main.py; nếu chạy độc lập, xem __main__)
        model = genai.GenerativeModel("gemini-1.5-flash")
        prompt = (
            f"Bạn là chuyên gia an ninh mạng. Công nghệ: \"{tech}\".\n"
            f"Tôi tìm được các lỗ hổng từ OSV.dev:\n{', '.join(cve_ids)}\n\n"
            f"Viết bằng tiếng Việt. Trả về JSON hợp lệ (double quotes) đúng mẫu:\n"
            "{\n"
            "  \"cves\": [\n"
            "    { \"CVE-ID\": \"...\", \"desc\": \"...\", \"severity\": \"low|medium|high\", \"fixed_in\": \"...\" }\n"
            "  ],\n"
            "  \"risk_score\": 0,\n"
            "  \"recommendation\": \"...\"\n"
            "}\n"
            "Không thêm text ngoài JSON."
        )

        try:
            resp = model.generate_content(prompt)
            raw = (getattr(resp, "text", "") or "").strip()
            m = re.search(r"\{[\s\S]*\}", raw)
            if not m:
                return {"error": "No JSON object found", "raw": raw}
            obj = json.loads(m.group(0))
            rs = obj.get("risk_score", 0)
            try:
                rs = int(rs)
            except Exception:
                rs = 0
            obj["risk_score"] = max(0, min(100, rs))
            # Giới hạn CVE nếu AI trả quá dài
            if isinstance(obj.get("cves"), list) and len(obj["cves"]) > 20:
                obj["cves"] = obj["cves"][:20]
            return obj
        except Exception as e:
            # fallback: vẫn trả danh sách ID từ OSV, không có mô tả
            return {
                "cves": [{"CVE-ID": cid, "desc": "", "severity": "", "fixed_in": ""} for cid in cve_ids[:20]],
                "risk_score": 0,
                "recommendation": f"Lỗi AI: {e}"
            }

    # ====== Resolver OSV (tích hợp) ======
    def _post_osv(self, payload: dict, timeout: int = 12) -> List[str]:
        try:
            r = requests.post("https://api.osv.dev/v1/query", json=payload, timeout=timeout)
            if r.status_code != 200:
                return []
            data = r.json() or {}
            vulns = data.get("vulns") or []
            ids = [v.get("id") for v in vulns if v.get("id")]
            # Ưu tiên CVE-*, sau đó theo thứ tự chữ
            ids = sorted(set(ids), key=lambda x: (not str(x).startswith("CVE-"), str(x)))
            return ids
        except Exception:
            return []

    def _parse_name_version(self, raw: str) -> tuple[Optional[str], Optional[str]]:
        s = raw.replace(":", " ").replace("/", " ").strip()
        m = re.match(r"(?P<name>[A-Za-z0-9._-]+)[^\d]*(?P<ver>\d[\w.-]*)", s)
        if not m:
            name = s.split()[0] if s else None
            return name, None
        return m.group("name"), m.group("ver")

    def _to_minor(self, ver: Optional[str]) -> Optional[str]:
        if not ver:
            return None
        ver_norm = ".".join(p for p in re.split(r"[^\d]+", ver) if p)
        m = re.match(r"(\d+)\.(\d+)", ver_norm)
        return f"{m.group(1)}.{m.group(2)}" if m else None

    def _build_payloads_upstream(self, name: str, ver: Optional[str], ecosystem: str) -> List[dict]:
        payloads = []
        if ver:
            payloads.append({"package": {"name": name, "ecosystem": ecosystem}, "version": ver})
            minor = self._to_minor(ver)
            if minor and minor != ver:
                payloads.append({"package": {"name": name, "ecosystem": ecosystem}, "version": minor})
        payloads.append({"package": {"name": name, "ecosystem": ecosystem}})
        return payloads

    def _build_payloads_distro(self, name: str, ver: Optional[str]) -> List[dict]:
        ecosystems = self.UBUNTU_LTS_ECOS + self.DEBIAN_ECOS + self.ALPINE_ECOS
        payloads = []
        if ver:
            for eco in ecosystems:
                payloads.append({"package": {"name": name, "ecosystem": eco}, "version": ver})
            minor = self._to_minor(ver)
            if minor and minor != ver:
                for eco in ecosystems:
                    payloads.append({"package": {"name": name, "ecosystem": eco}, "version": minor})
        for eco in ecosystems:
            payloads.append({"package": {"name": name, "ecosystem": eco}})
        return payloads

    def _normalize_pkg_candidates(self, lo_name: str) -> List[str]:
        if lo_name in {"apache", "httpd", "apache2"}:
            return ["apache2", "httpd"]
        if lo_name in {"php", "php5", "php7"}:
            return ["php", "php5"]
        return [lo_name]

    def _resolve_osv_ids(self, tech: str) -> List[str]:
        """
        Nhận chuỗi 'tech' (vd: 'Nginx:1.19.0', 'PHP:5.6.40', 'jQuery 1.9.1', 'Ubuntu', 'DreamWeaver')
        -> trả về danh sách ID lỗ hổng từ OSV (ưu tiên CVE-*). Chỉ dùng OSV, không fallback NVD.
        """
        name, ver = self._parse_name_version(tech)
        if not name:
            return []
        lo = (name or "").lower()

        # Loại bỏ chuỗi không có nghĩa với OSV
        if lo in {"ubuntu", "windows", "macos", "debian", "alpine"}:
            return []  # cần package cụ thể
        if lo in {"dreamweaver", "photoshop", "illustrator"}:
            return []  # proprietary → thường không có trong OSV

        # 1) Nếu là upstream đã biết → thử upstream trước
        if lo in self.UPSTREAM_MAP:
            ecos = self.UPSTREAM_MAP[lo]
            for p in self._build_payloads_upstream(lo, ver, ecos):
                ids = self._post_osv(p)
                if ids:
                    return ids
            # upstream không ra → thử như distro package
            for pkg in self._normalize_pkg_candidates(lo):
                for p in self._build_payloads_distro(pkg, ver):
                    ids = self._post_osv(p)
                    if ids:
                        return ids
            return []

        # 2) Nếu là phần mềm thường là distro package → thử distro trước
        if lo in self.DISTRO_FIRST:
            for pkg in self._normalize_pkg_candidates(lo):
                for p in self._build_payloads_distro(pkg, ver):
                    ids = self._post_osv(p)
                    if ids:
                        return ids
            # Dự phòng: thử upstream phổ biến (đôi khi có artifact trùng tên)
            for eco in ["npm", "PyPI", "Maven", "Go", "RubyGems", "NuGet", "Packagist"]:
                for p in self._build_payloads_upstream(lo, ver, eco):
                    ids = self._post_osv(p)
                    if ids:
                        return ids
            return []

        # 3) Không rõ → thử upstream phổ biến, rồi tới distro
        for eco in ["npm", "PyPI", "Maven", "Go", "RubyGems", "NuGet", "Packagist"]:
            for p in self._build_payloads_upstream(lo, ver, eco):
                ids = self._post_osv(p)
                if ids:
                    return ids

        for pkg in self._normalize_pkg_candidates(lo):
            for p in self._build_payloads_distro(pkg, ver):
                ids = self._post_osv(p)
                if ids:
                    return ids

        return []

    # ====== Xuất Excel ======
    def _export_to_excel(self, data: dict, path: Path):
        wb = Workbook()
        ws = wb.active
        ws.title = "AI CVE Report"

        headers = ["Công nghệ", "CVE-ID", "Mức độ", "Mô tả", "Bản vá", "Link OSV", "Link NVD", "Điểm rủi ro", "Khuyến nghị"]
        ws.append(headers)
        for cell in ws[1]:
            cell.font = Font(bold=True)
            cell.alignment = Alignment(horizontal="center")

        known_cves = data.get("known_cves", {}) or {}
        risk_map = {item["tech"]: item["risk_score"] for item in (data.get("risk_ranking") or [])}
        rec_map = data.get("migration_recommendation", {}) or {}

        for tech, info in known_cves.items():
            cves = (info or {}).get("cves", [])
            if isinstance(cves, list) and cves:
                for cve in cves:
                    cve_id = cve.get("CVE-ID", "")
                    osv_link = f"https://osv.dev/vulnerability/{cve_id}" if cve_id else ""
                    nvd_link = f"https://nvd.nist.gov/vuln/detail/{cve_id}" if cve_id.startswith("CVE-") else ""
                    ws.append([
                        tech,
                        cve_id,
                        cve.get("severity", ""),
                        cve.get("desc", ""),
                        cve.get("fixed_in", ""),
                        osv_link,
                        nvd_link,
                        risk_map.get(tech, ""),
                        rec_map.get(tech, "")
                    ])
            else:
                ws.append([tech, "", "", "Không có CVE", "", "", "", risk_map.get(tech, ""), rec_map.get(tech, "")])

        # Auto-width cột
        for col in ws.columns:
            max_len = max(len(str(cell.value or "")) for cell in col)
            ws.column_dimensions[col[0].column_letter].width = min(max_len + 2, 80)

        path.parent.mkdir(parents=True, exist_ok=True)
        wb.save(path)


# ====== TEST MODULE (chạy độc lập) ======
if __name__ == "__main__":
    # Khi chạy độc lập, tự load .env và cấu hình Gemini
    try:
        from dotenv import load_dotenv
        env_path = Path(__file__).resolve().parent.parent / ".env"
        load_dotenv(dotenv_path=env_path)
        genai.configure(api_key=os.getenv("GOOGLE_API_KEY"))
    except Exception:
        pass

    dummy = ToolInput(tech_detect={
        "http://testphp.vulnweb.com": [
            "DreamWeaver",
            "Nginx:1.19.0",
            "PHP:5.6.40",
            "Ubuntu"
        ]
    })

    tool = AiCveCheckerTool()
    base_dir = Path(__file__).resolve().parent.parent
    out_dir = base_dir / "test_ai_osv"
    out_dir.mkdir(parents=True, exist_ok=True)

    result = tool.run(dummy, report_dir=out_dir)
    print(json.dumps(result.ai_cve_info, ensure_ascii=False, indent=2))
