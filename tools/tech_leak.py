# tools/ai_cve_checker_tool.py
import sys
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import requests
from openpyxl import Workbook
from openpyxl.styles import Font, Alignment

# Cho phép import module trong project
sys.path.append(str(Path(__file__).resolve().parent.parent))
from tools.base_tool import BaseTool
from tool_data_input import ToolInput
from tool_data_output import ToolDataOutputAttack


class OsvVersionAwareCveCheckerTool(BaseTool):
    """
    OSV-only (không AI, không severity/CVSS):
      - Parse công nghệ/version (vd: "Nginx:1.19.0", "PHP:5.6.40", "jQuery 1.9.1"...)
      - Suy luận ecosystem (upstream/npm/PyPI/Maven... hoặc distro Ubuntu/Debian/Alpine)
      - Query OSV.dev lấy vulnerabilities
      - Tính ảnh hưởng theo phiên bản detect: introduced/fixed ranges
      - KHÔNG ẩn CVE: luôn hiển thị, cột 'Affects Detected?' = Yes/No/Unknown
      - Xuất JSON + Excel (Summary gọn + Details)
    """

    # ---- Cấu hình hiển thị ----
    FILTER_ONLY_AFFECTING = False  # False: hiển thị mọi CVE, gắn Yes/No/Unknown
    # Ưu tiên ecosystem nào (1–3 item) để bảng gọn, dễ đọc:
    PREFERRED_ECOSYSTEMS = ["Ubuntu:16.04:LTS", "Ubuntu:14.04:LTS", "Debian:11"]

    # ---- Danh sách distro để query tăng coverage ----
    UBUNTU_LTS_ECOS = ["Ubuntu:24.04:LTS", "Ubuntu:22.04:LTS", "Ubuntu:20.04:LTS",
                       "Ubuntu:18.04:LTS", "Ubuntu:16.04:LTS", "Ubuntu:14.04:LTS"]
    DEBIAN_ECOS     = ["Debian:12", "Debian:11", "Debian:10"]
    ALPINE_ECOS     = ["Alpine:v3.20", "Alpine:v3.19", "Alpine:v3.18", "Alpine:v3.17",
                       "Alpine:v3.16", "Alpine:v3.15", "Alpine:v3.14"]

    # Upstream ecosystems hay gặp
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

    # Phần mềm thường là distro package (thử distro trước)
    DISTRO_FIRST: set = {
        "nginx", "openssl", "php", "apache", "httpd", "apache2",
        "mysql", "mariadb", "postgresql", "redis", "memcached"
    }

    # ===== Public =====
    def name(self) -> str:
        return "OsvVersionAwareCveCheckerTool"

    def run(self, data: ToolInput, report_dir: Optional[Path] = None) -> ToolDataOutputAttack:
        print("[*] Running OsvVersionAwareCveCheckerTool...")
        output = ToolDataOutputAttack()

        # Gom công nghệ duy nhất
        tech_set = set()
        for techs in (data.tech_detect or {}).values():
            tech_set.update(techs or [])
        tech_list = sorted(tech_set)

        if not tech_list:
            print(" Không có công nghệ nào để phân tích (tech_detect rỗng).")
            return output

        print(f"[✓] Truy vấn OSV.dev cho {len(tech_list)} công nghệ...")

        known_cves: Dict[str, dict] = {}
        risk_ranking: List[Dict[str, int]] = []

        for tech in tech_list:
            name, ver = self._parse_name_version(tech)

            # Query OSV (list object 'vulns')
            raw_vulns = self._resolve_osv_vulns(tech)

            # Chuẩn hoá + tính ảnh hưởng (không ẩn CVE)
            entries = self._normalize_and_mark_entries(raw_vulns, detected_ver=ver or "")

            # risk_score sơ bộ: số CVE "Yes" * 10 (không dùng severity/CVSS)
            yes_count = sum(1 for e in entries if e.get("affects_detected") == "Yes")
            risk_score = min(yes_count * 10, 100)

            known_cves[tech] = {
                "cves": entries,
                "risk_score": risk_score,
                "recommendation": self._auto_recommend(entries)
            }
            risk_ranking.append({"tech": tech, "risk_score": risk_score})

        result_all = {
            "known_cves": known_cves,
            "risk_ranking": sorted(risk_ranking, key=lambda x: x["risk_score"], reverse=True),
            "migration_recommendation": {t: k.get("recommendation", "") for t, k in known_cves.items()}
        }

        # Xuất file
        base_dir = Path(__file__).resolve().parent.parent
        result_dir = report_dir or (base_dir / "test_results")
        result_dir.mkdir(parents=True, exist_ok=True)

        json_path = result_dir / "osv_version_aware_summary.json"
        excel_path = result_dir / "osv_version_aware_summary.xlsx"

        json_path.write_text(json.dumps(result_all, ensure_ascii=False, indent=2), encoding="utf-8")
        self._export_to_excel(result_all, excel_path)

        print(f"[✓] Ghi kết quả JSON: {json_path}")
        print(f"[✓] Xuất Excel báo cáo: {excel_path}")

        output.ai_cve_info = result_all
        return output

    # ===== OSV resolver =====
    def _post_osv(self, payload: dict, timeout: int = 12) -> List[dict]:
        """POST /v1/query và trả về list 'vulns' (đầy đủ object)."""
        try:
            r = requests.post("https://api.osv.dev/v1/query", json=payload, timeout=timeout)
            if r.status_code != 200:
                return []
            data = r.json() or {}
            return data.get("vulns") or []
        except Exception:
            return []

    def _parse_name_version(self, raw: str) -> Tuple[Optional[str], Optional[str]]:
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

    def _resolve_osv_vulns(self, tech: str) -> List[dict]:
        """
        Nhận chuỗi 'tech' → trả list object 'vulns' từ OSV (đã de-dup).
        OSV-only: không gọi nguồn khác.
        """
        name, ver = self._parse_name_version(tech)
        if not name:
            return []
        lo = name.lower()

        # Bỏ các chuỗi không có ý nghĩa với OSV
        if lo in {"ubuntu", "windows", "macos", "debian", "alpine"}:
            return []
        if lo in {"dreamweaver", "photoshop", "illustrator"}:
            return []

        seen: set = set()

        # 1) Upstream đã biết → thử upstream trước
        if lo in self.UPSTREAM_MAP:
            ecos = self.UPSTREAM_MAP[lo]
            for p in self._build_payloads_upstream(lo, ver, ecos):
                vulns = self._post_osv(p)
                if vulns:
                    return self._dedup_vulns(vulns, seen)

            # upstream không ra → thử như distro package
            for pkg in self._normalize_pkg_candidates(lo):
                for p in self._build_payloads_distro(pkg, ver):
                    vulns = self._post_osv(p)
                    if vulns:
                        return self._dedup_vulns(vulns, seen)
            return []

        # 2) Phần mềm thường là distro package → thử distro trước
        if lo in self.DISTRO_FIRST:
            for pkg in self._normalize_pkg_candidates(lo):
                for p in self._build_payloads_distro(pkg, ver):
                    vulns = self._post_osv(p)
                    if vulns:
                        return self._dedup_vulns(vulns, seen)
            # dự phòng: thử upstream phổ biến
            for eco in ["npm", "PyPI", "Maven", "Go", "RubyGems", "NuGet", "Packagist"]:
                for p in self._build_payloads_upstream(lo, ver, eco):
                    vulns = self._post_osv(p)
                    if vulns:
                        return self._dedup_vulns(vulns, seen)
            return []

        # 3) Không rõ → thử upstream phổ biến, rồi distro
        for eco in ["npm", "PyPI", "Maven", "Go", "RubyGems", "NuGet", "Packagist"]:
            for p in self._build_payloads_upstream(lo, ver, eco):
                vulns = self._post_osv(p)
                if vulns:
                    return self._dedup_vulns(vulns, seen)

        for pkg in self._normalize_pkg_candidates(lo):
            for p in self._build_payloads_distro(pkg, ver):
                vulns = self._post_osv(p)
                if vulns:
                    return self._dedup_vulns(vulns, seen)

        return []

    def _dedup_vulns(self, vulns: List[dict], seen: set) -> List[dict]:
        out = []
        for v in vulns:
            vid = v.get("id")
            if not vid or vid in seen:
                continue
            seen.add(vid)
            out.append(v)
        return out[:100]

    # ===== Version utils & ảnh hưởng =====
    def _parse_semver_loose(self, s: str) -> List[int]:
        # "1.22.1-9+deb12u2" -> [1,22,1]
        parts = [p for p in re.split(r"[^\d]+", s or "") if p]
        if not parts:
            return []
        return [int(x) for x in parts[:3]]

    def _cmp_version(self, a: str, b: str) -> int:
        va = self._parse_semver_loose(a)
        vb = self._parse_semver_loose(b)
        while len(va) < 3: va.append(0)
        while len(vb) < 3: vb.append(0)
        return (va > vb) - (va < vb)

    def _affects_detected_version(self, detected_ver: str, aff: dict) -> Tuple[str, str, str]:
        """
        Trả về ("Yes"/"No"/"Unknown", introduced, fixed) theo OSV ranges/events & phiên bản phát hiện.
        - Yes nếu tồn tại khoảng [introduced, fixed) chứa detected_ver.
        - Nếu chỉ introduced (không fixed): Yes nếu detected_ver >= introduced.
        - Nếu chỉ fixed (không introduced): Yes nếu detected_ver < fixed.
        - Nếu không có mốc rõ ràng → Unknown (không gán Yes).
        """
        det = (detected_ver or "").strip()
        if not det:
            return "Unknown", "", ""

        # Duyệt từng range độc lập, tôn trọng thứ tự events
        for r in (aff.get("ranges") or []):
            events = r.get("events") or []
            current_intro = None  # None = -∞
            for ev in events:
                if "introduced" in ev:
                    intro = ev["introduced"]
                    current_intro = None if intro == "0" else intro
                if "fixed" in ev:
                    fx = ev["fixed"]
                    lower_ok = True if current_intro is None else (self._cmp_version(det, current_intro) >= 0)
                    upper_ok = (self._cmp_version(det, fx) < 0)
                    if lower_ok and upper_ok:
                        return "Yes", ("" if current_intro is None else current_intro), fx
                    current_intro = None  # kết thúc đoạn

            # Nếu còn đoạn mở [current_intro, +∞)
            if current_intro is not None:
                if self._cmp_version(det, current_intro) >= 0:
                    return "Yes", current_intro, ""

            # Trường hợp chỉ có fixed (không introduced)
            only_fixed = [ev.get("fixed") for ev in events if "fixed" in ev]
            if only_fixed and all(("introduced" not in ev) for ev in events):
                min_fx = sorted(only_fixed, key=lambda x: self._parse_semver_loose(x) or [999])[0]
                if self._cmp_version(det, min_fx) < 0:
                    return "Yes", "", min_fx

        # Không đủ dữ liệu -> Unknown
        return "Unknown", "", ""

    def _preferred_id(self, v: dict) -> str:
        vid = v.get("id", "")
        for a in (v.get("aliases") or []):
            if str(a).startswith("CVE-"):
                return a
        return vid

    def _fixed_versions(self, v: dict) -> List[str]:
        fixed = []
        for aff in v.get("affected", []) or []:
            for r in aff.get("ranges", []) or []:
                for ev in r.get("events", []) or []:
                    fx = ev.get("fixed")
                    if fx:
                        fixed.append(fx)
        return sorted(set(fixed))

    def _normalize_and_mark_entries(self, vulns: List[dict], detected_ver: str) -> List[dict]:
        """
        Đưa OSV 'vulns' về dạng gọn; không ẩn CVE. Đặt Affects = Yes/No/Unknown.
        Chọn hiển thị 1 ecosystem ưu tiên (để bảng gọn).
        """
        entries: List[dict] = []
        prefer_ecos = self.PREFERRED_ECOSYSTEMS

        for v in (vulns or []):
            pid = self._preferred_id(v)

            # chọn 1 affected theo ecosystem ưu tiên (nếu có)
            chosen_eco = ""
            chosen_aff = None
            for aff in v.get("affected", []) or []:
                eco = (aff.get("package") or {}).get("ecosystem") or ""
                if eco in prefer_ecos:
                    chosen_eco = eco
                    chosen_aff = aff
                    break
            if not chosen_aff:
                affs = v.get("affected", []) or []
                if affs:
                    chosen_aff = affs[0]
                    chosen_eco = (chosen_aff.get("package") or {}).get("ecosystem") or ""

            # xác định ảnh hưởng (siết chặt)
            status = "Unknown"
            introduced = fixed = ""
            if chosen_aff:
                status, introduced, fixed = self._affects_detected_version(detected_ver, chosen_aff)

            # Nếu bật filter-only và không ảnh hưởng -> bỏ (mặc định: False)
            if self.FILTER_ONLY_AFFECTING and status != "Yes":
                continue

            # min fixed trong toàn bộ bản ghi (nếu có)
            fixed_list = self._fixed_versions(v)
            min_fixed = ""
            if fixed_list:
                min_fixed = sorted(
                    fixed_list,
                    key=lambda x: self._parse_semver_loose(x) or [999]
                )[0]

            # mô tả ngắn (ưu tiên summary)
            desc = v.get("summary") or (v.get("details", "")[:300] if v.get("details") else "")

            entries.append({
                "id": pid,
                "summary": desc,
                "affects_detected": status,  # Yes/No/Unknown
                "introduced": introduced,
                "fixed": fixed,
                "min_fixed": min_fixed,
                "ecosystem_shown": chosen_eco,
                "osv_link": f"https://osv.dev/vulnerability/{v.get('id')}" if v.get("id") else "",
                "nvd_link": f"https://nvd.nist.gov/vuln/detail/{pid}" if str(pid).startswith("CVE-") else ""
            })

        return entries

    # ===== Recommendation (không AI) =====
    def _auto_recommend(self, entries: List[dict]) -> str:
        yes_fixed = [e.get("min_fixed") for e in entries or [] if e.get("affects_detected") == "Yes" and e.get("min_fixed")]
        yes_fixed = sorted(set(yes_fixed))
        if yes_fixed:
            return f"Nâng cấp ít nhất lên bản đã vá (>= {yes_fixed[0]}) hoặc mới hơn; kiểm tra tương thích và triển khai nhanh."
        yes_count = sum(1 for e in entries or [] if e.get("affects_detected") == "Yes")
        if yes_count:
            return "Theo dõi bản vá từ nhà phân phối; hạn chế bề mặt tấn công (WAF, rate limit) cho đến khi cập nhật."
        if entries:
            return "Chưa đủ dữ liệu về range; xem chi tiết từng CVE và xác minh theo môi trường thực tế."
        return "Không tìm thấy CVE từ OSV cho công nghệ này."

    # ===== Export Excel (2 sheet: Summary + Details) =====
    def _export_to_excel(self, data: dict, path: Path):
        wb = Workbook()

        # Sheet 1: Summary (gọn)
        ws = wb.active
        ws.title = "Summary"
        headers = ["Công nghệ", "CVE", "Affects Detected?", "Min Fixed", "Ecosystem", "OSV", "NVD", "Khuyến nghị"]
        ws.append(headers)
        for c in ws[1]:
            c.font = Font(bold=True)
            c.alignment = Alignment(horizontal="center", vertical="center")

        known = data.get("known_cves", {}) or {}
        for tech, info in known.items():
            rec = (info or {}).get("recommendation", "")
            entries = (info or {}).get("cves", [])
            if entries:
                for e in entries:
                    ws.append([
                        tech,
                        e.get("id",""),
                        e.get("affects_detected","Unknown"),
                        e.get("min_fixed",""),
                        e.get("ecosystem_shown",""),
                        e.get("osv_link",""),
                        e.get("nvd_link",""),
                        rec
                    ])
            else:
                ws.append([tech, "", "Unknown", "", "", "", "", rec])

        for col in ws.columns:
            max_len = max(len(str(cell.value or "")) for cell in col)
            ws.column_dimensions[col[0].column_letter].width = min(max(12, max_len + 2), 50)

        # Sheet 2: Details (mô tả ngắn + introduced/fixed nếu có)
        wd = wb.create_sheet("Details")
        headers_d = ["Công nghệ", "CVE", "Mô tả (rút gọn)", "Introduced", "Fixed", "Ecosystem", "OSV", "NVD"]
        wd.append(headers_d)
        for c in wd[1]:
            c.font = Font(bold=True)
            c.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)

        for tech, info in known.items():
            entries = (info or {}).get("cves", [])
            if entries:
                for e in entries:
                    wd.append([
                        tech,
                        e.get("id",""),
                        e.get("summary",""),
                        e.get("introduced",""),
                        e.get("fixed",""),
                        e.get("ecosystem_shown",""),
                        e.get("osv_link",""),
                        e.get("nvd_link",""),
                    ])
            else:
                wd.append([tech, "", "Không có CVE", "", "", "", "", ""])

        path.parent.mkdir(parents=True, exist_ok=True)
        wb.save(path)


# ===== TEST (chạy độc lập) =====
if __name__ == "__main__":
    dummy = ToolInput(tech_detect={
        "http://example.com": [
            "DreamWeaver",
            "Nginx:1.19.0",
            "PHP:5.6.40",
            "Ubuntu",
            "jQuery 1.9.1"
        ]
    })

    tool = OsvVersionAwareCveCheckerTool()
    base_dir = Path(__file__).resolve().parent.parent
    out_dir = base_dir / "test_osv_version_aware"
    out_dir.mkdir(parents=True, exist_ok=True)

    result = tool.run(dummy, report_dir=out_dir)
    print(json.dumps(result.ai_cve_info, ensure_ascii=False, indent=2))
