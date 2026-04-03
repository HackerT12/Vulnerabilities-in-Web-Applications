from dataclasses import dataclass, field
from typing import List, Optional, Dict,Tuple


# ======= Scan Output =======
@dataclass
class FormDetail:
    page_url: str
    action: str
    method: str
    inputs: List[str] = field(default_factory=list)


@dataclass
class ToolDataOutputScan:
    domain: Optional[str] = None                             # Domain chính
    subdomains: List[str] = field(default_factory=list)      # Subdomain (amass, subfinder...)
    resolved_subdomains: List[str] = field(default_factory=list)  # Subdomain có IP thật (dnsx)
    resolved_ip_map: Dict[str, List[str]] = field(default_factory=dict) # Mapping subdomain -> IP
    alive_domains: List[str] = field(default_factory=list)        # Subdomain có HTTP/S phản hồi (httpx)
    resolved_ips: List[str] = field(default_factory=list)        # Tất cả IP resolver được để cho vào nmap
    urls: List[str] = field(default_factory=list)                 # Endpoint thu được từ crawler (katana...)
    alive_endpoints: List[str] = field(default_factory=list)      # Endpoint sống thực sự (httpx lại)
    form_details: List[FormDetail] = field(default_factory=list)  # Thông tin form (nếu có)  
    open_ports: List[Tuple[str, int, str]] = field(default_factory=list)      # List của (ip, port, service)
    port_service_map: Dict[str, List[Tuple[int, str]]] = field(default_factory=dict)     # Dict[ip, List[(port, service)]]
    port_script_output: Dict[str, Dict[int, List[Tuple[str, str]]]] = field(default_factory=dict)  # Dict[ip, Dict[port, List[(section, content)]]]           # Cổng mở (nmap, naabu...)
    scheme_map: Dict[str, str] = field(default_factory=dict)
    cdn_domains: List[str] = field(default_factory=dict)
    tech_detect: Dict[str, List[str]] = field(default_factory=dict)
    # Giải thích trường:
    # subdomains: danh sách subdomain tìm được.
    # resolved_subdomains: subdomain thực sự có IP.
    # resolved_ip_map: mapping subdomain -> IP (nếu lấy từ dnsx -a -resp).
    # alive_domains: subdomain có web thực sự (qua httpx).
    # urls: endpoint/path từ crawl sâu.
    # alive_endpoints: endpoint/path sống thực sự.
    # form_details: các form login/search... nếu có.
    # open_ports: port mở trên asset (nếu cần).




    # Giải thích:
    # resolved_ip_map: mapping domain->IP từ dnsx hoặc massdns nếu cần


# ======= Attack Output =======
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Finding:
    url: str
    vuln_type: str
    severity: str
    owasp_group: str
    tool: str
    param: Optional[str] = ""
    payload: Optional[str] = ""
    description: Optional[str] = ""
    evidence: Optional[str] = ""
    solution: Optional[str] = ""
    timestamp: Optional[str] = ""


@dataclass
class ToolDataOutputAttack:
    findings: List[Finding] = field(default_factory=list)    # Danh sách các phát hiện bảo mật
    ai_cve_info: dict = field(default_factory=dict)          # Nếu có AI phân tích CVE/gợi ý fix
