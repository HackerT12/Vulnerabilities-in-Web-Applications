from pathlib import Path
from urllib.parse import urlparse


from tool_data_input import ToolInput
from tool_registry import get_tool
from tools.httpx_tool import detect_alive_domains_with_tech, detect_alive_endpoints




def clean_domain(raw: str) -> str:
    parsed = urlparse(raw)
    return parsed.netloc.strip("/") if parsed.scheme else raw.strip("/")




def save_to_file(path: Path, lines: list[str]):
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = lines or []
    with path.open("w", encoding="utf-8") as f:
        f.write("\n".join(lines))
def run_pipeline(domain: str, result_dir: Path, stop_at: str = None) -> ToolInput:
    if stop_at:
        stop_at = stop_at.lower()


    # 1) Amass
    amass_result = get_tool("amass").run(ToolInput(domain=domain))
    save_to_file(result_dir / "amass.txt", amass_result.subdomains)
    if stop_at == "amass":
        return ToolInput(domain=domain, subdomains=amass_result.subdomains)


    # 2) Subfinder
    subfinder_result = get_tool("subfinder").run(ToolInput(domain=domain))
    save_to_file(result_dir / "subfinder.txt", subfinder_result.subdomains)
    if stop_at == "subfinder":
        return ToolInput(domain=domain, subdomains=subfinder_result.subdomains)


    # 3) Gộp subdomains
    combined_subs = sorted(set((amass_result.subdomains or []) + (subfinder_result.subdomains or [])))
    save_to_file(result_dir / "all_subdomains.txt", combined_subs)
    if stop_at in ("subs", "all_subdomains"):
        return ToolInput(domain=domain, subdomains=combined_subs)


    # 4) Dnsx
    dnsx_result = get_tool("dnsx").run(ToolInput(domain=domain, subdomains=combined_subs))
    resolved_subs = dnsx_result.resolved_subdomains or []
    save_to_file(result_dir / "resolved_subdomains.txt", resolved_subs)
    if not resolved_subs:
        print("[~] Không có subdomain nào DNS OK. Fallback: sử dụng domain gốc cho các bước tiếp.")
        resolved_subs = [domain]
    if stop_at == "dnsx":
        return ToolInput(domain=domain, subdomains=combined_subs, resolved_subdomains=resolved_subs)

    massdns_result = get_tool("massdns").run(ToolInput(domain=domain, resolved_subdomains=resolved_subs))
    ips_for_scan = (massdns_result.resolved_ips or []) \
                or (getattr(dnsx_result, "resolved_ips", []) or [])
    save_to_file(result_dir / "resolved_ips.txt", ips_for_scan)

    nmap_result = get_tool("nmap").run(ToolInput(resolved_ips=ips_for_scan)) if ips_for_scan else None
    port_script_output = {}
    if nmap_result:
        save_to_file(result_dir / "open_ports.txt", [str(p) for p in (nmap_result.open_ports or [])])
        if stop_at == "nmap":
            return ToolInput(
                domain=domain,
                subdomains=combined_subs,
                resolved_subdomains=resolved_subs,
                resolved_ips=ips_for_scan,
                open_ports=nmap_result.open_ports or [],
            )
        port_script_output = nmap_result.port_script_output or {}
    else:
        print(" Không có IP từ massdns/dnsx → bỏ qua Nmap.")

    # 7) Httpx (1)
    httpx1_result = detect_alive_domains_with_tech(ToolInput(resolved_subdomains=resolved_subs))
    alive_domains = httpx1_result.alive_domains or []
    save_to_file(result_dir / "alive_domains.txt", alive_domains)
    techs_flat = sorted(set(t for ts in (httpx1_result.tech_detect or {}).values() for t in ts))
    save_to_file(result_dir / "httpx_tech_list.txt", techs_flat)
    if stop_at == "httpx1":
        return ToolInput(
            domain=domain,
            subdomains=combined_subs,
            resolved_subdomains=resolved_subs,
            alive_domains=alive_domains,
            scheme_map=httpx1_result.scheme_map or {},
            cdn_domains=httpx1_result.cdn_domains or [],
            tech_detect=httpx1_result.tech_detect or {},
        )

    # 8) Katana
    katana_result = get_tool("katana").run(ToolInput(alive_domains=alive_domains))
    katana_urls = katana_result.urls or []
    save_to_file(result_dir / "katana_urls.txt", katana_urls)
    if stop_at == "katana":
        return ToolInput(
            domain=domain,
            subdomains=combined_subs,
            resolved_subdomains=resolved_subs,
            alive_domains=alive_domains,
            scheme_map=httpx1_result.scheme_map or {},
            cdn_domains=httpx1_result.cdn_domains or [],
            tech_detect=httpx1_result.tech_detect or {},
            urls=katana_urls,
        )

    # 9) Httpx (2)
    httpx2_result = detect_alive_endpoints(ToolInput(urls=katana_urls))
    alive_endpoints = httpx2_result.alive_endpoints or []
    save_to_file(result_dir / "alive_endpoints.txt", alive_endpoints)

    # Tổng hợp
    return ToolInput(
        domain=domain,
        subdomains=combined_subs,
        resolved_subdomains=resolved_subs,
        resolved_ips=massdns_result.resolved_ips or [],
        open_ports=nmap_result.open_ports if nmap_result else [],
        alive_domains=alive_domains,
        urls=katana_urls,
        alive_endpoints=alive_endpoints,
        cdn_domains=httpx1_result.cdn_domains or [],
        tech_detect=httpx1_result.tech_detect or {},
        scheme_map=httpx1_result.scheme_map or {}, 
        port_script_output=port_script_output,              
    )