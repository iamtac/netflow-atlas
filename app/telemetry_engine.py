from __future__ import annotations

import difflib
import re
from collections import defaultdict
from typing import Any, Dict, List

from app.lookup import format_mac_colon, normalize_mac
from app.models import DeviceRecord

# Built-in MAC OUI Vendor Lookup table (common enterprise networking & server vendors)
_OUI_DB: Dict[str, str] = {
    "005056": "VMware ESXi / Virtual Server",
    "000c29": "VMware Virtual Machine",
    "a4bb6d": "Dell Inc.",
    "b827eb": "Raspberry Pi / IoT",
    "001b54": "Cisco Systems",
    "f4cf7d": "Cisco Systems",
    "001c73": "Arista Networks",
    "001f45": "F5 Networks (BIG-IP)",
    "0001d7": "F5 Networks (BIG-IP)",
    "00090f": "Fortinet Inc.",
    "906cac": "Fortinet Inc.",
    "d4f4be": "Palo Alto Networks",
    "b40c25": "Palo Alto Networks",
    "001c7f": "Check Point Software",
    "00fd45": "HP / Aruba Networks",
    "94f128": "HP / Aruba Networks",
    "3c7c3f": "ASUSTek / Server",
    "a0369f": "Intel Corporation",
}


def lookup_oui(mac: str) -> str:
    raw = normalize_mac(mac)
    if len(raw) >= 6:
        return _OUI_DB.get(raw[:6], "Unknown Vendor")
    return "Invalid MAC"


def parse_syslog_event(raw_line: str) -> Dict[str, str]:
    """Classify real RFC3164/5424 syslog lines & SNMP trap texts into structured alerts."""
    line = raw_line.strip()
    low = line.lower()
    severity = "info"
    category = "SYSLOG"
    if any(k in low for k in ("bgp-5-adjchange", "bgp", "idle", "down", "backward")):
        if "down" in low or "idle" in low or "backward" in low:
            severity, category = "critical", "BGP_TRAP"
        else:
            severity, category = "info", "BGP_TRAP"
    elif "ospf" in low:
        severity = "critical" if ("down" in low or "exstart" in low) else "info"
        category = "OSPF_TRAP"
    elif "eigrp" in low or "dual-5-nbrchange" in low:
        severity = "critical" if "down" in low else "info"
        category = "EIGRP_TRAP"
    elif "link-3-updown" in low or "changed state to down" in low:
        severity = "critical" if "down" in low else "info"
        category = "LINK_TRAP"
    elif "pool" in low or "vip" in low or "member" in low:
        severity = "critical" if ("down" in low or "offline" in low) else "info"
        category = "F5_TRAP"
    elif any(k in low for k in ("deny", "drop", "attack", "waf", "asm", "block")):
        severity, category = "warning", "SECURITY_EVENT"

    host_m = re.match(r"^(?:<\d+>)?(?:\w{3}\s+\d+\s+[\d:]+\s+)?(\S+?)(?:[:\s])", line)
    device = host_m.group(1) if host_m else "unknown"
    return {"severity": severity, "category": category, "device": device, "message": line}


def detect_mac_ip_anomalies(devices: List[DeviceRecord]) -> Dict[str, Any]:
    """Detect Duplicate IP conflicts, MAC flapping across ports/switches, and resolve MAC OUI vendors."""
    ip_to_macs: Dict[str, Dict[str, List[str]]] = defaultdict(lambda: defaultdict(list))
    mac_to_locs: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    oui_inventory: List[Dict[str, Any]] = []
    seen_macs = set()

    for d in devices:
        for a in d.arp_table:
            mn = normalize_mac(a.mac)
            ip_to_macs[a.ip][mn].append(f"{d.hostname}:{a.interface or ''}")
            if mn not in seen_macs:
                seen_macs.add(mn)
                oui_inventory.append({
                    "mac": format_mac_colon(mn),
                    "vendor": lookup_oui(mn),
                    "ip": a.ip,
                    "seen_on": d.hostname,
                    "unknown": lookup_oui(mn) == "Unknown Vendor",
                })
        for m in d.mac_table:
            mn = normalize_mac(m.mac)
            mac_to_locs[mn].append({"device": d.hostname, "vlan": m.vlan, "port": m.interface})
            if mn not in seen_macs:
                seen_macs.add(mn)
                oui_inventory.append({
                    "mac": format_mac_colon(mn),
                    "vendor": lookup_oui(mn),
                    "ip": None,
                    "seen_on": f"{d.hostname} {m.interface}",
                    "unknown": lookup_oui(mn) == "Unknown Vendor",
                })

    duplicate_ips = []
    for ip, mac_map in ip_to_macs.items():
        if len(mac_map) > 1:
            duplicate_ips.append({
                "ip": ip,
                "macs": [{"mac": format_mac_colon(m), "vendor": lookup_oui(m), "seen_on": locs} for m, locs in mac_map.items()],
                "severity": "critical",
                "detail": f"IP CONFLICT: {ip} claimed by {len(mac_map)} different MAC addresses!",
            })

    mac_flaps = []
    for mn, locs in mac_to_locs.items():
        unique_ports = {(l["device"], l["port"]) for l in locs}
        if len(unique_ports) > 1:
            mac_flaps.append({
                "mac": format_mac_colon(mn),
                "vendor": lookup_oui(mn),
                "locations": locs,
                "severity": "warning",
                "detail": f"MAC FLAP: {format_mac_colon(mn)} learned on {len(unique_ports)} ports: {', '.join(f'{d}:{p}' for d, p in sorted(unique_ports))}",
            })

    return {
        "duplicate_ips": duplicate_ips,
        "mac_flaps": mac_flaps,
        "oui_inventory": oui_inventory,
        "unknown_vendors": sum(1 for o in oui_inventory if o["unknown"]),
    }


def synthesize_device_config(dev: DeviceRecord) -> str:
    """Build deterministic running-config text for backup & diffing when raw output is absent."""
    if dev.raw_outputs:
        return "\n".join(f"! === {k} ===\n{v}" for k, v in dev.raw_outputs.items())
    lines = [
        f"hostname {dev.hostname}",
        f"! vendor {dev.vendor.value} model {dev.model} os {dev.os_version}",
        f"! status {dev.status}",
    ]
    for i in dev.interfaces:
        lines.append(f"interface {i.name}")
        if i.ip:
            lines.append(f" ip address {i.ip}/{i.mask_len}")
        if i.zone:
            lines.append(f" zone {i.zone}")
        if i.vrf != "default":
            lines.append(f" vrf {i.vrf}")
    for r in dev.routes:
        lines.append(f"route {r.vrf} {r.prefix} via {r.next_hop or r.tunnel_name or r.interface} proto {r.protocol}")
    for p in dev.policies:
        lines.append(f"policy {p.seq} {p.name} {p.action} {p.src_zone or 'any'}->{p.dst_zone or 'any'} {p.protocol}/{p.dst_ports} log={p.log}")
    return "\n".join(lines) + "\n"


def diff_configs(old_text: str, new_text: str, old_label: str = "old", new_label: str = "new") -> str:
    return "".join(
        difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=old_label,
            tofile=new_label,
        )
    )


def scan_golden_compliance(devices: List[DeviceRecord]) -> Dict[str, Any]:
    """Golden-config security & OS hygiene compliance scanner."""
    findings: List[Dict[str, Any]] = []
    for d in devices:
        # 1. Check Telnet / HTTP permit rules
        for p in d.policies:
            if p.action == "allow" and ("23" in p.dst_ports.split(",")):
                findings.append({"device": d.hostname, "severity": "critical", "check": "NO_TELNET", "detail": f"Policy '{p.name}' permits unencrypted Telnet (TCP/23)."})
            if p.action == "allow" and not p.log and d.role.value == "firewall":
                findings.append({"device": d.hostname, "severity": "warning", "check": "LOGGING_ENABLED", "detail": f"Firewall rule '{p.name}' has logging disabled."})
            if p.action == "allow" and "22" in p.dst_ports.split(",") and any(c in ("0.0.0.0/0", "any") for c in p.src_cidrs):
                findings.append({"device": d.hostname, "severity": "critical", "check": "NO_PUBLIC_SSH", "detail": f"Policy '{p.name}' allows SSH (TCP/22) from ANY source."})
        # 2. Check VPN encryption hygiene
        for t in d.vpn_tunnels:
            if "256" not in (t.encryption or ""):
                findings.append({"device": d.hostname, "severity": "warning", "check": "STRONG_IPSEC", "detail": f"Tunnel '{t.name}' encryption '{t.encryption}' is below AES-256."})
        # 3. Hardware / EOS checks
        hw = d.hardware_health or {}
        if hw.get("eos_warning"):
            findings.append({"device": d.hostname, "severity": "warning", "check": "OS_LIFECYCLE", "detail": str(hw["eos_warning"])})
        if hw.get("psu_status") and hw["psu_status"] != "ok":
            findings.append({"device": d.hostname, "severity": "critical", "check": "HARDWARE_PSU", "detail": f"PSU status is {hw['psu_status'].upper()}!"})
        if hw.get("cpu_pct", 0) >= 85:
            findings.append({"device": d.hostname, "severity": "warning", "check": "CPU_HIGH", "detail": f"CPU utilization at {hw['cpu_pct']}%."})

    total_checks = max(1, len(devices) * 5)
    score = max(0, round(100 - (len(findings) / total_checks) * 100))
    return {
        "compliance_score": score,
        "total_findings": len(findings),
        "critical": sum(1 for f in findings if f["severity"] == "critical"),
        "warnings": sum(1 for f in findings if f["severity"] == "warning"),
        "findings": findings,
    }


def summarize_netflow(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregate NetFlow/sFlow/IPFIX flow records into top talkers and top applications."""
    pair_map: Dict[str, Dict[str, Any]] = {}
    app_map: Dict[str, float] = defaultdict(float)
    for r in records:
        key = f"{r.get('src_ip')}->{r.get('dst_ip')}:{r.get('dst_port')}/{r.get('protocol', 'TCP')}"
        mbps = float(r.get("mbps", 0))
        pkts = int(r.get("packets", 0))
        if key not in pair_map:
            pair_map[key] = {
                "src_ip": r.get("src_ip"),
                "dst_ip": r.get("dst_ip"),
                "protocol": str(r.get("protocol", "TCP")).upper(),
                "dst_port": r.get("dst_port"),
                "mbps": 0.0,
                "packets": 0,
            }
        pair_map[key]["mbps"] += mbps
        pair_map[key]["packets"] += pkts
        app_map[f"{str(r.get('protocol', 'TCP')).upper()}/{r.get('dst_port')}"] += mbps

    top_talkers = sorted(pair_map.values(), key=lambda x: -x["mbps"])[:15]
    top_apps = [{"app": k, "mbps": round(v, 1)} for k, v in sorted(app_map.items(), key=lambda kv: -kv[1])[:10]]
    return {"top_talkers": top_talkers, "top_apps": top_apps, "total_mbps": round(sum(app_map.values()), 1)}
