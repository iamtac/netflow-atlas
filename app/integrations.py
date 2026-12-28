from __future__ import annotations

import asyncio
import ipaddress
import re
import struct
from typing import Any, Dict, List

import httpx

from app.models import DeviceRecord


# ---------------------------------------------------------------------------
# 1. Pure-Python PCAP / tcpdump Analyzer (zero external tshark needed!)
# ---------------------------------------------------------------------------

def analyze_pcap_bytes(data: bytes) -> Dict[str, Any]:
    """Parse standard libpcap binary headers (IPv4 + TCP/UDP/ICMP flags & endpoints)."""
    if len(data) < 24:
        return {"format": "invalid", "packet_count": 0, "flows": [], "alerts": ["File too short to be a valid libpcap file."]}
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        return {"format": "unsupported", "packet_count": 0, "flows": [], "alerts": ["Not a standard libpcap header (pcapng or unknown format). Paste tcpdump text instead."]}

    linktype = struct.unpack(endian + "I", data[20:24])[0]
    offset = 24
    pkt_count = 0
    syn_count = 0
    rst_count = 0
    flows: Dict[str, Dict[str, Any]] = {}

    while offset + 16 <= len(data) and pkt_count < 2000:
        _, _, incl_len, _ = struct.unpack(endian + "IIII", data[offset : offset + 16])
        offset += 16
        pkt = data[offset : offset + incl_len]
        offset += incl_len
        pkt_count += 1
        eth_hdr = 14 if linktype == 1 else (0 if linktype in (101, 228) else 14)
        if len(pkt) < eth_hdr + 20:
            continue
        ver_ihl = pkt[eth_hdr]
        if (ver_ihl >> 4) != 4:
            continue
        ihl = (ver_ihl & 0x0F) * 4
        proto_num = pkt[eth_hdr + 9]
        src_ip = str(ipaddress.IPv4Address(pkt[eth_hdr + 12 : eth_hdr + 16]))
        dst_ip = str(ipaddress.IPv4Address(pkt[eth_hdr + 16 : eth_hdr + 20]))
        proto = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto_num, str(proto_num))
        sport = dport = 0
        flags = ""
        l4_off = eth_hdr + ihl
        if proto_num in (6, 17) and len(pkt) >= l4_off + 4:
            sport, dport = struct.unpack("!HH", pkt[l4_off : l4_off + 4])
            if proto_num == 6 and len(pkt) >= l4_off + 14:
                fl = pkt[l4_off + 13]
                fl_list = []
                if fl & 0x02:
                    fl_list.append("SYN")
                    syn_count += 1
                if fl & 0x10:
                    fl_list.append("ACK")
                if fl & 0x04:
                    fl_list.append("RST")
                    rst_count += 1
                if fl & 0x01:
                    fl_list.append("FIN")
                flags = ",".join(fl_list)
        key = f"{src_ip}:{sport}->{dst_ip}:{dport}/{proto}"
        if key not in flows:
            flows[key] = {"src_ip": src_ip, "dst_ip": dst_ip, "proto": proto, "src_port": sport, "dst_port": dport, "packets": 0, "flags": set()}
        flows[key]["packets"] += 1
        if flags:
            flows[key]["flags"].add(flags)

    alerts = []
    if rst_count > 0:
        alerts.append(f"Observed {rst_count} TCP RST packet(s) — likely firewall reject, closed port, or server reset.")
    if syn_count > 0 and rst_count == 0 and pkt_count >= 3:
        alerts.append(f"Observed {syn_count} TCP SYN packet(s) — check trace engine if replies are missing.")
    flow_list = [{**v, "flags": sorted(v["flags"])} for v in sorted(flows.values(), key=lambda x: -x["packets"])[:20]]
    return {"format": "libpcap", "packet_count": pkt_count, "syn_count": syn_count, "rst_count": rst_count, "flows": flow_list, "alerts": alerts}


def analyze_tcpdump_text(text: str) -> Dict[str, Any]:
    """Parse pasted tcpdump lines for IP pairs, ports, SYN/RST/retransmit anomalies."""
    pkt_count = 0
    syn_count = 0
    rst_count = 0
    flows: Dict[str, Dict[str, Any]] = {}
    for ln in text.splitlines():
        m = re.search(r"IP\s+(\d+\.\d+\.\d+\.\d+)\.(\d+)\s+>\s+(\d+\.\d+\.\d+\.\d+)\.(\d+):(.*)", ln)
        if not m:
            continue
        src, sp, dst, dp, rest = m.groups()
        pkt_count += 1
        fl = ""
        if "[S]" in rest or "[S.]" in rest:
            syn_count += 1
            fl = "SYN"
        if "[R" in rest:
            rst_count += 1
            fl = "RST"
        key = f"{src}:{sp}->{dst}:{dp}"
        if key not in flows:
            flows[key] = {"src_ip": src, "dst_ip": dst, "proto": "TCP", "src_port": int(sp), "dst_port": int(dp), "packets": 0, "flags": set()}
        flows[key]["packets"] += 1
        if fl:
            flows[key]["flags"].add(fl)
    alerts = []
    if rst_count:
        alerts.append(f"Detected {rst_count} TCP RST line(s) — check firewall/host reject.")
    return {
        "format": "tcpdump",
        "packet_count": pkt_count,
        "syn_count": syn_count,
        "rst_count": rst_count,
        "flows": [{**v, "flags": sorted(v["flags"])} for v in sorted(flows.values(), key=lambda x: -x["packets"])[:20]],
        "alerts": alerts,
    }


# ---------------------------------------------------------------------------
# 2. Live Remediation Push (Approval-gated + Dry-Run default + Netmiko SSH)
# ---------------------------------------------------------------------------

def _push_cli_ssh_sync(cred: Dict[str, Any], commands: List[str]) -> str:
    from netmiko import ConnectHandler  # type: ignore
    from app.parsers.registry import get_adapter
    adapter = get_adapter(cred["vendor"])
    with ConnectHandler(
        device_type=adapter.netmiko_device_type,
        host=cred["mgmt_ip"],
        port=int(cred.get("port") or 22),
        username=cred.get("username", ""),
        password=cred.get("password", ""),
        secret=cred.get("enable_secret", ""),
        conn_timeout=15,
    ) as conn:
        if cred.get("enable_secret"):
            try:
                conn.enable()
            except Exception:
                pass
        return conn.send_config_set(commands)


async def execute_remediation(cred: Dict[str, Any] | None, cli_text: str, live_push: bool) -> Dict[str, Any]:
    cmds = [ln.strip() for ln in cli_text.splitlines() if ln.strip() and not ln.strip().startswith("#") and not ln.strip().startswith("!")]
    if not live_push:
        return {"mode": "dry_run", "status": "simulated", "commands": cmds, "output": "DRY-RUN preview complete. Enable 'live_push' with saved SSH credentials to apply."}
    if not cred:
        raise RuntimeError("No SSH credentials found in vault for live push. Use dry-run or add device credentials first.")
    out = await asyncio.to_thread(_push_cli_ssh_sync, cred, cmds)
    return {"mode": "live_ssh", "status": "applied", "commands": cmds, "output": out}


# ---------------------------------------------------------------------------
# 3. ITSM Ticketing Connector (ServiceNow / Jira)
# ---------------------------------------------------------------------------

async def create_itsm_ticket(cfg: Dict[str, Any], title: str, description: str, priority: str = "P2") -> Dict[str, Any]:
    provider = str(cfg.get("itsm_provider") or "local_queue").lower()
    url = str(cfg.get("itsm_url") or "").strip().rstrip("/")
    token = str(cfg.get("itsm_token") or "").strip()
    if provider == "servicenow" and url and token:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.post(
                f"{url}/api/now/table/incident",
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                json={"short_description": title, "description": description, "urgency": "1" if priority == "P1" else "2"},
            )
            r.raise_for_status()
            num = r.json().get("result", {}).get("number")
            return {"provider": "servicenow", "status": "created", "external_id": num}
    if provider == "jira" and url and token:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.post(
                f"{url}/rest/api/2/issue",
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                json={"fields": {"project": {"key": cfg.get("jira_project") or "NOC"}, "summary": title, "description": description, "issuetype": {"name": "Bug"}}},
            )
            r.raise_for_status()
            return {"provider": "jira", "status": "created", "external_id": r.json().get("key")}
    return {"provider": provider, "status": "queued_locally", "external_id": None}


# ---------------------------------------------------------------------------
# 4. NetBox / CMDB Sync
# ---------------------------------------------------------------------------

async def sync_netbox_devices(url: str, token: str) -> List[Dict[str, Any]]:
    async with httpx.AsyncClient(timeout=12.0, verify=False) as client:
        r = await client.get(
            f"{url.rstrip('/')}/api/dcim/devices/?limit=100",
            headers={"Authorization": f"Token {token}", "Accept": "application/json"},
        )
        r.raise_for_status()
        results = r.json().get("results", [])
        return [
            {
                "hostname": item.get("name"),
                "site": (item.get("site") or {}).get("name", "NetBox"),
                "role": (item.get("device_role") or item.get("role") or {}).get("name", "router"),
                "vendor": ((item.get("device_type") or {}).get("manufacturer") or {}).get("name", "generic"),
                "mgmt_ip": ((item.get("primary_ip4") or {}).get("address", "")).split("/")[0],
            }
            for item in results
            if item.get("name")
        ]


# ---------------------------------------------------------------------------
# 5. Cloud & Hybrid Sample Resources (AWS VPC / Azure VNet / GCP)
# ---------------------------------------------------------------------------

def default_cloud_resources() -> List[Dict[str, Any]]:
    return [
        {
            "provider": "AWS",
            "account": "prod-123456789012",
            "region": "us-east-1",
            "resource": "tgw-0abc1234 (Transit Gateway)",
            "cidr": "10.80.0.0/16",
            "attachment": "Direct Connect → HQ-PA-EDGE (198.51.100.2)",
            "sg_summary": "sg-erp-app allows TCP/443 from 10.30.10.0/24, 10.10.50.0/24",
            "status": "available",
        },
        {
            "provider": "Azure",
            "account": "Enterprise-Prod-Sub",
            "region": "eastus2",
            "resource": "vnet-analytics-prod (ExpressRoute)",
            "cidr": "10.90.0.0/16",
            "attachment": "ExpressRoute Circuit → HQ-CORE-RTR",
            "sg_summary": "nsg-analytics denies TCP/22 from 0.0.0.0/0, allows TCP/443 from 10.0.0.0/8",
            "status": "available",
        },
        {
            "provider": "GCP",
            "account": "gcp-data-lake-prod",
            "region": "us-central1",
            "resource": "vpc-ml-training (Cloud VPN)",
            "cidr": "10.95.0.0/16",
            "attachment": "HA Cloud VPN → HQ-PA-EDGE (IKEv2)",
            "sg_summary": "fw-allow-internal TCP/443,8443 from 10.30.10.0/24",
            "status": "degraded",
        },
    ]
