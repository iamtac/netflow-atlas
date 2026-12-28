from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional, Set

from app.models import DeviceRecord


def normalize_mac(mac: str) -> str:
    """Strip delimiters and lowercase so colon/dash/Cisco-dot MACs match uniformly."""
    return re.sub(r"[^0-9a-fA-F]", "", mac or "").lower()


def format_mac_colon(mac: str) -> str:
    raw = normalize_mac(mac)
    if len(raw) == 12:
        return ":".join(raw[i : i + 2] for i in range(0, 12, 2))
    return mac


def _find_subnet_owner(devices: List[DeviceRecord], ip_str: str) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return hits
    for dev in devices:
        for intf in dev.interfaces:
            if not intf.ip or intf.mask_len is None:
                continue
            try:
                net = ipaddress.IPv4Network(f"{intf.ip}/{intf.mask_len}", strict=False)
                if ip_obj in net:
                    vlan_name = next((v.name for v in dev.vlans if intf.vlan and v.vlan_id == intf.vlan), None)
                    hits.append(
                        {
                            "device_id": dev.id,
                            "hostname": dev.hostname,
                            "interface": intf.name,
                            "gateway_ip": intf.ip,
                            "subnet": str(net),
                            "vrf": intf.vrf,
                            "zone": intf.zone,
                            "vlan": intf.vlan,
                            "vlan_name": vlan_name,
                            "is_exact_ip": intf.ip == ip_str,
                        }
                    )
            except ValueError:
                continue
    # Sort most specific subnet first
    hits.sort(key=lambda h: -int(h["subnet"].split("/")[1]))
    return hits


def _enrich_endpoint_l2(devices: List[DeviceRecord], ip_str: Optional[str], mac_str: Optional[str] = None) -> Dict[str, Any]:
    """Correlate an IP or MAC with ARP, MAC learning switch/port, VLAN ID/name, and gateway interface."""
    ip_val = ip_str
    mac_norm = normalize_mac(mac_str) if mac_str else ""
    arp_hits: List[Dict[str, Any]] = []
    mac_hits: List[Dict[str, Any]] = []

    # Step 1: ARP table matches
    for dev in devices:
        for a in dev.arp_table:
            if (ip_val and a.ip == ip_val) or (mac_norm and normalize_mac(a.mac) == mac_norm):
                if not ip_val:
                    ip_val = a.ip
                if not mac_norm:
                    mac_norm = normalize_mac(a.mac)
                intf = next((i for i in dev.interfaces if i.name == a.interface), None)
                vlan_id = intf.vlan if intf else None
                vlan_name = next((v.name for v in dev.vlans if vlan_id and v.vlan_id == vlan_id), None)
                arp_hits.append(
                    {
                        "device_id": dev.id,
                        "hostname": dev.hostname,
                        "ip": a.ip,
                        "mac": format_mac_colon(a.mac),
                        "interface": a.interface,
                        "vrf": a.vrf,
                        "vlan": vlan_id,
                        "vlan_name": vlan_name,
                    }
                )

    # Step 2: MAC address-table matches (shows exact switch & access port + VLAN!)
    if mac_norm:
        for dev in devices:
            for m in dev.mac_table:
                if normalize_mac(m.mac) == mac_norm:
                    vlan_name = next((v.name for v in dev.vlans if v.vlan_id == m.vlan), None)
                    mac_hits.append(
                        {
                            "device_id": dev.id,
                            "hostname": dev.hostname,
                            "mac": format_mac_colon(m.mac),
                            "vlan": m.vlan,
                            "vlan_name": vlan_name,
                            "port": m.interface,
                        }
                    )

    gateways = _find_subnet_owner(devices, ip_val) if ip_val else []
    vlan_id = (mac_hits[0]["vlan"] if mac_hits else None) or (arp_hits[0]["vlan"] if arp_hits else None) or (gateways[0]["vlan"] if gateways else None)
    vlan_name = (mac_hits[0]["vlan_name"] if mac_hits else None) or (arp_hits[0]["vlan_name"] if arp_hits else None) or (gateways[0]["vlan_name"] if gateways else None)

    return {
        "ip": ip_val,
        "mac": format_mac_colon(mac_norm) if mac_norm else None,
        "vlan": vlan_id,
        "vlan_name": vlan_name,
        "arp_entries": arp_hits,
        "mac_entries": mac_hits,
        "gateways": gateways,
    }


def extract_vips(devices: List[DeviceRecord]) -> List[Dict[str, Any]]:
    """Extract ALL VIPs (F5 Virtual Servers + Firewall DNAT/VIPs) with connected backend device IDs and L2 info."""
    vips: List[Dict[str, Any]] = []

    for dev in devices:
        # 1. Load Balancer Virtual Servers (F5 BIG-IP)
        for vs in dev.virtual_servers:
            pool = next((p for p in dev.lb_pools if p.name == vs.pool_name), None)
            members_out: List[Dict[str, Any]] = []
            connected_dev_ids: Set[str] = {dev.id}
            up_count = 0
            for m in (pool.members if pool else []):
                if m.status == "up":
                    up_count += 1
                l2 = _enrich_endpoint_l2(devices, m.ip)
                backend_dev_ids: List[str] = []
                for mh in l2["mac_entries"]:
                    backend_dev_ids.append(mh["device_id"])
                    connected_dev_ids.add(mh["device_id"])
                for gw in l2["gateways"]:
                    if not backend_dev_ids:
                        backend_dev_ids.append(gw["device_id"])
                    connected_dev_ids.add(gw["device_id"])
                members_out.append(
                    {
                        "name": m.name,
                        "ip": m.ip,
                        "port": m.port,
                        "status": m.status,
                        "mac": l2["mac"],
                        "vlan": l2["vlan"],
                        "vlan_name": l2["vlan_name"],
                        "switch_port": l2["mac_entries"][0]["port"] if l2["mac_entries"] else None,
                        "learned_on": l2["mac_entries"][0]["hostname"] if l2["mac_entries"] else (l2["gateways"][0]["hostname"] if l2["gateways"] else None),
                        "device_ids": list(dict.fromkeys(backend_dev_ids)),
                    }
                )
            total = len(members_out)
            health = "down" if (not vs.enabled or total == 0 or up_count == 0) else ("degraded" if up_count < total else "up")
            vips.append(
                {
                    "id": f"vip:{dev.id}:{vs.name}",
                    "name": vs.name,
                    "vip_ip": vs.vip,
                    "port": vs.port,
                    "protocol": vs.protocol.upper(),
                    "vip_type": "f5_ltm",
                    "owner_device_id": dev.id,
                    "owner_hostname": dev.hostname,
                    "owner_vendor": dev.vendor.value,
                    "pool_name": vs.pool_name,
                    "lb_method": pool.lb_method if pool else None,
                    "snat_mode": vs.snat_mode,
                    "gtm_wide_ip": vs.gtm_wide_ip,
                    "apm_profile": vs.apm_profile,
                    "asm_policy": vs.asm_policy,
                    "irules": vs.irules,
                    "health": health,
                    "healthy_count": up_count,
                    "total_count": total,
                    "members": members_out,
                    "connected_device_ids": sorted(connected_dev_ids),
                    "note": vs.note,
                }
            )

        # 2. Firewall VIPs / DNAT Rules (FortiGate VIP, Palo Alto DNAT, ASA/Check Point)
        for nat in dev.nat_rules:
            if nat.nat_type not in ("vip", "dnat") or not nat.translated_dst:
                continue
            vip_ip = nat.dst_cidrs[0].split("/")[0] if nat.dst_cidrs else ""
            if not vip_ip or vip_ip == "0.0.0.0":
                continue
            target_ip = nat.translated_dst.split("/")[0]
            l2 = _enrich_endpoint_l2(devices, target_ip)
            connected_dev_ids = {dev.id}
            target_dev_ids: List[str] = []
            for mh in l2["mac_entries"]:
                target_dev_ids.append(mh["device_id"])
                connected_dev_ids.add(mh["device_id"])
            for gw in l2["gateways"]:
                target_dev_ids.append(gw["device_id"])
                connected_dev_ids.add(gw["device_id"])
            # Also check if target IP is another VIP (e.g., Palo Alto DNAT -> F5 VIP!)
            for other_dev in devices:
                for ovs in other_dev.virtual_servers:
                    if ovs.vip == target_ip:
                        target_dev_ids.append(other_dev.id)
                        connected_dev_ids.add(other_dev.id)
            vips.append(
                {
                    "id": f"vip:{dev.id}:{nat.name}",
                    "name": nat.name,
                    "vip_ip": vip_ip,
                    "port": int(nat.dst_ports.split(",")[0]) if nat.dst_ports.isdigit() else (nat.translated_port or 0),
                    "protocol": nat.protocol.upper(),
                    "vip_type": f"{nat.nat_type}",
                    "owner_device_id": dev.id,
                    "owner_hostname": dev.hostname,
                    "owner_vendor": dev.vendor.value,
                    "pool_name": None,
                    "lb_method": None,
                    "snat_mode": None,
                    "health": "up" if nat.enabled else "down",
                    "healthy_count": 1 if nat.enabled else 0,
                    "total_count": 1,
                    "members": [
                        {
                            "name": f"{target_ip}:{nat.translated_port or nat.dst_ports}",
                            "ip": target_ip,
                            "port": nat.translated_port or 0,
                            "status": "up" if nat.enabled else "disabled",
                            "mac": l2["mac"],
                            "vlan": l2["vlan"],
                            "vlan_name": l2["vlan_name"],
                            "switch_port": l2["mac_entries"][0]["port"] if l2["mac_entries"] else None,
                            "learned_on": l2["mac_entries"][0]["hostname"] if l2["mac_entries"] else (l2["gateways"][0]["hostname"] if l2["gateways"] else None),
                            "device_ids": list(dict.fromkeys(target_dev_ids)),
                        }
                    ],
                    "connected_device_ids": sorted(connected_dev_ids),
                    "note": nat.note,
                }
            )

    return vips


def search_network(devices: List[DeviceRecord], query: str) -> Dict[str, Any]:
    """Universal lookup across IP, MAC (any format), VLAN ID/name, VIP name, hostname, or switchport."""
    q = (query or "").strip()
    if not q:
        return {"query": "", "results": [], "highlight_device_ids": [], "highlight_vip_ids": []}

    q_lower = q.lower()
    q_mac = normalize_mac(q)
    is_mac_like = bool(re.match(r"^[0-9a-fA-F:.\-]{4,}$", q)) and len(q_mac) >= 4
    is_ip_like = bool(re.match(r"^\d{1,3}(?:\.\d{1,3}){1,3}$", q))
    vlan_num: Optional[int] = None
    vm = re.match(r"^(?:vlan\s*)?(\d{1,4})$", q_lower)
    if vm:
        vlan_num = int(vm.group(1))

    vips = extract_vips(devices)
    results: List[Dict[str, Any]] = []
    hl_devices: Set[str] = set()
    hl_vips: Set[str] = set()
    seen_endpoints: Set[str] = set()

    # 1. Exact/partial IP & MAC Endpoint Correlations
    candidate_ips: Set[str] = set()
    candidate_macs: Set[str] = set()
    for dev in devices:
        for a in dev.arp_table:
            if (is_ip_like and q in a.ip) or (q_lower in a.ip) or (is_mac_like and q_mac in normalize_mac(a.mac)):
                candidate_ips.add(a.ip)
                candidate_macs.add(normalize_mac(a.mac))
        for m in dev.mac_table:
            if is_mac_like and q_mac in normalize_mac(m.mac):
                candidate_macs.add(normalize_mac(m.mac))
        for intf in dev.interfaces:
            if intf.ip and q_lower in intf.ip:
                candidate_ips.add(intf.ip)

    if is_ip_like and re.match(r"^\d+\.\d+\.\d+\.\d+$", q):
        candidate_ips.add(q)

    # Expand MAC -> IP from ARP
    for dev in devices:
        for a in dev.arp_table:
            if normalize_mac(a.mac) in candidate_macs:
                candidate_ips.add(a.ip)

    for ip_val in sorted(candidate_ips):
        info = _enrich_endpoint_l2(devices, ip_val)
        key = f"ip:{ip_val}|{info['mac']}"
        if key in seen_endpoints:
            continue
        seen_endpoints.add(key)
        related_vips = [
            v for v in vips if v["vip_ip"] == ip_val or any(m["ip"] == ip_val for m in v["members"])
        ]
        dev_ids: Set[str] = set()
        for a in info["arp_entries"]:
            dev_ids.add(a["device_id"])
        for m in info["mac_entries"]:
            dev_ids.add(m["device_id"])
        for g in info["gateways"]:
            dev_ids.add(g["device_id"])
        for rv in related_vips:
            hl_vips.add(rv["id"])
            dev_ids.update(rv["connected_device_ids"])
        hl_devices.update(dev_ids)
        results.append(
            {
                "kind": "endpoint",
                "title": f"{ip_val}" + (f"  ↔  {info['mac']}" if info["mac"] else ""),
                "ip": ip_val,
                "mac": info["mac"],
                "vlan": info["vlan"],
                "vlan_name": info["vlan_name"],
                "arp_entries": info["arp_entries"],
                "mac_entries": info["mac_entries"],
                "gateways": info["gateways"][:3],
                "related_vips": [{"id": v["id"], "name": v["name"], "vip_ip": v["vip_ip"], "port": v["port"], "health": v["health"]} for v in related_vips],
                "device_ids": sorted(dev_ids),
            }
        )

    # Standalone MACs with no ARP IP yet
    for mac_n in sorted(candidate_macs):
        if any(r.get("mac") and normalize_mac(r["mac"]) == mac_n for r in results):
            continue
        info = _enrich_endpoint_l2(devices, None, mac_n)
        dev_ids = {m["device_id"] for m in info["mac_entries"]}
        hl_devices.update(dev_ids)
        results.append(
            {
                "kind": "mac_only",
                "title": f"{info['mac']} (No ARP IP learned yet)",
                "ip": None,
                "mac": info["mac"],
                "vlan": info["vlan"],
                "vlan_name": info["vlan_name"],
                "arp_entries": [],
                "mac_entries": info["mac_entries"],
                "gateways": [],
                "related_vips": [],
                "device_ids": sorted(dev_ids),
            }
        )

    # 2. VLAN Matches (ID or Name)
    for dev in devices:
        matched_vlans = [
            v for v in dev.vlans
            if (vlan_num is not None and v.vlan_id == vlan_num) or (q_lower in v.name.lower())
        ]
        for v in matched_vlans:
            macs_in_vlan = [
                {
                    "mac": format_mac_colon(m.mac),
                    "port": m.interface,
                    "ip": next((a.ip for d2 in devices for a in d2.arp_table if normalize_mac(a.mac) == normalize_mac(m.mac)), None),
                }
                for m in dev.mac_table
                if m.vlan == v.vlan_id
            ]
            svis = [i for i in dev.interfaces if i.vlan == v.vlan_id]
            hl_devices.add(dev.id)
            results.append(
                {
                    "kind": "vlan",
                    "title": f"VLAN {v.vlan_id} ({v.name}) on {dev.hostname}",
                    "vlan": v.vlan_id,
                    "vlan_name": v.name,
                    "hostname": dev.hostname,
                    "device_id": dev.id,
                    "svi_ips": [f"{i.ip}/{i.mask_len}" for i in svis if i.ip],
                    "learned_hosts": macs_in_vlan,
                    "device_ids": [dev.id],
                }
            )

    # 3. VIP Name / Hostname Matches
    for v in vips:
        if q_lower in v["name"].lower() or q_lower in v["vip_ip"] or (v["pool_name"] and q_lower in v["pool_name"].lower()):
            hl_vips.add(v["id"])
            hl_devices.update(v["connected_device_ids"])
            if not any(r["kind"] == "vip" and r["vip_id"] == v["id"] for r in results):
                results.append(
                    {
                        "kind": "vip",
                        "vip_id": v["id"],
                        "title": f"VIP {v['name']} ({v['vip_ip']}:{v['port']})",
                        "owner": v["owner_hostname"],
                        "health": v["health"],
                        "pool_name": v["pool_name"],
                        "members": v["members"],
                        "device_ids": v["connected_device_ids"],
                    }
                )

    for dev in devices:
        if q_lower in dev.hostname.lower() or q_lower in dev.vendor.value.lower():
            hl_devices.add(dev.id)
            results.append(
                {
                    "kind": "device",
                    "title": f"{dev.hostname} ({dev.vendor.value})",
                    "device_id": dev.id,
                    "mgmt_ip": dev.mgmt_ip,
                    "role": dev.role.value,
                    "device_ids": [dev.id],
                }
            )
        # F5 GTM Wide IPs (FQDN search!)
        for wip in dev.gtm_wide_ips:
            if q_lower in wip.name.lower() or q_lower in wip.pool_name.lower():
                hl_devices.add(dev.id)
                results.append(
                    {
                        "kind": "gtm",
                        "title": f"GTM Wide IP: {wip.name} ({wip.status.upper()})",
                        "fqdn": wip.name,
                        "pool_name": wip.pool_name,
                        "lb_method": wip.lb_method,
                        "members": [m.model_dump() for m in wip.members],
                        "device_ids": [dev.id],
                    }
                )
        # F5 APM Profiles
        for apm in dev.apm_profiles:
            if q_lower in apm.name.lower() or q_lower in apm.auth_method.lower():
                hl_devices.add(dev.id)
                results.append(
                    {
                        "kind": "apm",
                        "title": f"APM Profile: {apm.name} ({apm.auth_method}{'+MFA' if apm.mfa_enabled else ''})",
                        "device_ids": [dev.id],
                    }
                )
        # F5 ASM / AWAF Policies
        for asm in dev.asm_policies:
            if q_lower in asm.name.lower() or any(q_lower in ip for ip in asm.blocked_ips):
                hl_devices.add(dev.id)
                results.append(
                    {
                        "kind": "asm",
                        "title": f"ASM/AWAF: {asm.name} ({asm.enforcement_mode.upper()})",
                        "device_ids": [dev.id],
                    }
                )

    return {
        "query": q,
        "results": results[:25],
        "highlight_device_ids": sorted(hl_devices),
        "highlight_vip_ids": sorted(hl_vips),
    }
