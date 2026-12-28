from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from app.models import (
    DeviceRecord,
    DeviceRole,
    Interface,
    NatRule,
    PbrRule,
    PolicyRule,
    RouteEntry,
    VendorType,
    VpnTunnel,
)
from app.parsers.base import VendorAdapter, normalize_cidr, slugify_id


class FortinetAdapter(VendorAdapter):
    vendor = VendorType.FORTINET
    display_name = "Fortinet FortiGate (FortiOS)"
    netmiko_device_type = "fortinet"
    default_role = DeviceRole.FIREWALL
    default_policy_action = "deny"
    order_of_operations = (
        "Ingress Interface -> DNAT/VIP Lookup -> Policy Route (PBR) -> "
        "FIB Route Lookup -> Firewall Policy (uses post-DNAT zone, pre-DNAT IP!) -> "
        "UTM/IPS -> SNAT/IP-Pool -> Egress Forward"
    )
    ssh_commands = [
        ("interfaces", "get system interface physical"),
        ("routes", "get router info routing-table all"),
        ("pbr", "show router policy"),
        ("policies", "show firewall policy"),
        ("vip", "show firewall vip"),
        ("vpn", "get vpn ipsec tunnel summary"),
        ("arp", "get system arp"),
    ]
    api_hint = "FortiOS REST API (Bearer token) or SSH (fortinet)"

    def parse(
        self,
        hostname: str,
        raw_outputs: Dict[str, str],
        mgmt_ip: str = "",
        site: str = "Main",
        role: Optional[DeviceRole] = None,
        source_type: str = "offline_import",
    ) -> DeviceRecord:
        combined = "\n".join(raw_outputs.values())
        interfaces: List[Interface] = []
        routes: List[RouteEntry] = []
        pbr_rules: List[PbrRule] = []
        nat_rules: List[NatRule] = []
        policies: List[PolicyRule] = []
        tunnels: List[VpnTunnel] = []

        # Interface blocks: edit "port1" ... set ip 10.0.0.1 255.255.255.0
        for block in re.split(r'(?m)^\s*edit\s+"?([^"\n]+)"?\s*$', combined)[1:]:
            pass  # handled section-by-section below

        # Routes from "get router info routing-table all"
        for m in re.finditer(
            r"^([CSOBR])\*?\s+(\d+\.\d+\.\d+\.\d+/\d+)\s+(?:\[(\d+)/(\d+)\]\s+via\s+(\d+\.\d+\.\d+\.\d+),\s*(\S+)|is directly connected,\s*(\S+))",
            combined,
            re.M,
        ):
            code, prefix, ad, metric, via_ip, via_if, conn_if = m.groups()
            pmap = {"C": "connected", "S": "static", "O": "ospf", "B": "bgp", "R": "rip"}
            routes.append(
                RouteEntry(
                    prefix=prefix,
                    next_hop=via_ip,
                    interface=via_if or conn_if,
                    protocol=pmap.get(code, "static"),
                    admin_distance=int(ad) if ad else 0,
                    metric=int(metric) if metric else 0,
                )
            )

        # Firewall policies
        pol_section = re.search(r"config firewall policy(.*?)end", combined, re.S)
        if pol_section:
            for m in re.finditer(r'edit\s+(\d+)(.*?)next', pol_section.group(1), re.S):
                pid, body = m.groups()
                name_m = re.search(r'set name\s+"([^"]+)"', body)
                srcif_m = re.search(r'set srcintf\s+"([^"]+)"', body)
                dstif_m = re.search(r'set dstintf\s+"([^"]+)"', body)
                act_m = re.search(r'set action\s+(accept|deny)', body)
                nat_m = re.search(r'set nat\s+enable', body)
                svc_m = re.search(r'set service\s+"([^"]+)"', body)
                policies.append(
                    PolicyRule(
                        seq=int(pid),
                        name=name_m.group(1) if name_m else f"FGT-POL-{pid}",
                        src_zone=srcif_m.group(1) if srcif_m else None,
                        dst_zone=dstif_m.group(1) if dstif_m else None,
                        action="allow" if (act_m and act_m.group(1) == "accept") else "deny",
                        app_hint=svc_m.group(1) if svc_m else None,
                        note="NAT enabled" if nat_m else "",
                    )
                )

        # VIPs (DNAT)
        vip_section = re.search(r"config firewall vip(.*?)end", combined, re.S)
        if vip_section:
            for m in re.finditer(r'edit\s+"([^"]+)"(.*?)next', vip_section.group(1), re.S):
                vname, body = m.groups()
                ext_m = re.search(r'set extip\s+(\d+\.\d+\.\d+\.\d+)', body)
                map_m = re.search(r'set mappedip\s+"?(\d+\.\d+\.\d+\.\d+)"?', body)
                if ext_m and map_m:
                    nat_rules.append(
                        NatRule(
                            seq=len(nat_rules) * 10 + 10,
                            name=f"VIP-{vname}",
                            nat_type="vip",
                            dst_cidrs=[f"{ext_m.group(1)}/32"],
                            translated_dst=map_m.group(1),
                        )
                    )

        # Interfaces from config system interface
        intf_section = re.search(r"config system interface(.*?)end", combined, re.S)
        if intf_section:
            for m in re.finditer(r'edit\s+"([^"]+)"(.*?)next', intf_section.group(1), re.S):
                iname, body = m.groups()
                ip_m = re.search(r'set ip\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)', body)
                if ip_m:
                    cidr = normalize_cidr(ip_m.group(1), ip_m.group(2))
                    ml = int(cidr.split("/")[1]) if cidr else 24
                    interfaces.append(Interface(name=iname, ip=ip_m.group(1), mask_len=ml, zone=iname))

        # VPN summary
        for m in re.finditer(r"'([^']+)'\s+(\d+\.\d+\.\d+\.\d+):\d+\s+selectors", combined):
            tunnels.append(VpnTunnel(name=m.group(1), peer_ip=m.group(2), status="up"))

        return DeviceRecord(
            id=slugify_id(hostname),
            hostname=hostname,
            vendor=self.vendor,
            role=role or self.default_role,
            mgmt_ip=mgmt_ip,
            site=site,
            source_type=source_type,
            interfaces=interfaces,
            routes=routes,
            pbr_rules=pbr_rules,
            nat_rules=nat_rules,
            policies=policies,
            vpn_tunnels=tunnels,
            default_policy_action=self.default_policy_action,
            raw_outputs=raw_outputs,
        )

    def suggest_remediation(self, stage: str, context: Dict[str, Any]) -> Tuple[str, str]:
        src = context.get("src_ip", "<SRC_IP>")
        dst = context.get("dst_ip", "<DST_IP>")
        proto = context.get("protocol", "tcp").upper()
        port = context.get("dst_port", 443)
        if stage == "POLICY":
            return (
                f"Add FortiGate firewall policy allowing {proto}/{port}",
                f'config firewall policy\n  edit 0\n    set name "ALLOW-{proto}-{port}"\n    set srcintf "any"\n    set dstintf "any"\n    set srcaddr "{src}"\n    set dstaddr "{dst}"\n    set action accept\n    set service "{proto}_{port}"\n    set logtraffic all\n  next\nend',
            )
        if stage in ("ROUTING", "NO_ROUTE"):
            return (
                f"Add FortiGate static route for {dst}/32",
                f'config router static\n  edit 0\n    set dst {dst} 255.255.255.255\n    set gateway <NEXT_HOP_IP>\n  next\nend',
            )
        return super().suggest_remediation(stage, context)
