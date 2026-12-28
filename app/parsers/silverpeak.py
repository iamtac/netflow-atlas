from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from app.models import (
    ArpEntry,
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


class SilverPeakAdapter(VendorAdapter):
    vendor = VendorType.SILVERPEAK
    display_name = "Aruba Silver Peak (EdgeConnect SD-WAN)"
    netmiko_device_type = "linux"
    default_role = DeviceRole.SDWAN
    default_policy_action = "allow"
    order_of_operations = (
        "LAN Ingress -> Inbound NAT -> Route Policy / BIO (Business Intent Overlay) Steering -> "
        "Security Policy (Zone/App) -> SD-WAN Tunnel Encapsulation (or Breakout/Passthrough) -> "
        "Outbound NAT -> WAN Egress"
    )
    ssh_commands = [
        ("interfaces", "show interfaces"),
        ("routes", "show ip route"),
        ("tunnels", "show tunnels summary"),
        ("overlays", "show overlays"),
        ("policies", "show policy route"),
        ("nat", "show nat translations"),
        ("arp", "show arp"),
    ]
    api_hint = "Silver Peak Orchestrator REST API (/gms/rest/...) or Appliance SSH"

    def parse(
        self,
        hostname: str,
        raw_outputs: Dict[str, str],
        mgmt_ip: str = "",
        site: str = "Branch",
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
        arp_table: List[ArpEntry] = []

        # Interface lines: lan0 10.30.0.1/24 up
        for m in re.finditer(r"^(lan\d+|wan\d+|mgmt\d+)\s+(\d+\.\d+\.\d+\.\d+/\d+)\s+(up|down)", combined, re.M | re.I):
            iname, cidr, state = m.groups()
            ip_val, ml = cidr.split("/")
            interfaces.append(
                Interface(
                    name=iname,
                    ip=ip_val,
                    mask_len=int(ml),
                    zone="LAN" if iname.lower().startswith("lan") else "WAN",
                    oper_up=state.lower() == "up",
                )
            )

        # Routes: 10.0.0.0/8 via 10.30.0.254 lan0
        for m in re.finditer(r"^(\d+\.\d+\.\d+\.\d+/\d+)\s+(?:via\s+(\d+\.\d+\.\d+\.\d+)|tunnel\s+(\S+))\s*(\S+)?", combined, re.M):
            pfx, nh, tun, intf = m.groups()
            routes.append(
                RouteEntry(
                    prefix=pfx,
                    next_hop=nh,
                    tunnel_name=tun,
                    interface=intf,
                    protocol="sdwan" if tun else "static",
                )
            )

        # Tunnel summary: TO-HQ-MPLS  198.51.100.1  up
        for m in re.finditer(r"^(\S*(?:HQ|DC|MPLS|INET|BIO)\S*)\s+(\d+\.\d+\.\d+\.\d+)\s+(up|down)", combined, re.M | re.I):
            tunnels.append(
                VpnTunnel(
                    name=m.group(1),
                    overlay_type="sdwan_bio",
                    peer_ip=m.group(2),
                    status=m.group(3).lower(),
                )
            )

        # Route/BIO policies
        pseq = 10
        for m in re.finditer(r"bio\s+(\S+)\s+dst\s+(\S+)\s+overlay\s+(\S+)", combined, re.I):
            name, dst, ov = m.groups()
            pbr_rules.append(
                PbrRule(
                    seq=pseq,
                    name=name,
                    dst_cidrs=[normalize_cidr(dst) or "0.0.0.0/0"],
                    set_tunnel=ov,
                    overlay_name=ov,
                )
            )
            pseq += 10

        # ARP table ("show arp"): 10.30.0.254  00:1a:2b:3c:4d:5e  lan0
        for m in re.finditer(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})(?:\s+(\S+))?", combined, re.M):
            arp_table.append(ArpEntry(ip=m.group(1), mac=m.group(2), interface=m.group(3) or ""))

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
            arp_table=arp_table,
            default_policy_action=self.default_policy_action,
            raw_outputs=raw_outputs,
        )

    def suggest_remediation(self, stage: str, context: Dict[str, Any]) -> Tuple[str, str]:
        dst = context.get("dst_ip", "<DST_IP>")
        if stage in ("PBR", "VPN_TUNNEL"):
            return (
                f"Check Silver Peak BIO overlay & tunnel health toward {dst}",
                f"# In EdgeConnect Orchestrator -> Business Intent Overlays:\n# 1. Verify overlay tunnel state (show tunnels summary)\n# 2. Check Breakout vs Backhaul policy for {dst}/32",
            )
        return super().suggest_remediation(stage, context)
