from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from app.models import (
    ArpEntry,
    DeviceRecord,
    DeviceRole,
    Interface,
    MacEntry,
    NeighborEntry,
    PolicyRule,
    RouteEntry,
    VendorType,
    VlanInfo,
)
from app.parsers.base import VendorAdapter, mask_to_prefix, normalize_cidr, slugify_id


class HpArubaAdapter(VendorAdapter):
    vendor = VendorType.HP_ARUBA
    display_name = "HP / Aruba (AOS-CX / ProCurve)"
    netmiko_device_type = "aruba_os"
    default_role = DeviceRole.SWITCH
    default_policy_action = "allow"
    order_of_operations = (
        "L2 VLAN / Trunk Tag -> Ingress ACL -> PBR (if applied) -> "
        "L3 SVI Route Lookup (VRF LPM) -> Egress ACL -> L2 MAC/ARP Forwarding"
    )
    ssh_commands = [
        ("interfaces", "show interface brief"),
        ("vlans", "show vlan"),
        ("routes", "show ip route"),
        ("arp", "show arp"),
        ("mac", "show mac-address-table"),
        ("lldp", "show lldp neighbor-info"),
        ("running_config", "show running-config"),
    ]
    api_hint = "Aruba AOS-CX REST API (/rest/v10.04/...) or SSH (aruba_os / hp_procurve)"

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
        vlans: List[VlanInfo] = []
        routes: List[RouteEntry] = []
        neighbors: List[NeighborEntry] = []
        arp_table: List[ArpEntry] = []
        mac_table: List[MacEntry] = []
        policies: List[PolicyRule] = []

        # AOS-CX / ProCurve interface blocks
        for block in re.split(r"(?m)^interface\s+", combined)[1:]:
            lines = block.splitlines()
            if not lines:
                continue
            iname = lines[0].strip()
            body = "\n".join(lines[1:])
            ip_cidr_m = re.search(r"ip address\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", body)
            ip_mask_m = re.search(r"ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", body)
            vrf_m = re.search(r"vrf attach\s+(\S+)", body)
            vlan_m = re.search(r"vlan access\s+(\d+)", body)
            trunk = "vlan trunk" in body.lower()
            ip_val, ml = None, None
            if ip_cidr_m:
                ip_val, ml = ip_cidr_m.group(1), int(ip_cidr_m.group(2))
            elif ip_mask_m:
                ip_val, ml = ip_mask_m.group(1), mask_to_prefix(ip_mask_m.group(2))
            if ip_val or vlan_m or trunk or iname.lower().startswith("vlan"):
                interfaces.append(
                    Interface(
                        name=iname,
                        ip=ip_val,
                        mask_len=ml,
                        vrf=vrf_m.group(1) if vrf_m else "default",
                        vlan=int(vlan_m.group(1)) if vlan_m else None,
                        is_trunk=trunk,
                        admin_up="shutdown" not in body.lower(),
                        oper_up="shutdown" not in body.lower(),
                    )
                )

        # Static routes: ip route 0.0.0.0/0 10.0.0.1
        for m in re.finditer(r"^ip route\s+(\d+\.\d+\.\d+\.\d+/\d+)\s+(\d+\.\d+\.\d+\.\d+)", combined, re.M):
            routes.append(RouteEntry(prefix=m.group(1), next_hop=m.group(2), protocol="static"))

        # ProCurve style: ip route 0.0.0.0 0.0.0.0 10.0.0.1
        for m in re.finditer(r"^ip route\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", combined, re.M):
            pfx = normalize_cidr(m.group(1), m.group(2))
            if pfx:
                routes.append(RouteEntry(prefix=pfx, next_hop=m.group(3), protocol="static"))

        # VLANs
        for m in re.finditer(r"^(\d+)\s+(\S+)\s+(?:up|down|active)", combined, re.M | re.I):
            vlans.append(VlanInfo(vlan_id=int(m.group(1)), name=m.group(2)))

        # ARP (AOS-CX): 10.50.10.10  00:50:56:aa:10:10  vlan50
        for m in re.finditer(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:.\-]{12,17})\s+(\S+)", combined, re.M):
            arp_table.append(ArpEntry(ip=m.group(1), mac=m.group(2), interface=m.group(3)))

        # MAC Table (AOS-CX): 00:50:56:aa:10:10  50  dynamic  1/1/10
        for m in re.finditer(r"^([0-9a-fA-F:.\-]{12,17})\s+(\d+)\s+\S+\s+(\S+)", combined, re.M):
            mac_table.append(MacEntry(mac=m.group(1), vlan=int(m.group(2)), interface=m.group(3)))

        # LLDP neighbor-info: 1/1/48  00:11:22:33:44:55  port3  DC-FGT-01
        for m in re.finditer(r"^(\d+/\d+/\d+|Trk\d+|lag\d+)\s+\S+\s+(\S+)\s+(\S+)", combined, re.M | re.I):
            lif, rif, rdev = m.groups()
            if rdev.lower() not in ("mac", "id", "name", "port"):
                neighbors.append(NeighborEntry(local_interface=lif, remote_device=rdev, remote_interface=rif, protocol="lldp"))

        return DeviceRecord(
            id=slugify_id(hostname),
            hostname=hostname,
            vendor=self.vendor,
            role=role or self.default_role,
            mgmt_ip=mgmt_ip,
            site=site,
            source_type=source_type,
            interfaces=interfaces,
            vlans=vlans,
            routes=routes,
            arp_table=arp_table,
            mac_table=mac_table,
            neighbors=neighbors,
            policies=policies,
            default_policy_action=self.default_policy_action,
            raw_outputs=raw_outputs,
        )

    def suggest_remediation(self, stage: str, context: Dict[str, Any]) -> Tuple[str, str]:
        dst = context.get("dst_ip", "<DST_IP>")
        if stage in ("ROUTING", "NO_ROUTE"):
            return (
                f"Add Aruba AOS-CX static route for {dst}/32",
                f"configure terminal\nip route {dst}/32 <NEXT_HOP_IP>\nwrite memory",
            )
        return super().suggest_remediation(stage, context)
