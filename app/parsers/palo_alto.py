from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from app.models import (
    ArpEntry,
    DeviceRecord,
    DeviceRole,
    Interface,
    NatRule,
    NeighborEntry,
    PbrRule,
    PolicyRule,
    RouteEntry,
    RoutingNeighbor,
    VendorType,
    VpnTunnel,
)
from app.parsers.base import VendorAdapter, normalize_cidr, slugify_id


class PaloAltoAdapter(VendorAdapter):
    vendor = VendorType.PALO_ALTO
    display_name = "Palo Alto Networks (PAN-OS)"
    netmiko_device_type = "paloalto_panos"
    default_role = DeviceRole.FIREWALL
    default_policy_action = "deny"
    order_of_operations = (
        "Ingress Zone -> Route Lookup (VR) -> NAT Evaluation (DNAT/SNAT) -> "
        "Security Policy (PRE-NAT IP, PRE-NAT Src Zone, POST-NAT Dst Zone!) -> "
        "App-ID / Content-ID -> DNAT/SNAT Apply -> Egress Forward"
    )
    ssh_commands = [
        ("interfaces", "show interface logical"),
        ("routes", "show routing route"),
        ("pbr", "show running pbf-rule"),
        ("nat", "show running nat-policy"),
        ("policies", "show running security-policy"),
        ("vpn", "show vpn flow"),
        ("arp", "show arp all"),
        ("lldp", "show lldp neighbors all"),
        ("bgp", "show routing protocol bgp summary"),
        ("ospf", "show routing protocol ospf neighbor"),
    ]
    api_hint = "PAN-OS XML/REST API (X-PAN-KEY) or SSH (paloalto_panos)"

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
        arp_table: List[ArpEntry] = []
        neighbors: List[NeighborEntry] = []
        routing_neighbors: List[RoutingNeighbor] = []

        # Logical interfaces: ethernet1/1  16  198.51.100.2/30  default  untrust
        for m in re.finditer(
            r"^(ethernet\d+/\d+(?:\.\d+)?|ae\d+(?:\.\d+)?|tunnel\.\d+|loopback\.\d+)\s+\d+\s+(\d+\.\d+\.\d+\.\d+/\d+|N/A)\s+(\S+)\s+(\S+)",
            combined,
            re.M | re.I,
        ):
            iname, ip_cidr, vr, zone = m.groups()
            ip_val, mask_len = (ip_cidr.split("/")[0], int(ip_cidr.split("/")[1])) if "/" in ip_cidr else (None, None)
            interfaces.append(Interface(name=iname, ip=ip_val, mask_len=mask_len, vrf=vr, zone=zone))

        # PAN-OS set-style interface commands
        for m in re.finditer(r"set network interface ethernet (\S+) layer3 ip (\d+\.\d+\.\d+\.\d+/\d+)", combined):
            ip_val, ml = m.group(2).split("/")
            interfaces.append(Interface(name=m.group(1), ip=ip_val, mask_len=int(ml)))

        # Routing table lines: 10.20.0.0/16  10.255.0.2  10  A S  ethernet1/2
        for m in re.finditer(
            r"^(\d+\.\d+\.\d+\.\d+/\d+)\s+(\d+\.\d+\.\d+\.\d+|0\.0\.0\.0)\s+(\d+)\s+([A-Z\s]{1,6})\s+(\S+)",
            combined,
            re.M,
        ):
            prefix, nh, metric, flags, intf = m.groups()
            proto = "static"
            if "C" in flags:
                proto = "connected"
            elif "O" in flags:
                proto = "ospf"
            elif "B" in flags:
                proto = "bgp"
            routes.append(
                RouteEntry(
                    prefix=prefix,
                    next_hop=None if nh == "0.0.0.0" else nh,
                    interface=intf,
                    protocol=proto,
                    metric=int(metric),
                )
            )

        # Security policy rules from set/CLI format
        pseq = 10
        for m in re.finditer(r"set rulebase security rules (\S+) from (\S+) to (\S+) source (\S+) destination (\S+).*?action (allow|deny|drop)", combined):
            rname, sz, dz, src, dst, act = m.groups()
            policies.append(
                PolicyRule(
                    seq=pseq,
                    name=rname,
                    src_zone=sz if sz != "any" else None,
                    dst_zone=dz if dz != "any" else None,
                    src_cidrs=[normalize_cidr(src) or "0.0.0.0/0"],
                    dst_cidrs=[normalize_cidr(dst) or "0.0.0.0/0"],
                    action=act,
                )
            )
            pseq += 10

        # Block format security policies (from show running security-policy)
        for m in re.finditer(r'"([^"]+);\s*index:\s*(\d+)".*?from\s+(\S+);.*?source\s+(\S+);.*?to\s+(\S+);.*?destination\s+(\S+);.*?action\s+(allow|deny|drop);', combined, re.S):
            rname, idx, sz, src, dz, dst, act = m.groups()
            policies.append(
                PolicyRule(
                    seq=int(idx) * 10,
                    name=rname,
                    src_zone=None if sz == "any" else sz,
                    dst_zone=None if dz == "any" else dz,
                    src_cidrs=[normalize_cidr(src) or "0.0.0.0/0"],
                    dst_cidrs=[normalize_cidr(dst) or "0.0.0.0/0"],
                    action=act,
                )
            )

        # PBF rules
        for m in re.finditer(r"set rulebase pbf rules (\S+).*?action forward nexthop ip-address (\d+\.\d+\.\d+\.\d+)", combined):
            pbr_rules.append(PbrRule(seq=10, name=m.group(1), set_next_hop=m.group(2)))

        # NAT rules
        for m in re.finditer(r"set rulebase nat rules (\S+).*?translated-address (\d+\.\d+\.\d+\.\d+)", combined):
            nat_rules.append(NatRule(seq=10, name=m.group(1), nat_type="snat", translated_src=m.group(2)))

        # VPN tunnels
        for m in re.finditer(r"tunnel\.(\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(up|down)", combined, re.I):
            tunnels.append(VpnTunnel(name=f"tunnel.{m.group(1)}", peer_ip=m.group(2), status=m.group(3).lower()))

        # ARP table ("show arp all"): ethernet1/2  10.255.0.2  00:1b:17:aa:bb:cc  complete
        for m in re.finditer(
            r"^\s*(ethernet\d+/\d+(?:\.\d+)?|ae\d+(?:\.\d+)?|vlan\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})",
            combined,
            re.M | re.I,
        ):
            arp_table.append(ArpEntry(interface=m.group(1), ip=m.group(2), mac=m.group(3)))

        # LLDP neighbors ("show lldp neighbors all"): ethernet1/1  <chassis>  <port>  <system-name>
        for m in re.finditer(
            r"^\s*(ethernet\d+/\d+|ae\d+)\s+\S+\s+(\S+)\s+(\S+)",
            raw_outputs.get("lldp", ""),
            re.M | re.I,
        ):
            lif, rport, rsys = m.groups()
            if rsys.lower() not in ("system", "name", "port", "chassis", "mac"):
                neighbors.append(NeighborEntry(local_interface=lif, remote_device=rsys, remote_interface=rport, protocol="lldp"))

        # BGP summary neighbors
        for m in re.finditer(r"peer\s+\S+:\s+.*?peer-address:\s*(\d+\.\d+\.\d+\.\d+).*?remote-as:\s*(\d+).*?status:\s*(\w+)", combined, re.I | re.S):
            pip, ras, st = m.groups()
            is_up = st.lower() in ("established", "up")
            routing_neighbors.append(RoutingNeighbor(protocol="bgp", peer_ip=pip, remote_as=int(ras), state=st, is_up=is_up))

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
            neighbors=neighbors,
            routing_neighbors=routing_neighbors,
            default_policy_action=self.default_policy_action,
            raw_outputs=raw_outputs,
        )

    def suggest_remediation(self, stage: str, context: Dict[str, Any]) -> Tuple[str, str]:
        src = context.get("src_ip", "<SRC_IP>")
        dst = context.get("dst_ip", "<DST_IP>")
        proto = context.get("protocol", "tcp")
        port = context.get("dst_port", 443)
        sz = context.get("src_zone") or "any"
        dz = context.get("dst_zone") or "any"
        if stage == "POLICY":
            return (
                f"Create PAN-OS Security Policy rule ({sz} -> {dz})",
                f"set rulebase security rules ALLOW-{proto.upper()}-{port} from {sz} to {dz} source {src}/32 destination {dst}/32 service application-default action allow log-end yes\ncommit",
            )
        if stage in ("ROUTING", "NO_ROUTE"):
            return (
                f"Add static route to PAN-OS virtual-router for {dst}/32",
                f"set network virtual-router default routing-table ip static-route TO-{dst} destination {dst}/32 nexthop ip-address <NEXT_HOP_IP>\ncommit",
            )
        return super().suggest_remediation(stage, context)
