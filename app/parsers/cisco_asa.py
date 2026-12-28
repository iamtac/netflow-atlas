from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from app.models import (
    ArpEntry,
    DeviceRecord,
    DeviceRole,
    Interface,
    NatRule,
    PolicyRule,
    RouteEntry,
    VendorType,
    VpnTunnel,
)
from app.parsers.base import VendorAdapter, mask_to_prefix, normalize_cidr, slugify_id


class CiscoAsaAdapter(VendorAdapter):
    vendor = VendorType.CISCO_ASA
    display_name = "Cisco ASA / FTD"
    netmiko_device_type = "cisco_asa"
    default_role = DeviceRole.FIREWALL
    default_policy_action = "deny"
    order_of_operations = (
        "Existing Conn? -> Ingress ACL (pre-NAT, real dst!) -> Twice/Manual NAT -> "
        "Route Lookup (untranslated/post-DNAT) -> Security-Level / Zone Check -> Egress NAT"
    )
    ssh_commands = [
        ("interfaces", "show interface ip brief"),
        ("nameif", "show nameif"),
        ("routes", "show route"),
        ("nat", "show nat detail"),
        ("acls", "show access-list"),
        ("vpn", "show crypto ipsec sa"),
        ("arp", "show arp"),
        ("running_config", "show running-config"),
    ]
    api_hint = "SSH (Netmiko cisco_asa) or ASA REST API / FMC API"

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
        nat_rules: List[NatRule] = []
        policies: List[PolicyRule] = []
        tunnels: List[VpnTunnel] = []
        arp_table: List[ArpEntry] = []

        # Interface blocks
        for block in re.split(r"(?m)^interface\s+", combined)[1:]:
            lines = block.splitlines()
            if not lines:
                continue
            iname = lines[0].strip()
            body = "\n".join(lines[1:])
            nameif_m = re.search(r"nameif\s+(\S+)", body)
            seclvl_m = re.search(r"security-level\s+(\d+)", body)
            ip_m = re.search(r"ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", body)
            vlan_m = re.search(r"vlan\s+(\d+)", body)
            if nameif_m or ip_m:
                interfaces.append(
                    Interface(
                        name=iname,
                        zone=nameif_m.group(1) if nameif_m else None,
                        security_level=int(seclvl_m.group(1)) if seclvl_m else None,
                        ip=ip_m.group(1) if ip_m else None,
                        mask_len=mask_to_prefix(ip_m.group(2)) if ip_m else None,
                        vlan=int(vlan_m.group(1)) if vlan_m else None,
                        admin_up="shutdown" not in body.lower(),
                        oper_up="shutdown" not in body.lower(),
                    )
                )

        # Static routes: route <if> <net> <mask> <nh> [metric]
        for m in re.finditer(r"^route\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)(?:\s+(\d+))?", combined, re.M):
            ifname, net, mask, nh, metric = m.groups()
            prefix = normalize_cidr(net, mask)
            if prefix:
                routes.append(
                    RouteEntry(
                        prefix=prefix,
                        next_hop=nh,
                        interface=ifname,
                        protocol="static",
                        metric=int(metric) if metric else 1,
                    )
                )

        # Twice NAT: nat (inside,outside) source dynamic ...
        nseq = 10
        for m in re.finditer(r"^nat\s+\((\S+),(\S+)\)\s+source\s+(dynamic|static)\s+(\S+)\s+(\S+)", combined, re.M):
            s_zone, d_zone, mode, orig_s, trans_s = m.groups()
            nat_rules.append(
                NatRule(
                    seq=nseq,
                    name=f"ASA-NAT-{nseq}",
                    nat_type="pat" if mode == "dynamic" else "static",
                    src_zone=s_zone,
                    dst_zone=d_zone,
                    translated_src=trans_s,
                    note=f"orig={orig_s}",
                )
            )
            nseq += 10

        # ACLs: access-list <name> extended (permit|deny) ...
        pseq = 10
        for m in re.finditer(
            r"^access-list\s+(\S+)\s+extended\s+(permit|deny)\s+(ip|tcp|udp|icmp)\s+(any4?|host\s+\d+\.\d+\.\d+\.\d+|\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+)\s+(any4?|host\s+\d+\.\d+\.\d+\.\d+|\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+)(?:\s+eq\s+(\S+))?",
            combined,
            re.M | re.I,
        ):
            acl_name, action, proto, src_s, dst_s, port = m.groups()
            src_c = self._asa_addr(src_s)
            dst_c = self._asa_addr(dst_s)
            if src_c and dst_c:
                policies.append(
                    PolicyRule(
                        seq=pseq,
                        name=f"{acl_name}-{pseq}",
                        direction="inbound",
                        src_cidrs=[src_c],
                        dst_cidrs=[dst_c],
                        protocol="any" if proto.lower() == "ip" else proto.lower(),
                        dst_ports=port or "any",
                        action="allow" if action.lower() == "permit" else "deny",
                    )
                )
                pseq += 10

        # Crypto IPSec peers
        for m in re.finditer(r"current_peer\s+(\d+\.\d+\.\d+\.\d+)", combined):
            tunnels.append(VpnTunnel(name=f"IPSEC-{m.group(1)}", peer_ip=m.group(1), status="up"))

        # ARP table ("show arp"): inside 10.1.0.2 0050.56aa.1122 120
        for m in re.finditer(r"^\s*(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|[0-9a-fA-F:]{17})\s+\d+", combined, re.M):
            arp_table.append(ArpEntry(interface=m.group(1), ip=m.group(2), mac=m.group(3)))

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
            nat_rules=nat_rules,
            policies=policies,
            vpn_tunnels=tunnels,
            arp_table=arp_table,
            default_policy_action=self.default_policy_action,
            raw_outputs=raw_outputs,
        )

    def _asa_addr(self, s: str) -> Optional[str]:
        s = s.strip().lower()
        if s in ("any", "any4"):
            return "0.0.0.0/0"
        if s.startswith("host "):
            return normalize_cidr(s.split()[1])
        parts = s.split()
        if len(parts) == 2:
            return normalize_cidr(parts[0], parts[1])
        return None

    def suggest_remediation(self, stage: str, context: Dict[str, Any]) -> Tuple[str, str]:
        src = context.get("src_ip", "<SRC_IP>")
        dst = context.get("dst_ip", "<DST_IP>")
        proto = context.get("protocol", "tcp")
        port = context.get("dst_port", 443)
        in_z = context.get("zone") or "outside"
        if stage == "POLICY":
            return (
                f"Permit {proto.upper()}/{port} in ASA ACL on '{in_z}'",
                f"access-list {in_z}_in extended permit {proto} host {src} host {dst} eq {port}\npacket-tracer input {in_z} {proto} {src} 50000 {dst} {port}",
            )
        if stage in ("ROUTING", "NO_ROUTE"):
            return (
                f"Add static route on Cisco ASA for {dst}",
                f"route {in_z} {dst} 255.255.255.255 <NEXT_HOP_IP> 1",
            )
        return super().suggest_remediation(stage, context)
