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
from app.parsers.base import VendorAdapter, normalize_cidr, slugify_id


class CheckPointAdapter(VendorAdapter):
    vendor = VendorType.CHECKPOINT
    display_name = "Check Point Gaia / R8x"
    netmiko_device_type = "checkpoint_gaia"
    default_role = DeviceRole.FIREWALL
    default_policy_action = "deny"
    order_of_operations = (
        "Ingress Interface -> Anti-Spoofing Check -> Security Rulebase (pre-NAT IP/port!) -> "
        "Hide/Static NAT (DNAT & SNAT) -> Route Lookup -> IPSec Community Check -> Egress Forward"
    )
    ssh_commands = [
        ("interfaces", "show interfaces all"),
        ("routes", "show route"),
        ("arp", "show arp dynamic all"),
        ("vpn", "vpn tu tlist"),
        ("config", "show configuration"),
    ]
    api_hint = "Check Point Management Web API (SID token) or SSH (checkpoint_gaia)"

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

        # Gaia interfaces: set interface eth0 ipv4-address 10.0.0.1 mask-length 24
        for m in re.finditer(r"set interface\s+(\S+)\s+ipv4-address\s+(\d+\.\d+\.\d+\.\d+)\s+mask-length\s+(\d+)", combined):
            interfaces.append(Interface(name=m.group(1), ip=m.group(2), mask_len=int(m.group(3)), zone=m.group(1)))

        # Gaia routes: set static-route 10.20.0.0/16 nexthop gateway address 10.0.0.254 on
        for m in re.finditer(r"set static-route\s+(\d+\.\d+\.\d+\.\d+/\d+|default)\s+nexthop\s+gateway\s+address\s+(\d+\.\d+\.\d+\.\d+)", combined):
            pfx = "0.0.0.0/0" if m.group(1) == "default" else m.group(1)
            routes.append(RouteEntry(prefix=pfx, next_hop=m.group(2), protocol="static"))

        # show route style: S 10.20.0.0/16 via 10.0.0.254, eth1
        for m in re.finditer(r"^([CSOB])\s+(\d+\.\d+\.\d+\.\d+/\d+)\s+(?:via\s+(\d+\.\d+\.\d+\.\d+),\s*(\S+)|is directly connected,\s*(\S+))", combined, re.M):
            code, pfx, nh, vif, cif = m.groups()
            pmap = {"C": "connected", "S": "static", "O": "ospf", "B": "bgp"}
            routes.append(RouteEntry(prefix=pfx, next_hop=nh, interface=vif or cif, protocol=pmap.get(code, "static")))

        # Simple rulebase lines (from mgmt_cli export or text): rule <name> src <cidr> dst <cidr> svc <port> action <allow|drop>
        seq = 10
        for m in re.finditer(r"rule\s+(\S+)\s+src\s+(\S+)\s+dst\s+(\S+)\s+svc\s+(\S+)\s+action\s+(accept|allow|drop|reject)", combined, re.I):
            rname, src, dst, svc, act = m.groups()
            policies.append(
                PolicyRule(
                    seq=seq,
                    name=rname,
                    src_cidrs=[normalize_cidr(src) or "0.0.0.0/0"],
                    dst_cidrs=[normalize_cidr(dst) or "0.0.0.0/0"],
                    dst_ports=svc if svc.lower() != "any" else "any",
                    action="allow" if act.lower() in ("accept", "allow") else "drop",
                )
            )
            seq += 10

        # Gaia ARP table ("show arp dynamic all"): 10.6.0.254  00:1c:7f:aa:bb:cc  eth0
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
            nat_rules=nat_rules,
            policies=policies,
            vpn_tunnels=tunnels,
            arp_table=arp_table,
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
                f"Add Check Point R8x access rule for {proto}/{port}",
                f'mgmt_cli add access-rule layer "Network" position top name "ALLOW-{proto}-{port}" source "{src}" destination "{dst}" service "{proto}_{port}" action "Accept" track.type "Log"\nmgmt_cli publish',
            )
        if stage in ("ROUTING", "NO_ROUTE"):
            return (
                f"Add Gaia static route for {dst}/32",
                f"set static-route {dst}/32 nexthop gateway address <NEXT_HOP_IP> on\nsave config",
            )
        return super().suggest_remediation(stage, context)
