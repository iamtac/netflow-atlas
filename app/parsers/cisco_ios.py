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
    PbrRule,
    PolicyRule,
    RouteEntry,
    RoutingNeighbor,
    VendorType,
    VlanInfo,
    VrfInfo,
)
from app.parsers.base import (
    VendorAdapter,
    mask_to_prefix,
    normalize_cidr,
    parse_wildcard_to_cidr,
    slugify_id,
)


class CiscoIosAdapter(VendorAdapter):
    vendor = VendorType.CISCO_IOS
    display_name = "Cisco IOS / IOS-XE / NX-OS"
    netmiko_device_type = "cisco_ios"
    default_role = DeviceRole.ROUTER
    default_policy_action = "allow"
    order_of_operations = (
        "Ingress ACL -> Inbound NAT (outside->inside) -> PBR (route-map) -> "
        "CEF/RIB Lookup (VRF LPM) -> Outbound NAT (inside->outside) -> Egress ACL"
    )
    ssh_commands = [
        ("interfaces", "show ip interface brief"),
        ("running_config", "show running-config"),
        ("routes", "show ip route"),
        ("vrfs", "show vrf"),
        ("pbr", "show route-map"),
        ("acls", "show access-lists"),
        ("nat", "show ip nat translations"),
        ("arp", "show ip arp"),
        ("mac", "show mac address-table"),
        ("bgp", "show ip bgp summary"),
        ("ospf", "show ip ospf neighbor"),
        ("eigrp", "show ip eigrp neighbors"),
        ("cdp", "show cdp neighbors detail"),
        ("lldp", "show lldp neighbors detail"),
        ("vlans", "show vlan brief"),
    ]
    api_hint = "SSH (Netmiko cisco_ios / cisco_nxos) or RESTCONF"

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
        dev_id = slugify_id(hostname)
        interfaces: Dict[str, Interface] = {}
        vrfs: Dict[str, VrfInfo] = {}
        routes: List[RouteEntry] = []
        policies: List[PolicyRule] = []
        pbr_rules: List[PbrRule] = []
        arp_table: List[ArpEntry] = []
        mac_table: List[MacEntry] = []
        neighbors: List[NeighborEntry] = []
        routing_neighbors: List[RoutingNeighbor] = []
        vlans: List[VlanInfo] = []

        # Parse VRFs
        for m in re.finditer(r"^(?:vrf definition|ip vrf)\s+(\S+)", combined, re.M):
            vname = m.group(1)
            vrfs.setdefault(vname, VrfInfo(name=vname))

        # Parse running-config interfaces
        intf_blocks = re.split(r"(?m)^interface\s+", combined)
        for block in intf_blocks[1:]:
            lines = block.splitlines()
            if not lines:
                continue
            iname = lines[0].strip()
            if not re.match(r"^(Gigabit|TenGig|Fast|Ethernet|Eth|Vlan|Loopback|Tunnel|Port-channel|Serial|Mgmt)", iname, re.I):
                continue
            body = "\n".join(lines[1:])
            ip_m = re.search(r"ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", body)
            vrf_m = re.search(r"(?:vrf forwarding|ip vrf forwarding|vrf member)\s+(\S+)", body)
            desc_m = re.search(r"description\s+(.+)", body)
            vlan_m = re.search(r"switchport access vlan\s+(\d+)", body)
            trunk = "switchport mode trunk" in body.lower()
            allowed_m = re.search(r"switchport trunk allowed vlan\s+([\d,-]+)", body)
            allowed: List[int] = []
            if allowed_m:
                for tok in allowed_m.group(1).split(","):
                    if "-" in tok:
                        a, b = tok.split("-", 1)
                        allowed.extend(range(int(a), int(b) + 1))
                    elif tok.isdigit():
                        allowed.append(int(tok))
            admin_up = not bool(re.search(r"^\s*shutdown\s*$", body, re.M))
            ip_val = ip_m.group(1) if ip_m else None
            mask_len = mask_to_prefix(ip_m.group(2)) if ip_m else None
            vrf_name = vrf_m.group(1) if vrf_m else "default"
            if vrf_name != "default":
                vrfs.setdefault(vrf_name, VrfInfo(name=vrf_name))
            interfaces[iname] = Interface(
                name=iname,
                ip=ip_val,
                mask_len=mask_len,
                vrf=vrf_name,
                vlan=int(vlan_m.group(1)) if vlan_m else None,
                is_trunk=trunk,
                allowed_vlans=allowed,
                admin_up=admin_up,
                oper_up=admin_up,
                description=desc_m.group(1).strip() if desc_m else "",
            )

        # Fallback: show ip interface brief
        for m in re.finditer(r"^((?:Gi|Te|Fa|Eth|Vl|Lo|Tu|Po)\S+)\s+(\d+\.\d+\.\d+\.\d+|unassigned)\s+\S+\s+\S+\s+(up|down|administratively down)\s+(up|down)", combined, re.M):
            iname, ip_s, admin_s, oper_s = m.groups()
            if iname not in interfaces:
                interfaces[iname] = Interface(
                    name=iname,
                    ip=None if ip_s == "unassigned" else ip_s,
                    mask_len=24 if ip_s != "unassigned" else None,
                    admin_up=(admin_s == "up"),
                    oper_up=(oper_s == "up"),
                )

        # Parse static routes from config
        for m in re.finditer(
            r"^ip route\s+(?:vrf\s+(\S+)\s+)?(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)(?:\s+(\d+))?",
            combined,
            re.M,
        ):
            vrf_name, net, mask, nh_or_if, ad = m.groups()
            prefix = normalize_cidr(net, mask)
            if not prefix:
                continue
            is_blackhole = nh_or_if.lower().startswith("null")
            is_ip = bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", nh_or_if))
            routes.append(
                RouteEntry(
                    prefix=prefix,
                    next_hop=nh_or_if if is_ip else None,
                    interface=None if (is_ip or is_blackhole) else nh_or_if,
                    vrf=vrf_name or "default",
                    protocol="static",
                    admin_distance=int(ad) if ad else 1,
                    is_blackhole=is_blackhole,
                )
            )

        # Parse show ip route lines
        proto_map = {"C": "connected", "L": "local", "S": "static", "O": "ospf", "B": "bgp", "D": "eigrp"}
        for m in re.finditer(
            r"^([CLSBDO])\*?\s*(?:E[12]|IA|EX|N[12])?\s+(\d+\.\d+\.\d+\.\d+/\d+)\s+(?:\[(\d+)/(\d+)\]\s+via\s+(\d+\.\d+\.\d+\.\d+)(?:,\s*\S+,\s*(\S+))?|is directly connected,\s*(\S+))",
            combined,
            re.M,
        ):
            pcode, prefix, ad, metric, via_ip, via_if, conn_if = m.groups()
            if pcode == "L":
                continue
            routes.append(
                RouteEntry(
                    prefix=prefix,
                    next_hop=via_ip,
                    interface=via_if or conn_if,
                    protocol=proto_map.get(pcode, "static"),
                    admin_distance=int(ad) if ad else 0,
                    metric=int(metric) if metric else 0,
                )
            )

        # Parse ACL lines (extended)
        seq = 10
        for m in re.finditer(
            r"(?:access-list\s+\S+\s+)?(permit|deny)\s+(ip|tcp|udp|icmp)\s+(any|host\s+\d+\.\d+\.\d+\.\d+|\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+)\s+(any|host\s+\d+\.\d+\.\d+\.\d+|\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+)(?:\s+eq\s+(\S+))?",
            combined,
            re.I,
        ):
            action, proto, src_s, dst_s, port = m.groups()
            src_cidr = self._parse_acl_addr(src_s)
            dst_cidr = self._parse_acl_addr(dst_s)
            if src_cidr and dst_cidr:
                policies.append(
                    PolicyRule(
                        seq=seq,
                        name=f"ACL-{seq}",
                        direction="inbound",
                        src_cidrs=[src_cidr],
                        dst_cidrs=[dst_cidr],
                        protocol="any" if proto.lower() == "ip" else proto.lower(),
                        dst_ports=port or "any",
                        action="allow" if action.lower() == "permit" else "deny",
                    )
                )
                seq += 10

        # Parse route-map PBR entries
        pbr_seq = 10
        for m in re.finditer(
            r"^route-map\s+(\S+)\s+(permit|deny)\s+(\d+)(.*?)(?=^route-map|\Z|^!)",
            combined,
            re.M | re.S,
        ):
            rm_name, rm_act, rm_seq, rm_body = m.groups()
            nh_m = re.search(r"set ip next-hop\s+(\d+\.\d+\.\d+\.\d+)", rm_body)
            if_m = re.search(r"set interface\s+(\S+)", rm_body)
            if nh_m or if_m:
                pbr_rules.append(
                    PbrRule(
                        seq=int(rm_seq) if rm_seq.isdigit() else pbr_seq,
                        name=f"{rm_name}-{rm_seq}",
                        action="forward" if rm_act == "permit" else "fallback_rib",
                        set_next_hop=nh_m.group(1) if nh_m else None,
                        set_interface=if_m.group(1) if if_m else None,
                    )
                )
                pbr_seq += 10

        # Parse ARP
        for m in re.finditer(r"Internet\s+(\d+\.\d+\.\d+\.\d+)\s+\S+\s+([0-9a-fA-F.]+)\s+ARPA\s+(\S+)", combined):
            arp_table.append(ArpEntry(ip=m.group(1), mac=m.group(2), interface=m.group(3)))

        # Parse MAC address table: 50  0050.56aa.1010  DYNAMIC  Gi1/0/10
        for m in re.finditer(r"^\s*\*?\s*(\d+)\s+([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}|[0-9a-fA-F:]{17})\s+\S+\s+(?:\S+\s+)*?((?:Gi|Te|Fa|Eth|Po|Twe|Hu)\S+)", combined, re.M):
            mac_table.append(MacEntry(vlan=int(m.group(1)), mac=m.group(2), interface=m.group(3)))

        # Parse CDP neighbor detail blocks (includes remote IP to prevent duplicate ghost nodes!)
        for blk in re.split(r"(?m)^Device ID:\s*", combined)[1:]:
            lines = blk.splitlines()
            if not lines:
                continue
            rdev = lines[0].strip().split()[0]
            if_m = re.search(r"Interface:\s*([^,\s]+),\s*Port ID.*?:\s*(\S+)", blk)
            if not if_m:
                continue
            ip_m = re.search(r"IP address:\s*(\d+\.\d+\.\d+\.\d+)", blk)
            neighbors.append(
                NeighborEntry(
                    local_interface=if_m.group(1),
                    remote_device=rdev,
                    remote_interface=if_m.group(2),
                    remote_ip=ip_m.group(1) if ip_m else None,
                    protocol="cdp",
                )
            )
        # Parse LLDP detail blocks
        for blk in re.split(r"(?m)^Local Intf:\s*", combined)[1:]:
            lines = blk.splitlines()
            if not lines:
                continue
            lif = lines[0].strip()
            sys_m = re.search(r"System Name:\s*(\S+)", blk)
            pid_m = re.search(r"Port id:\s*(\S+)", blk)
            ip_m = re.search(r"IP:\s*(\d+\.\d+\.\d+\.\d+)", blk)
            if sys_m:
                neighbors.append(
                    NeighborEntry(
                        local_interface=lif,
                        remote_device=sys_m.group(1),
                        remote_interface=pid_m.group(1) if pid_m else "",
                        remote_ip=ip_m.group(1) if ip_m else None,
                        protocol="lldp",
                    )
                )

        # Parse VLAN brief
        for m in re.finditer(r"^(\d+)\s+(\S+)\s+(active|suspend)", combined, re.M):
            vlans.append(VlanInfo(vlan_id=int(m.group(1)), name=m.group(2), status=m.group(3)))

        # Parse BGP summary neighbors: 198.51.100.1  4  64512  ...  41d12h  912 (or Active/Idle)
        for m in re.finditer(r"^(\d+\.\d+\.\d+\.\d+)\s+4\s+(\d+)\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+(\S+)\s+(\S+)", combined, re.M):
            peer_ip, ras, uptime, pfx_or_state = m.groups()
            is_up = pfx_or_state.isdigit()
            routing_neighbors.append(
                RoutingNeighbor(
                    protocol="bgp",
                    peer_ip=peer_ip,
                    remote_as=int(ras),
                    uptime=uptime,
                    state="Established" if is_up else pfx_or_state,
                    is_up=is_up,
                    prefixes_received=int(pfx_or_state) if is_up else 0,
                )
            )

        # Parse OSPF neighbors: 10.255.0.2  1  FULL/DR  00:00:35  10.255.0.2  GigabitEthernet0/1
        for m in re.finditer(r"^(\d+\.\d+\.\d+\.\d+)\s+\d+\s+(FULL|2WAY|INIT|EXSTART|EXCHANGE|LOADING|DOWN)(?:/\S+)?\s+\S+\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)", combined, re.M | re.I):
            rid, state, addr, intf = m.groups()
            st_u = state.upper()
            routing_neighbors.append(
                RoutingNeighbor(
                    protocol="ospf",
                    router_id=rid,
                    peer_ip=addr,
                    interface=intf,
                    state=st_u,
                    is_up=(st_u == "FULL"),
                )
            )

        # Parse EIGRP neighbors: 0  10.255.99.2  Gi0/2  12  01:14:22  14  200  0  45
        eigrp_as_m = re.search(r"EIGRP-IPv4 Neighbors for AS\((\d+)\)", combined, re.I)
        eigrp_as = int(eigrp_as_m.group(1)) if eigrp_as_m else None
        for m in re.finditer(r"^\s*\d+\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\d+)\s+(\S+)\s+\d+\s+\d+\s+\d+\s+\d+", combined, re.M):
            addr, intf, hold, uptime = m.groups()
            is_up = int(hold) > 0
            routing_neighbors.append(
                RoutingNeighbor(
                    protocol="eigrp",
                    peer_ip=addr,
                    interface=intf,
                    remote_as=eigrp_as,
                    uptime=uptime,
                    state="UP" if is_up else "DOWN",
                    is_up=is_up,
                    note=f"Hold {hold}s",
                )
            )

        # Deduplicate identical routes parsed from both running-config and 'show ip route'
        dedup_routes: List[RouteEntry] = []
        seen_rt = set()
        for rt in routes:
            rk = (rt.vrf, rt.prefix, rt.next_hop or "", rt.interface or "", rt.protocol)
            if rk not in seen_rt:
                seen_rt.add(rk)
                dedup_routes.append(rt)

        return DeviceRecord(
            id=dev_id,
            hostname=hostname,
            vendor=self.vendor,
            role=role or self.default_role,
            mgmt_ip=mgmt_ip,
            site=site,
            source_type=source_type,
            interfaces=list(interfaces.values()),
            vrfs=list(vrfs.values()) or [VrfInfo(name="default")],
            routes=dedup_routes,
            pbr_rules=pbr_rules,
            policies=policies,
            arp_table=arp_table,
            mac_table=mac_table,
            neighbors=neighbors,
            routing_neighbors=routing_neighbors,
            vlans=vlans,
            default_policy_action=self.default_policy_action,
            raw_outputs=raw_outputs,
        )

    def _parse_acl_addr(self, token: str) -> Optional[str]:
        tok = token.strip().lower()
        if tok == "any":
            return "0.0.0.0/0"
        if tok.startswith("host "):
            return normalize_cidr(tok.split()[1])
        parts = tok.split()
        if len(parts) == 2:
            return parse_wildcard_to_cidr(parts[0], parts[1])
        return None

    def suggest_remediation(self, stage: str, context: Dict[str, Any]) -> Tuple[str, str]:
        src = context.get("src_ip", "<SRC_IP>")
        dst = context.get("dst_ip", "<DST_IP>")
        proto = context.get("protocol", "tcp")
        port = context.get("dst_port", 443)
        vrf = context.get("vrf", "default")
        if stage in ("ROUTING", "NO_ROUTE", "BLACKHOLE"):
            vrf_cmd = f"vrf {vrf} " if vrf and vrf != "default" else ""
            return (
                f"Add IOS static route for {dst}/32 in VRF '{vrf}'",
                f"configure terminal\nip route {vrf_cmd}{dst} 255.255.255.255 <NEXT_HOP_IP>\nend\nwrite memory",
            )
        if stage == "POLICY":
            return (
                f"Insert permit ACE in Cisco ACL for {proto.upper()}/{port}",
                f"configure terminal\nip access-list extended <ACL_NAME>\n 5 permit {proto} host {src} host {dst} eq {port}\nend",
            )
        if stage == "PBR":
            return (
                "Verify PBR next-hop reachability or update route-map",
                f"show ip route {dst}\nshow route-map <RM_NAME>\n! Update next-hop or add fallback recursion.",
            )
        return super().suggest_remediation(stage, context)
