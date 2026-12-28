from __future__ import annotations

import json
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
        ("interfaces", "get system interface"),
        ("interfaces_phys", "get system interface physical"),
        ("interfaces_cfg", "show system interface"),
        ("routes", "get router info routing-table all"),
        ("pbr", "show router policy"),
        ("policies", "show firewall policy"),
        ("vip", "show firewall vip"),
        ("vpn", "get vpn ipsec tunnel summary"),
        ("bgp", "get router info bgp summary"),
        ("ospf", "get router info ospf neighbor"),
        ("arp", "get system arp"),
        ("lldp", "diagnose lldprx neighbor summary"),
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
        intf_map: Dict[str, Interface] = {}
        routes: List[RouteEntry] = []
        pbr_rules: List[PbrRule] = []
        nat_rules: List[NatRule] = []
        policies: List[PolicyRule] = []
        tunnels: List[VpnTunnel] = []
        arp_table: List[ArpEntry] = []
        neighbors: List[NeighborEntry] = []
        routing_neighbors: List[RoutingNeighbor] = []

        # --- 1A. Parse FortiOS REST JSON if returned by live API ---
        for key, text in raw_outputs.items():
            s = text.strip()
            if not s.startswith("{"):
                continue
            try:
                data = json.loads(s)
                results = data.get("results", [])
                if not isinstance(results, list):
                    continue
                if key == "routes":
                    for r in results:
                        pfx = r.get("ip_mask")
                        if pfx:
                            routes.append(
                                RouteEntry(
                                    prefix=pfx,
                                    next_hop=r.get("gateway") if r.get("gateway") not in (None, "0.0.0.0") else None,
                                    interface=r.get("interface"),
                                    protocol=str(r.get("type", "static")).lower(),
                                    admin_distance=int(r.get("distance", 10)),
                                    metric=int(r.get("metric", 0)),
                                )
                            )
                elif key == "policies":
                    for p in results:
                        src_ifs = [x.get("name") for x in p.get("srcintf", []) if isinstance(x, dict)]
                        dst_ifs = [x.get("name") for x in p.get("dstintf", []) if isinstance(x, dict)]
                        act = "allow" if str(p.get("action", "")).lower() == "accept" else "deny"
                        policies.append(
                            PolicyRule(
                                seq=int(p.get("policyid", len(policies) * 10 + 10)),
                                name=p.get("name") or f"FGT-POL-{p.get('policyid')}",
                                src_zone=src_ifs[0] if src_ifs else None,
                                dst_zone=dst_ifs[0] if dst_ifs else None,
                                action=act,
                                enabled=(p.get("status", "enable") == "enable"),
                            )
                        )
            except Exception:
                pass

        # --- 1B. Parse "get system interface physical" output (allows optional space: ==[port1] or == [port1]) ---
        for m in re.finditer(r"==\s*\[\s*([^\]]+?)\s*\](.*?)(?===\s*\[|\Z)", combined, re.S):
            iname = m.group(1).strip()
            body = m.group(2)
            # Skip group headers like == [onboard]
            if not iname or iname.lower() in ("onboard", "ha", "aggregate", "vlan", "tunnel", "loopback"):
                continue
            ip_m = re.search(r"\bip\s*[:=]\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", body, re.I)
            status_m = re.search(r"\bstatus\s*[:=]\s*(up|down)", body, re.I)
            speed_m = re.search(r"\bspeed\s*[:=]\s*(\S+)", body, re.I)
            type_m = re.search(r"\btype\s*[:=]\s*(\S+)", body, re.I)
            ip_val, ml = None, None
            if ip_m and ip_m.group(1) != "0.0.0.0":
                ip_val = ip_m.group(1)
                cidr = normalize_cidr(ip_m.group(1), ip_m.group(2))
                ml = int(cidr.split("/")[1]) if cidr else 24
            oper_up = (status_m.group(1).lower() == "up") if status_m else True
            intf_map[iname] = Interface(
                name=iname,
                ip=ip_val,
                mask_len=ml,
                zone=iname,
                oper_up=oper_up,
                admin_up=True,
                speed=speed_m.group(1) if speed_m and speed_m.group(1).lower() != "n/a" else None,
                description=type_m.group(1) if type_m else "",
            )

        # --- 1C. Parse "show system interface" / "config system interface" blocks (merges with physical!) ---
        intf_section = re.search(r"config system interface\s*\n(.*?)(?=\nend\b|\Z)", combined, re.S)
        if intf_section:
            for m in re.finditer(r'edit\s+"?([^"\r\n]+)"?\s*\r?\n(.*?)(?=\r?\n\s*next\b|\Z)', intf_section.group(1), re.S):
                iname = m.group(1).strip()
                body = m.group(2)
                if not iname:
                    continue
                ip_m = re.search(r"set ip\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", body)
                vdom_m = re.search(r'set vdom\s+"?([^"\r\n]+)"?', body)
                alias_m = re.search(r'set alias\s+"?([^"\r\n]+)"?', body)
                vlan_m = re.search(r"set vlanid\s+(\d+)", body)
                status_m = re.search(r"set status\s+(up|down)", body, re.I)
                mtu_m = re.search(r"set mtu\s+(\d+)", body)

                existing = intf_map.get(iname)
                ip_val = existing.ip if existing else None
                ml = existing.mask_len if existing else None
                if ip_m and ip_m.group(1) != "0.0.0.0":
                    ip_val = ip_m.group(1)
                    cidr = normalize_cidr(ip_m.group(1), ip_m.group(2))
                    ml = int(cidr.split("/")[1]) if cidr else 24

                admin_up = not (status_m and status_m.group(1).lower() == "down")
                oper_up = (existing.oper_up if existing else True) and admin_up
                intf_map[iname] = Interface(
                    name=iname,
                    ip=ip_val,
                    mask_len=ml,
                    vrf=vdom_m.group(1).strip() if vdom_m else (existing.vrf if existing else "default"),
                    zone=iname,
                    vlan=int(vlan_m.group(1)) if vlan_m else (existing.vlan if existing else None),
                    admin_up=admin_up,
                    oper_up=oper_up,
                    mtu=int(mtu_m.group(1)) if mtu_m else (existing.mtu if existing else 1500),
                    speed=existing.speed if existing else None,
                    description=alias_m.group(1).strip() if alias_m else (existing.description if existing else ""),
                )

        # --- 1D. Parse "get system interface" summary (single-line per interface, zero cross-line bleed!) ---
        for ln in combined.splitlines():
            m = re.search(
                r"name:\s*(\S+).*?ip:\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)(?:.*?status:\s*(up|down))?",
                ln,
                re.I,
            )
            if not m:
                continue
            iname, ip_s, mask_s, st_s = m.groups()
            if iname not in intf_map:
                ip_val = None if ip_s == "0.0.0.0" else ip_s
                cidr = normalize_cidr(ip_s, mask_s) if ip_val else None
                intf_map[iname] = Interface(
                    name=iname,
                    ip=ip_val,
                    mask_len=int(cidr.split("/")[1]) if cidr else None,
                    zone=iname,
                    oper_up=(st_s.lower() == "up") if st_s else True,
                )
            elif not intf_map[iname].ip and ip_s != "0.0.0.0":
                cidr = normalize_cidr(ip_s, mask_s)
                intf_map[iname].ip = ip_s
                intf_map[iname].mask_len = int(cidr.split("/")[1]) if cidr else 24

        # --- 2. Routes from "get router info routing-table all" ---
        for m in re.finditer(
            r"^([CSOBR])\*?\s*(?:E[12]|IA|EX|N[12])?\s+(\d+\.\d+\.\d+\.\d+/\d+)\s+(?:\[(\d+)/(\d+)\]\s+via\s+(\d+\.\d+\.\d+\.\d+),\s*(\S+)|is directly connected,\s*(\S+))",
            combined,
            re.M,
        ):
            code, prefix, ad, metric, via_ip, via_if, conn_if = m.groups()
            pmap = {"C": "connected", "S": "static", "O": "ospf", "B": "bgp", "R": "rip"}
            ifname = (via_if or conn_if or "").strip().rstrip(",\r")
            routes.append(
                RouteEntry(
                    prefix=prefix,
                    next_hop=via_ip,
                    interface=ifname,
                    protocol=pmap.get(code, "static"),
                    admin_distance=int(ad) if ad else 0,
                    metric=int(metric) if metric else 0,
                )
            )
            # Also ensure interface referenced by route exists
            if ifname and ifname not in intf_map:
                intf_map[ifname] = Interface(name=ifname, zone=ifname, oper_up=True)

        # Also handle CRLF/indented FortiGate route lines missed by ^ anchor
        if not routes:
            for m in re.finditer(
                r"([CSOBR])\*?\s+(?:E[12]|IA|EX|N[12]\s+)?(\d+\.\d+\.\d+\.\d+/\d+)\s+(?:\[(\d+)/(\d+)\]\s+via\s+(\d+\.\d+\.\d+\.\d+),\s*(\S+)|is directly connected,\s*(\S+))",
                combined,
            ):
                code, prefix, ad, metric, via_ip, via_if, conn_if = m.groups()
                pmap = {"C": "connected", "S": "static", "O": "ospf", "B": "bgp", "R": "rip"}
                ifname = (via_if or conn_if or "").strip().rstrip(",\r")
                routes.append(RouteEntry(prefix=prefix, next_hop=via_ip, interface=ifname, protocol=pmap.get(code, "static"), admin_distance=int(ad) if ad else 0, metric=int(metric) if metric else 0))
                if ifname and ifname not in intf_map:
                    intf_map[ifname] = Interface(name=ifname, zone=ifname, oper_up=True)

        # --- 3. Firewall policies ---
        pol_section = re.search(r"config firewall policy\s*\n(.*?)(?=\nend\b|\Z)", combined, re.S)
        if pol_section:
            for m in re.finditer(r"edit\s+(\d+)\s*\r?\n(.*?)(?=\r?\n\s*next\b|\Z)", pol_section.group(1), re.S):
                pid, body = m.groups()
                name_m = re.search(r'set name\s+"([^"]+)"', body)
                srcif_m = re.search(r'set srcintf\s+"([^"]+)"', body)
                dstif_m = re.search(r'set dstintf\s+"([^"]+)"', body)
                act_m = re.search(r"set action\s+(accept|deny)", body)
                nat_m = re.search(r"set nat\s+enable", body)
                svc_m = re.search(r'set service\s+"([^"]+)"', body)
                log_m = re.search(r"set logtraffic\s+(all|utm)", body)
                policies.append(
                    PolicyRule(
                        seq=int(pid),
                        name=name_m.group(1) if name_m else f"FGT-POL-{pid}",
                        src_zone=srcif_m.group(1) if srcif_m else None,
                        dst_zone=dstif_m.group(1) if dstif_m else None,
                        action="allow" if (act_m and act_m.group(1) == "accept") else "deny",
                        app_hint=svc_m.group(1) if svc_m else None,
                        log=bool(log_m),
                        note="NAT enabled" if nat_m else "",
                    )
                )
                for z in (srcif_m.group(1) if srcif_m else None, dstif_m.group(1) if dstif_m else None):
                    if z and z.lower() not in ("any", "all") and z not in intf_map:
                        intf_map[z] = Interface(name=z, zone=z, oper_up=True)

        # --- 4. VIPs (DNAT) ---
        vip_section = re.search(r"config firewall vip\s*\n(.*?)(?=\nend\b|\Z)", combined, re.S)
        if vip_section:
            for m in re.finditer(r'edit\s+"([^"]+)"\s*\r?\n(.*?)(?=\r?\n\s*next\b|\Z)', vip_section.group(1), re.S):
                vname, body = m.groups()
                ext_m = re.search(r"set extip\s+(\d+\.\d+\.\d+\.\d+)", body)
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

        # --- 5. VPN summary ---
        for m in re.finditer(r"'([^']+)'\s+(\d+\.\d+\.\d+\.\d+):\d+\s+selectors", combined):
            tunnels.append(VpnTunnel(name=m.group(1), peer_ip=m.group(2), status="up"))

        # --- 6. ARP table ("get system arp"): 192.168.162.1  0  00:50:56:c0:00:08  port1 ---
        for m in re.finditer(r"^(\d+\.\d+\.\d+\.\d+)\s+\d+\s+([0-9a-fA-F:]{17})\s+(\S+)", combined, re.M):
            arp_table.append(ArpEntry(ip=m.group(1), mac=m.group(2), interface=m.group(3)))

        # --- 7. BGP summary neighbors ---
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

        # --- 8. OSPF neighbors ---
        for m in re.finditer(
            r"^(\d+\.\d+\.\d+\.\d+)\s+\d+\s+(FULL|2WAY|INIT|EXSTART|EXCHANGE|LOADING|DOWN)(?:/\S+)?\s+\S+\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)",
            combined,
            re.M | re.I,
        ):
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

        # --- 9. LLDP neighbors ("diagnose lldprx neighbor summary") ---
        for m in re.finditer(
            r"^\s*(port\d+|wan\d+|lan\d+|internal\S*|dmz\S*|mgmt\S*|\S+_\S+)\s+\S+\s+\S+\s+(\S+)(?:\s+(\S+))?",
            raw_outputs.get("lldp", ""),
            re.M | re.I,
        ):
            lif, rdev, rport = m.groups()
            if rdev.lower() in ("name", "system", "neighbor", "port", "chassis", "mac"):
                continue
            neighbors.append(
                NeighborEntry(local_interface=lif, remote_device=rdev, remote_interface=rport or "", protocol="lldp")
            )

        return DeviceRecord(
            id=slugify_id(hostname),
            hostname=hostname,
            vendor=self.vendor,
            role=role or self.default_role,
            mgmt_ip=mgmt_ip,
            site=site,
            source_type=source_type,
            interfaces=list(intf_map.values()),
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
