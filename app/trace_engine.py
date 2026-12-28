from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from app.models import (
    BreakAnalysis,
    DeviceRecord,
    DeviceRole,
    HopStageCheck,
    Interface,
    NatRule,
    PbrRule,
    PolicyRule,
    RouteEntry,
    TopologyEdge,
    TraceHop,
    TraceRequest,
    TraceResult,
    VendorType,
    VirtualServer,
    VpnTunnel,
)
from app.parsers.registry import get_adapter
from app.topology_builder import find_edge_between


@dataclass
class PacketState:
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int
    dst_port: int
    vrf: str = "default"
    app_hint: Optional[str] = None

    def snapshot(self) -> Dict[str, Any]:
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "protocol": self.protocol.upper(),
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "vrf": self.vrf,
        }


def _ip_in_cidr(ip_str: str, cidr_str: str) -> bool:
    if not cidr_str or cidr_str.lower() in ("any", "all", "any4"):
        return True
    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
        if "/" in cidr_str:
            net = ipaddress.IPv4Network(cidr_str, strict=False)
            return ip_obj in net
        return ip_obj == ipaddress.IPv4Address(cidr_str)
    except ValueError:
        return False


def _ip_in_any(ip_str: str, cidrs: List[str], addr_objects: Dict[str, List[str]]) -> bool:
    if not cidrs:
        return True
    for c in cidrs:
        if c in addr_objects:
            if any(_ip_in_cidr(ip_str, sub) for sub in addr_objects[c]):
                return True
        elif _ip_in_cidr(ip_str, c):
            return True
    return False


def _proto_match(pkt_proto: str, rule_proto: str) -> bool:
    rp = (rule_proto or "any").lower()
    if rp in ("any", "ip", "all"):
        return True
    return pkt_proto.lower() == rp


def _port_match(pkt_port: int, rule_ports: str, pkt_proto: str) -> bool:
    if pkt_proto.lower() == "icmp":
        return True
    spec = (rule_ports or "any").strip().lower()
    if spec in ("any", "all", "0"):
        return True
    named = {"http": "80", "https": "443", "ssh": "22", "dns": "53", "rdp": "3389", "sql": "1433", "postgres": "5432", "mysql": "3306", "snmp": "161"}
    spec = named.get(spec, spec)
    for token in spec.split(","):
        tok = token.strip()
        if not tok:
            continue
        if "-" in tok:
            try:
                lo, hi = tok.split("-", 1)
                if int(lo) <= pkt_port <= int(hi):
                    return True
            except ValueError:
                continue
        else:
            try:
                if pkt_port == int(tok):
                    return True
            except ValueError:
                continue
    return False


def _match_interface_for_ip(dev: DeviceRecord, ip_str: str, vrf: Optional[str] = None) -> Optional[Interface]:
    best: Optional[Tuple[int, Interface]] = None
    for intf in dev.interfaces:
        if not intf.ip or intf.mask_len is None:
            continue
        if vrf and intf.vrf != vrf:
            continue
        try:
            net = ipaddress.IPv4Network(f"{intf.ip}/{intf.mask_len}", strict=False)
            if ipaddress.IPv4Address(ip_str) in net:
                if best is None or intf.mask_len > best[0]:
                    best = (intf.mask_len, intf)
        except ValueError:
            continue
    return best[1] if best else None


def _find_interface_by_name(dev: DeviceRecord, name: Optional[str]) -> Optional[Interface]:
    if not name:
        return None
    for intf in dev.interfaces:
        if intf.name.lower() == name.lower():
            return intf
    return None


def _device_owns_ip(dev: DeviceRecord, ip_str: str) -> bool:
    for intf in dev.interfaces:
        if intf.ip == ip_str or ip_str in intf.secondary_ips:
            return True
    if dev.mgmt_ip == ip_str:
        return True
    return False


def _find_next_device_by_ip(devices: List[DeviceRecord], next_hop_ip: str, exclude_id: str) -> Optional[DeviceRecord]:
    for dev in devices:
        if dev.id == exclude_id:
            continue
        for intf in dev.interfaces:
            if intf.ip == next_hop_ip or next_hop_ip in intf.secondary_ips:
                return dev
    return None


def _find_device_for_tunnel(devices: List[DeviceRecord], dev: DeviceRecord, tunnel: VpnTunnel) -> Optional[DeviceRecord]:
    if tunnel.peer_device_id:
        for d in devices:
            if d.id == tunnel.peer_device_id and d.id != dev.id:
                return d
    if tunnel.peer_ip:
        return _find_next_device_by_ip(devices, tunnel.peer_ip, dev.id)
    return None


def _longest_prefix_match_all(dev: DeviceRecord, dst_ip: str, vrf: str) -> List[RouteEntry]:
    """Return all equal-cost best-matching routes (for LPM + ECMP detection)."""
    candidates: List[Tuple[int, int, int, RouteEntry]] = []
    for r in dev.routes:
        if r.vrf != vrf:
            continue
        if _ip_in_cidr(dst_ip, r.prefix):
            try:
                plen = ipaddress.IPv4Network(r.prefix, strict=False).prefixlen
            except ValueError:
                continue
            candidates.append((-plen, r.admin_distance, r.metric, r))
    for intf in dev.interfaces:
        if intf.vrf != vrf or not intf.ip or intf.mask_len is None or not intf.oper_up:
            continue
        try:
            net = ipaddress.IPv4Network(f"{intf.ip}/{intf.mask_len}", strict=False)
            if ipaddress.IPv4Address(dst_ip) in net:
                synth = RouteEntry(prefix=str(net), interface=intf.name, vrf=vrf, protocol="connected", admin_distance=0, metric=0)
                candidates.append((-intf.mask_len, 0, 0, synth))
        except ValueError:
            continue
    if not candidates:
        return []
    candidates.sort(key=lambda x: (x[0], x[1], x[2]))
    best_key = (candidates[0][0], candidates[0][1], candidates[0][2])
    return [c[3] for c in candidates if (c[0], c[1], c[2]) == best_key]


def _longest_prefix_match(dev: DeviceRecord, dst_ip: str, vrf: str) -> Optional[RouteEntry]:
    matches = _longest_prefix_match_all(dev, dst_ip, vrf)
    return matches[0] if matches else None


def _match_pbr(dev: DeviceRecord, pkt: PacketState, ingress_if: Optional[str]) -> Optional[PbrRule]:
    for rule in sorted(dev.pbr_rules, key=lambda r: r.seq):
        if not rule.enabled:
            continue
        if rule.vrf and rule.vrf != pkt.vrf and rule.vrf != "any":
            continue
        if rule.ingress_interface and ingress_if and rule.ingress_interface.lower() != ingress_if.lower():
            continue
        if not _ip_in_any(pkt.src_ip, rule.src_cidrs, dev.address_objects):
            continue
        if not _ip_in_any(pkt.dst_ip, rule.dst_cidrs, dev.address_objects):
            continue
        if not _proto_match(pkt.protocol, rule.protocol):
            continue
        if not _port_match(pkt.dst_port, rule.dst_ports, pkt.protocol):
            continue
        return rule
    return None


def _match_nat(
    dev: DeviceRecord,
    pkt: PacketState,
    nat_types: Tuple[str, ...],
    src_zone: Optional[str] = None,
    dst_zone: Optional[str] = None,
    ingress_if: Optional[str] = None,
    egress_if: Optional[str] = None,
) -> Optional[NatRule]:
    for rule in sorted(dev.nat_rules, key=lambda r: r.seq):
        if not rule.enabled:
            continue
        if rule.nat_type not in nat_types:
            continue
        if rule.src_zone and src_zone and rule.src_zone.lower() not in (src_zone.lower(), "any"):
            continue
        if rule.dst_zone and dst_zone and rule.dst_zone.lower() not in (dst_zone.lower(), "any"):
            continue
        if rule.ingress_interface and ingress_if and rule.ingress_interface.lower() != ingress_if.lower():
            continue
        if rule.egress_interface and egress_if and rule.egress_interface.lower() != egress_if.lower():
            continue
        if not _ip_in_any(pkt.src_ip, rule.src_cidrs, dev.address_objects):
            continue
        if not _ip_in_any(pkt.dst_ip, rule.dst_cidrs, dev.address_objects):
            continue
        if not _proto_match(pkt.protocol, rule.protocol):
            continue
        if not _port_match(pkt.dst_port, rule.dst_ports, pkt.protocol):
            continue
        return rule
    return None


def _match_policy(
    dev: DeviceRecord,
    pkt: PacketState,
    src_zone: Optional[str] = None,
    dst_zone: Optional[str] = None,
    ingress_if: Optional[str] = None,
    egress_if: Optional[str] = None,
    directions: Optional[Tuple[str, ...]] = None,
) -> Optional[PolicyRule]:
    for rule in sorted(dev.policies, key=lambda r: r.seq):
        if not rule.enabled:
            continue
        if directions and rule.direction not in directions:
            continue
        if rule.src_zone and rule.src_zone.lower() != "any":
            if not src_zone or rule.src_zone.lower() != src_zone.lower():
                continue
        if rule.dst_zone and rule.dst_zone.lower() != "any":
            if not dst_zone or rule.dst_zone.lower() != dst_zone.lower():
                continue
        if rule.ingress_interface and ingress_if and rule.ingress_interface.lower() != ingress_if.lower():
            continue
        if rule.egress_interface and egress_if and rule.egress_interface.lower() != egress_if.lower():
            continue
        if not _ip_in_any(pkt.src_ip, rule.src_cidrs, dev.address_objects):
            continue
        if not _ip_in_any(pkt.dst_ip, rule.dst_cidrs, dev.address_objects):
            continue
        if not _proto_match(pkt.protocol, rule.protocol):
            continue
        if not _port_match(pkt.dst_port, rule.dst_ports, pkt.protocol):
            continue
        return rule
    return None


def _match_vip(dev: DeviceRecord, pkt: PacketState) -> Optional[VirtualServer]:
    for vs in dev.virtual_servers:
        if not vs.enabled:
            continue
        if vs.vip != pkt.dst_ip:
            continue
        if not _proto_match(pkt.protocol, vs.protocol):
            continue
        if vs.port != 0 and vs.port != pkt.dst_port:
            continue
        return vs
    return None


def _check_vpn_selectors(tunnel: VpnTunnel, src_ip: str, dst_ip: str) -> bool:
    local_ok = any(_ip_in_cidr(src_ip, s) for s in tunnel.local_selectors)
    remote_ok = any(_ip_in_cidr(dst_ip, s) for s in tunnel.remote_selectors)
    # Allow bidirectional check in case selectors are viewed symmetrically
    if local_ok and remote_ok:
        return True
    rev_local = any(_ip_in_cidr(dst_ip, s) for s in tunnel.local_selectors)
    rev_remote = any(_ip_in_cidr(src_ip, s) for s in tunnel.remote_selectors)
    return rev_local and rev_remote


def _locate_start_device(
    devices: List[DeviceRecord], src_ip: str, preferred_id: Optional[str], preferred_vrf: Optional[str]
) -> Tuple[Optional[DeviceRecord], Optional[Interface], str]:
    if preferred_id:
        for d in devices:
            if d.id == preferred_id:
                intf = _match_interface_for_ip(d, src_ip, preferred_vrf) or _match_interface_for_ip(d, src_ip)
                return d, intf, (preferred_vrf or (intf.vrf if intf else "default"))

    # Prefer access/edge devices with tightest connected subnet matching src_ip
    best: Optional[Tuple[int, int, DeviceRecord, Interface]] = None
    role_priority = {
        DeviceRole.SERVER: 0,
        DeviceRole.SWITCH: 1,
        DeviceRole.SDWAN: 2,
        DeviceRole.ROUTER: 3,
        DeviceRole.FIREWALL: 4,
        DeviceRole.LOAD_BALANCER: 5,
        DeviceRole.CLOUD: 6,
    }
    for d in devices:
        intf = _match_interface_for_ip(d, src_ip, preferred_vrf)
        if intf and intf.mask_len is not None:
            score = (-intf.mask_len, role_priority.get(d.role, 9))
            if best is None or score < (best[0], best[1]):
                best = (score[0], score[1], d, intf)
    if best:
        return best[2], best[3], (preferred_vrf or best[3].vrf)

    # Fallback: pick first device with default route or cloud node (external internet source!)
    for d in devices:
        if d.role == DeviceRole.CLOUD:
            return d, (d.interfaces[0] if d.interfaces else None), "default"
    for d in devices:
        if any(r.prefix == "0.0.0.0/0" for r in d.routes):
            return d, None, "default"
    return (devices[0], None, "default") if devices else (None, None, "default")


def _build_break(
    dev: DeviceRecord,
    stage: str,
    reason: str,
    pkt: PacketState,
    interface: Optional[str] = None,
    zone: Optional[str] = None,
    matched_rule: Optional[str] = None,
    src_zone: Optional[str] = None,
    dst_zone: Optional[str] = None,
) -> BreakAnalysis:
    adapter = get_adapter(dev.vendor)
    title, cli = adapter.suggest_remediation(
        stage,
        {
            "hostname": dev.hostname,
            "src_ip": pkt.src_ip,
            "dst_ip": pkt.dst_ip,
            "protocol": pkt.protocol,
            "dst_port": pkt.dst_port,
            "vrf": pkt.vrf,
            "zone": zone or dst_zone or src_zone,
            "src_zone": src_zone or zone,
            "dst_zone": dst_zone or zone,
            "interface": interface,
        },
    )
    return BreakAnalysis(
        device_id=dev.id,
        hostname=dev.hostname,
        vendor=dev.vendor.value,
        stage=stage,
        interface=interface,
        zone=zone,
        vrf=pkt.vrf,
        matched_rule=matched_rule,
        reason=reason,
        remediation_title=title,
        remediation_cli=cli,
    )


def _trace_single_direction(
    devices: List[DeviceRecord],
    edges: List[TopologyEdge],
    pkt: PacketState,
    start_device_id: Optional[str],
    start_vrf: Optional[str],
    max_hops: int = 20,
    is_return: bool = False,
    session_reverse_map: Optional[Dict[str, List[Dict[str, Any]]]] = None,
) -> Tuple[bool, str, List[TraceHop], List[str], Optional[BreakAnalysis], List[str], List[str], Dict[str, List[Dict[str, Any]]]]:
    hops: List[TraceHop] = []
    active_edges: List[str] = []
    nat_notes: List[str] = []
    warnings: List[str] = []
    forward_xlat_map: Dict[str, List[Dict[str, Any]]] = {}

    curr_dev, curr_in_if, curr_vrf = _locate_start_device(devices, pkt.src_ip, start_device_id, start_vrf)
    if not curr_dev:
        brk = BreakAnalysis(
            device_id="none",
            hostname="Network",
            vendor="generic",
            stage="NO_SOURCE",
            reason=f"No devices exist in the topology to originate traffic from {pkt.src_ip}.",
            remediation_title="Import or pull network devices",
            remediation_cli="# Add device credentials or import device configs first.",
        )
        return False, "NO_ROUTE", hops, active_edges, brk, nat_notes, warnings, forward_xlat_map

    pkt.vrf = curr_vrf
    visited = set()

    for hop_num in range(1, max_hops + 1):
        visit_key = (curr_dev.id, pkt.vrf, pkt.src_ip, pkt.dst_ip, pkt.dst_port)
        if visit_key in visited:
            brk = _build_break(
                curr_dev,
                "LOOP",
                f"Routing loop detected! Packet ({pkt.src_ip} -> {pkt.dst_ip}:{pkt.dst_port}) returned to {curr_dev.hostname} in VRF '{pkt.vrf}' with identical headers.",
                pkt,
                interface=curr_in_if.name if curr_in_if else None,
            )
            return False, "LOOP_DETECTED", hops, active_edges, brk, nat_notes, warnings, forward_xlat_map
        visited.add(visit_key)

        adapter = get_adapter(curr_dev.vendor)
        in_snap = pkt.snapshot()
        checks: List[HopStageCheck] = []
        hop_warnings: List[str] = []
        hop_status = "allow"
        vrf_in = pkt.vrf
        in_zone = curr_in_if.zone if curr_in_if else None

        checks.append(
            HopStageCheck(
                stage="L2_INGRESS",
                status="pass",
                summary=f"Entered {curr_dev.hostname} via {curr_in_if.name if curr_in_if else 'routed/local'} (VRF: {pkt.vrf}{f', Zone: {in_zone}' if in_zone else ''})",
            )
        )

        # --- Stage 0: Node Health Check (is device DOWN / unreachable?) ---
        if curr_dev.status.lower() in ("offline", "down", "error"):
            reason = f"Node {curr_dev.hostname} ({curr_dev.vendor.value}) is DOWN / unreachable — traffic cannot traverse this device."
            checks.append(HopStageCheck(stage="NODE_DOWN", status="drop", summary=reason))
            brk = _build_break(curr_dev, "NODE_DOWN", reason, pkt, interface=curr_in_if.name if curr_in_if else None, zone=in_zone)
            hops.append(
                TraceHop(
                    hop_index=hop_num, device_id=curr_dev.id, hostname=curr_dev.hostname,
                    vendor=curr_dev.vendor.value, role=curr_dev.role.value,
                    vrf_in=vrf_in, vrf_out=pkt.vrf,
                    ingress_interface=curr_in_if.name if curr_in_if else None, ingress_zone=in_zone,
                    packet_in=in_snap, packet_out=pkt.snapshot(), status="drop",
                    checks=checks, order_of_ops=adapter.order_of_operations,
                )
            )
            return False, "DROPPED", hops, active_edges, brk, nat_notes, warnings, forward_xlat_map

        # Stateful reverse NAT / VIP un-translation on return leg
        if is_return and session_reverse_map and curr_dev.id in session_reverse_map:
            for sess in session_reverse_map[curr_dev.id]:
                if pkt.dst_ip == sess["match_dst"] and pkt.src_ip == sess["match_src"]:
                    old_flow = f"{pkt.src_ip}:{pkt.src_port} -> {pkt.dst_ip}:{pkt.dst_port}"
                    pkt.src_ip = sess["orig_dst"]
                    pkt.src_port = sess["orig_dport"]
                    pkt.dst_ip = sess["orig_src"]
                    pkt.dst_port = sess["orig_sport"]
                    hop_status = "translated"
                    checks.append(
                        HopStageCheck(
                            stage="NAT_RETURN",
                            status="translate",
                            summary=f"Stateful session un-NAT: {old_flow} ⇒ {pkt.src_ip}:{pkt.src_port} -> {pkt.dst_ip}:{pkt.dst_port}",
                        )
                    )
                    break

        # Track pre-NAT packet for vendor-specific policy matching (e.g. Palo Alto, FortiGate, ASA, Check Point)
        pre_nat_src = pkt.src_ip
        pre_nat_dst = pkt.dst_ip
        pre_nat_dst_port = pkt.dst_port
        dnat_applied = False
        vip_matched = False

        # --- Stage 1: F5 BIG-IP Full Stack (LTM Virtual Server + iRules + APM + ASM + Pool + SNAT) ---
        vs = _match_vip(curr_dev, pkt)
        if vs:
            vip_matched = True
            # 1a. LTM iRules attached to Virtual Server
            if vs.irules:
                checks.append(
                    HopStageCheck(
                        stage="LTM_IRULE",
                        status="pass",
                        summary=f"iRule(s) executed on '{vs.name}': {', '.join(vs.irules)}",
                        matched_rule=", ".join(vs.irules),
                    )
                )

            # 1b. APM Access Policy Manager check (Auth / MFA / L4 Resource ACL)
            if vs.apm_profile:
                apm = next((p for p in curr_dev.apm_profiles if p.name == vs.apm_profile), None)
                if apm and apm.enabled:
                    acl_hit = None
                    for acl in apm.allowed_resources:
                        if _ip_in_cidr(pkt.dst_ip, acl.get("dst_cidr", "0.0.0.0/0")) and (
                            int(acl.get("port", 0)) in (0, pkt.dst_port)
                        ):
                            acl_hit = acl
                            break
                    if acl_hit and str(acl_hit.get("action", "allow")).lower() in ("deny", "drop", "reject"):
                        reason = (
                            f"F5 APM Access Policy '{apm.name}' ({apm.auth_method}{'+MFA' if apm.mfa_enabled else ''}) "
                            f"denied {pkt.protocol.upper()}/{pkt.dst_port} to {pkt.dst_ip} via resource ACL '{acl_hit.get('name')}'."
                        )
                        checks.append(HopStageCheck(stage="APM_ACCESS", status="drop", summary=reason, matched_rule=acl_hit.get("name")))
                        brk = _build_break(curr_dev, "APM_ACCESS", reason, pkt, matched_rule=apm.name, zone=in_zone)
                        hops.append(
                            TraceHop(
                                hop_index=hop_num, device_id=curr_dev.id, hostname=curr_dev.hostname,
                                vendor=curr_dev.vendor.value, role=curr_dev.role.value,
                                vrf_in=vrf_in, vrf_out=pkt.vrf,
                                ingress_interface=curr_in_if.name if curr_in_if else None, ingress_zone=in_zone,
                                packet_in=in_snap, packet_out=pkt.snapshot(), status="drop",
                                checks=checks, order_of_ops=adapter.order_of_operations,
                            )
                        )
                        return False, "DROPPED", hops, active_edges, brk, nat_notes, warnings, forward_xlat_map
                    checks.append(
                        HopStageCheck(
                            stage="APM_ACCESS",
                            status="match",
                            summary=f"APM '{apm.name}' ({apm.auth_method}{'+MFA' if apm.mfa_enabled else ''}) permitted {pkt.protocol.upper()}/{pkt.dst_port}"
                            + (f" via ACL '{acl_hit.get('name')}'" if acl_hit else ""),
                            matched_rule=apm.name,
                        )
                    )

            # 1c. ASM / AWAF Application Security Manager check
            if vs.asm_policy:
                asm = next((p for p in curr_dev.asm_policies if p.name == vs.asm_policy), None)
                if asm and asm.enabled:
                    ip_blocked = pkt.src_ip in asm.blocked_ips
                    if ip_blocked and asm.enforcement_mode == "blocking":
                        reason = (
                            f"F5 ASM/AWAF policy '{asm.name}' (BLOCKING mode, IP Intelligence) dropped request "
                            f"from malicious source IP {pkt.src_ip} to VIP {vs.vip}:{vs.port}."
                        )
                        checks.append(HopStageCheck(stage="ASM_WAF", status="drop", summary=reason, matched_rule=asm.name))
                        brk = _build_break(curr_dev, "ASM_WAF", reason, pkt, matched_rule=asm.name, zone=in_zone)
                        hops.append(
                            TraceHop(
                                hop_index=hop_num, device_id=curr_dev.id, hostname=curr_dev.hostname,
                                vendor=curr_dev.vendor.value, role=curr_dev.role.value,
                                vrf_in=vrf_in, vrf_out=pkt.vrf,
                                ingress_interface=curr_in_if.name if curr_in_if else None, ingress_zone=in_zone,
                                packet_in=in_snap, packet_out=pkt.snapshot(), status="drop",
                                checks=checks, order_of_ops=adapter.order_of_operations,
                            )
                        )
                        return False, "DROPPED", hops, active_edges, brk, nat_notes, warnings, forward_xlat_map
                    elif ip_blocked:
                        msg = f"ASM/AWAF '{asm.name}' matched blocked IP {pkt.src_ip}, allowed (Transparent mode)"
                        checks.append(HopStageCheck(stage="ASM_WAF", status="warn", summary=msg, matched_rule=asm.name))
                        hop_warnings.append(msg)
                    else:
                        checks.append(
                            HopStageCheck(
                                stage="ASM_WAF",
                                status="pass",
                                summary=f"ASM/AWAF '{asm.name}' ({asm.enforcement_mode.upper()}"
                                + (", BotDef" if asm.bot_defense else "")
                                + (", IP-Intel" if asm.ip_intelligence else "")
                                + ") passed inspection",
                                matched_rule=asm.name,
                            )
                        )

            pool = next((p for p in curr_dev.lb_pools if p.name == vs.pool_name), None)
            healthy_members = [m for m in (pool.members if pool else []) if m.status == "up"]
            if not pool or not healthy_members:
                reason = f"Virtual Server '{vs.name}' ({vs.vip}:{vs.port}) matched, but pool '{vs.pool_name}' has NO healthy (UP) members!"
                checks.append(HopStageCheck(stage="VIP_LB", status="drop", summary=reason, matched_rule=vs.name))
                brk = _build_break(curr_dev, "LOAD_BALANCER", reason, pkt, matched_rule=vs.name, zone=in_zone)
                hops.append(
                    TraceHop(
                        hop_index=hop_num,
                        device_id=curr_dev.id,
                        hostname=curr_dev.hostname,
                        vendor=curr_dev.vendor.value,
                        role=curr_dev.role.value,
                        vrf_in=vrf_in,
                        vrf_out=pkt.vrf,
                        ingress_interface=curr_in_if.name if curr_in_if else None,
                        ingress_zone=in_zone,
                        packet_in=in_snap,
                        packet_out=pkt.snapshot(),
                        status="drop",
                        checks=checks,
                        order_of_ops=adapter.order_of_operations,
                    )
                )
                return False, "DROPPED", hops, active_edges, brk, nat_notes, warnings, forward_xlat_map

            chosen = healthy_members[0]
            old_dst = f"{pkt.dst_ip}:{pkt.dst_port}"
            pkt.dst_ip = chosen.ip
            pkt.dst_port = chosen.port
            dnat_applied = True
            hop_status = "lb_resolved"
            note = f"LB VIP {old_dst} -> pool '{vs.pool_name}' member {chosen.ip}:{chosen.port}"
            nat_notes.append(f"{curr_dev.hostname}: {note}")
            checks.append(
                HopStageCheck(
                    stage="VIP_LB",
                    status="translate",
                    summary=note,
                    matched_rule=vs.name,
                    detail=f"Method: {pool.lb_method}, healthy members: {len(healthy_members)}/{len(pool.members)}",
                )
            )
            if vs.snat_mode in ("automap", "pool"):
                snat_ip = vs.snat_ip or (curr_in_if.ip if curr_in_if and curr_in_if.ip else None)
                if not snat_ip:
                    # Pick any interface IP
                    for i in curr_dev.interfaces:
                        if i.ip:
                            snat_ip = i.ip
                            break
                if snat_ip:
                    nat_notes.append(f"{curr_dev.hostname}: SNAT ({vs.snat_mode}) {pkt.src_ip} -> {snat_ip}")
                    checks.append(
                        HopStageCheck(
                            stage="SNAT",
                            status="translate",
                            summary=f"F5 SNAT ({vs.snat_mode}): {pkt.src_ip} -> {snat_ip}",
                            matched_rule=vs.name,
                        )
                    )
                    pkt.src_ip = snat_ip

        # --- Stage 2: Inbound DNAT / VIP / Static NAT ---
        if not vip_matched:
            dnat = _match_nat(
                curr_dev,
                pkt,
                nat_types=("dnat", "vip", "static", "twice"),
                src_zone=in_zone,
                ingress_if=curr_in_if.name if curr_in_if else None,
            )
            if dnat and dnat.translated_dst:
                old_d = f"{pkt.dst_ip}:{pkt.dst_port}"
                pkt.dst_ip = dnat.translated_dst.split("/")[0]
                if dnat.translated_port:
                    pkt.dst_port = dnat.translated_port
                dnat_applied = True
                hop_status = "translated"
                msg = f"DNAT '{dnat.name}': {old_d} -> {pkt.dst_ip}:{pkt.dst_port}"
                nat_notes.append(f"{curr_dev.hostname}: {msg}")
                checks.append(HopStageCheck(stage="DNAT", status="translate", summary=msg, matched_rule=dnat.name))

        # --- Stage 3: Policy-Based Routing (PBR / Silver Peak BIO) ---
        pbr_route_override: Optional[RouteEntry] = None
        pbr = _match_pbr(curr_dev, pkt, curr_in_if.name if curr_in_if else None)
        if pbr:
            if pbr.action == "drop":
                reason = f"PBR rule '{pbr.name}' explicitly dropped the packet."
                checks.append(HopStageCheck(stage="PBR", status="drop", summary=reason, matched_rule=pbr.name))
                brk = _build_break(curr_dev, "PBR", reason, pkt, matched_rule=pbr.name, interface=curr_in_if.name if curr_in_if else None, zone=in_zone)
                hops.append(
                    TraceHop(
                        hop_index=hop_num,
                        device_id=curr_dev.id,
                        hostname=curr_dev.hostname,
                        vendor=curr_dev.vendor.value,
                        role=curr_dev.role.value,
                        vrf_in=vrf_in,
                        vrf_out=pkt.vrf,
                        ingress_interface=curr_in_if.name if curr_in_if else None,
                        ingress_zone=in_zone,
                        packet_in=in_snap,
                        packet_out=pkt.snapshot(),
                        status="drop",
                        checks=checks,
                        order_of_ops=adapter.order_of_operations,
                    )
                )
                return False, "DROPPED", hops, active_edges, brk, nat_notes, warnings, forward_xlat_map

            if pbr.action == "forward":
                if pbr.set_vrf:
                    pkt.vrf = pbr.set_vrf
                if pbr.set_next_hop or pbr.set_tunnel or pbr.set_interface:
                    # Verify next-hop/tunnel usability
                    pbr_ok = True
                    pbr_detail = ""
                    if pbr.set_tunnel:
                        tun_obj = next((t for t in curr_dev.vpn_tunnels if t.name == pbr.set_tunnel), None)
                        if tun_obj and tun_obj.status != "up":
                            pbr_ok = False
                            pbr_detail = f"PBR target tunnel '{pbr.set_tunnel}' is {tun_obj.status.upper()}!"
                    if pbr_ok:
                        pbr_route_override = RouteEntry(
                            prefix=f"{pkt.dst_ip}/32",
                            next_hop=pbr.set_next_hop,
                            interface=pbr.set_interface,
                            tunnel_name=pbr.set_tunnel,
                            vrf=pkt.vrf,
                            protocol="sdwan" if pbr.overlay_name else "pbr",
                            note=pbr.name,
                        )
                        hop_status = "redirected"
                        checks.append(
                            HopStageCheck(
                                stage="PBR",
                                status="redirect",
                                summary=f"PBR '{pbr.name}' redirected via {pbr.set_tunnel or pbr.set_next_hop or pbr.set_interface}" + (f" (Overlay: {pbr.overlay_name})" if pbr.overlay_name else ""),
                                matched_rule=pbr.name,
                                detail=pbr.note or None,
                            )
                        )
                    else:
                        checks.append(HopStageCheck(stage="PBR", status="warn", summary=f"{pbr_detail} Falling back to RIB.", matched_rule=pbr.name))
                        hop_warnings.append(pbr_detail)

        # --- Stage 4: Route Lookup (LPM in VRF) ---
        route = pbr_route_override or _longest_prefix_match(curr_dev, pkt.dst_ip, pkt.vrf)
        if not route and curr_dev.role == DeviceRole.CLOUD:
            # External internet cloud terminates destinations not routed back to managed peers
            checks.append(
                HopStageCheck(
                    stage="L2_ARP",
                    status="pass",
                    summary=f"Delivered to external destination {pkt.dst_ip} via {curr_dev.hostname} (WAN/Internet)",
                )
            )
            hops.append(
                TraceHop(
                    hop_index=hop_num,
                    device_id=curr_dev.id,
                    hostname=curr_dev.hostname,
                    vendor=curr_dev.vendor.value,
                    role=curr_dev.role.value,
                    vrf_in=vrf_in,
                    vrf_out=pkt.vrf,
                    ingress_interface=curr_in_if.name if curr_in_if else None,
                    ingress_zone=in_zone,
                    packet_in=in_snap,
                    packet_out=pkt.snapshot(),
                    status="delivered",
                    checks=checks,
                    order_of_ops=adapter.order_of_operations,
                    warnings=hop_warnings,
                )
            )
            return True, "ALLOWED", hops, active_edges, None, nat_notes, warnings, forward_xlat_map
        if not route:
            reason = f"No matching route in VRF '{pkt.vrf}' on {curr_dev.hostname} for destination {pkt.dst_ip}."
            checks.append(HopStageCheck(stage="ROUTING", status="drop", summary=reason))
            brk = _build_break(
                curr_dev,
                "ROUTING",
                reason,
                pkt,
                interface=curr_in_if.name if curr_in_if else None,
                zone=in_zone,
            )
            hops.append(
                TraceHop(
                    hop_index=hop_num,
                    device_id=curr_dev.id,
                    hostname=curr_dev.hostname,
                    vendor=curr_dev.vendor.value,
                    role=curr_dev.role.value,
                    vrf_in=vrf_in,
                    vrf_out=pkt.vrf,
                    ingress_interface=curr_in_if.name if curr_in_if else None,
                    ingress_zone=in_zone,
                    packet_in=in_snap,
                    packet_out=pkt.snapshot(),
                    status="drop",
                    checks=checks,
                    order_of_ops=adapter.order_of_operations,
                )
            )
            return False, "NO_ROUTE", hops, active_edges, brk, nat_notes, warnings, forward_xlat_map

        if route.is_blackhole:
            reason = f"Destination {pkt.dst_ip} matched blackhole/Null0 route {route.prefix} in VRF '{pkt.vrf}' on {curr_dev.hostname}."
            checks.append(HopStageCheck(stage="ROUTING", status="drop", summary=reason, matched_rule=route.prefix))
            brk = _build_break(curr_dev, "BLACKHOLE", reason, pkt, matched_rule=route.prefix, zone=in_zone)
            hops.append(
                TraceHop(
                    hop_index=hop_num,
                    device_id=curr_dev.id,
                    hostname=curr_dev.hostname,
                    vendor=curr_dev.vendor.value,
                    role=curr_dev.role.value,
                    vrf_in=vrf_in,
                    vrf_out=pkt.vrf,
                    ingress_interface=curr_in_if.name if curr_in_if else None,
                    ingress_zone=in_zone,
                    packet_in=in_snap,
                    packet_out=pkt.snapshot(),
                    status="drop",
                    checks=checks,
                    order_of_ops=adapter.order_of_operations,
                )
            )
            return False, "BLACKHOLED", hops, active_edges, brk, nat_notes, warnings, forward_xlat_map

        # Handle VRF route leak
        if route.next_vrf:
            checks.append(
                HopStageCheck(
                    stage="ROUTING",
                    status="redirect",
                    summary=f"VRF route leak: {pkt.vrf} -> {route.next_vrf} via {route.prefix}",
                )
            )
            pkt.vrf = route.next_vrf

        # Determine egress interface & zone
        out_if = _find_interface_by_name(curr_dev, route.interface)
        if not out_if and route.next_hop:
            out_if = _match_interface_for_ip(curr_dev, route.next_hop, pkt.vrf) or _match_interface_for_ip(curr_dev, route.next_hop)
        out_zone = out_if.zone if out_if else None
        if not out_zone and route.tunnel_name:
            out_zone = "vpn"

        if not pbr_route_override:
            checks.append(
                HopStageCheck(
                    stage="ROUTING",
                    status="pass",
                    summary=f"LPM {route.prefix} ({route.protocol.upper()}, AD={route.admin_distance}) -> "
                    + (f"tunnel {route.tunnel_name}" if route.tunnel_name else (f"next-hop {route.next_hop}" if route.next_hop else f"connected {route.interface}")),
                    matched_rule=route.prefix,
                )
            )

        # Check routing neighbor health (BGP / OSPF / RIP / Static SLA) for chosen next-hop
        if route.next_hop:
            down_rn = next((rn for rn in curr_dev.routing_neighbors if rn.peer_ip == route.next_hop and not rn.is_up), None)
            if down_rn:
                reason = (
                    f"{down_rn.protocol.upper()} neighbor {down_rn.peer_ip} ({down_rn.peer_hostname or 'peer'}) on {curr_dev.hostname} "
                    f"is {down_rn.state.upper()}! Route {route.prefix} next-hop is unreachable."
                )
                checks.append(HopStageCheck(stage="NEIGHBOR_DOWN", status="drop", summary=reason, matched_rule=f"{down_rn.protocol.upper()}:{down_rn.peer_ip}"))
                brk = _build_break(curr_dev, "NEIGHBOR_DOWN", reason, pkt, interface=down_rn.interface, matched_rule=f"{down_rn.protocol.upper()}:{down_rn.peer_ip}")
                hops.append(
                    TraceHop(
                        hop_index=hop_num, device_id=curr_dev.id, hostname=curr_dev.hostname,
                        vendor=curr_dev.vendor.value, role=curr_dev.role.value,
                        vrf_in=vrf_in, vrf_out=pkt.vrf,
                        ingress_interface=curr_in_if.name if curr_in_if else None, ingress_zone=in_zone,
                        egress_interface=out_if.name if out_if else route.interface, egress_zone=out_zone,
                        packet_in=in_snap, packet_out=pkt.snapshot(), status="drop",
                        checks=checks, order_of_ops=adapter.order_of_operations,
                    )
                )
                return False, "DROPPED", hops, active_edges, brk, nat_notes, warnings, forward_xlat_map

        # --- Stage 5: Firewall / ACL / Security Policy Check ---
        # Vendor accuracy: Palo Alto checks pre-NAT IP with post-NAT dst zone!
        policy_pkt = PacketState(
            src_ip=pre_nat_src if curr_dev.vendor in (VendorType.PALO_ALTO, VendorType.CISCO_ASA, VendorType.CHECKPOINT) else pkt.src_ip,
            dst_ip=pre_nat_dst if curr_dev.vendor in (VendorType.PALO_ALTO, VendorType.CISCO_ASA, VendorType.CHECKPOINT) else pkt.dst_ip,
            protocol=pkt.protocol,
            src_port=pkt.src_port,
            dst_port=pre_nat_dst_port if curr_dev.vendor in (VendorType.PALO_ALTO, VendorType.CISCO_ASA, VendorType.CHECKPOINT) else pkt.dst_port,
            vrf=pkt.vrf,
            app_hint=pkt.app_hint,
        )

        # Only enforce strict implicit-deny when device is a firewall or has explicit policies
        has_policies = bool(curr_dev.policies)
        is_fw = curr_dev.role == DeviceRole.FIREWALL or curr_dev.default_policy_action == "deny"

        if is_fw or has_policies:
            pol = _match_policy(
                curr_dev,
                policy_pkt,
                src_zone=in_zone,
                dst_zone=out_zone,
                ingress_if=curr_in_if.name if curr_in_if else None,
                egress_if=out_if.name if out_if else None,
            )
            if pol:
                if pol.action in ("deny", "drop", "reject"):
                    reason = (
                        f"Explicit {pol.action.upper()} policy '{pol.name}' (seq {pol.seq}) blocked "
                        f"{policy_pkt.protocol.upper()}/{policy_pkt.dst_port} from {policy_pkt.src_ip} "
                        f"({in_zone or 'any'}) -> {policy_pkt.dst_ip} ({out_zone or 'any'})."
                    )
                    checks.append(HopStageCheck(stage="POLICY", status="drop", summary=reason, matched_rule=pol.name, detail=pol.note or None))
                    brk = _build_break(
                        curr_dev, "POLICY", reason, policy_pkt,
                        interface=curr_in_if.name if curr_in_if else None,
                        zone=in_zone, src_zone=in_zone, dst_zone=out_zone, matched_rule=pol.name,
                    )
                    hops.append(
                        TraceHop(
                            hop_index=hop_num,
                            device_id=curr_dev.id,
                            hostname=curr_dev.hostname,
                            vendor=curr_dev.vendor.value,
                            role=curr_dev.role.value,
                            vrf_in=vrf_in,
                            vrf_out=pkt.vrf,
                            ingress_interface=curr_in_if.name if curr_in_if else None,
                            ingress_zone=in_zone,
                            egress_interface=out_if.name if out_if else None,
                            egress_zone=out_zone,
                            packet_in=in_snap,
                            packet_out=pkt.snapshot(),
                            status="drop",
                            checks=checks,
                            order_of_ops=adapter.order_of_operations,
                            warnings=hop_warnings,
                        )
                    )
                    return False, "DROPPED", hops, active_edges, brk, nat_notes, warnings, forward_xlat_map
                else:
                    checks.append(
                        HopStageCheck(
                            stage="POLICY",
                            status="match",
                            summary=f"ALLOWED by '{pol.name}' (seq {pol.seq}: {in_zone or 'any'} -> {out_zone or 'any'}, {policy_pkt.protocol.upper()}/{policy_pkt.dst_port})",
                            matched_rule=pol.name,
                            detail=f"Evaluated using {'pre-NAT IP' if dnat_applied and curr_dev.vendor in (VendorType.PALO_ALTO, VendorType.CISCO_ASA, VendorType.CHECKPOINT) else 'current IP'}",
                        )
                    )
            elif is_fw and not is_return:
                # Implicit deny on stateful firewall (forward path)
                reason = (
                    f"Implicit DENY on {curr_dev.hostname} ({curr_dev.vendor.value}): no security policy matched "
                    f"{policy_pkt.src_ip} ({in_zone or 'any'}) -> {policy_pkt.dst_ip} ({out_zone or 'any'}) "
                    f"on {policy_pkt.protocol.upper()}/{policy_pkt.dst_port}."
                )
                checks.append(HopStageCheck(stage="POLICY", status="drop", summary=reason, matched_rule="IMPLICIT-DENY"))
                brk = _build_break(
                    curr_dev, "POLICY", reason, policy_pkt,
                    interface=curr_in_if.name if curr_in_if else None,
                    zone=in_zone, src_zone=in_zone, dst_zone=out_zone, matched_rule="IMPLICIT-DENY",
                )
                hops.append(
                    TraceHop(
                        hop_index=hop_num,
                        device_id=curr_dev.id,
                        hostname=curr_dev.hostname,
                        vendor=curr_dev.vendor.value,
                        role=curr_dev.role.value,
                        vrf_in=vrf_in,
                        vrf_out=pkt.vrf,
                        ingress_interface=curr_in_if.name if curr_in_if else None,
                        ingress_zone=in_zone,
                        egress_interface=out_if.name if out_if else None,
                        egress_zone=out_zone,
                        packet_in=in_snap,
                        packet_out=pkt.snapshot(),
                        status="drop",
                        checks=checks,
                        order_of_ops=adapter.order_of_operations,
                        warnings=hop_warnings,
                    )
                )
                return False, "DROPPED", hops, active_edges, brk, nat_notes, warnings, forward_xlat_map
            elif is_fw and is_return:
                checks.append(
                    HopStageCheck(
                        stage="POLICY",
                        status="pass",
                        summary=f"Stateful session table match (return flow permitted through {curr_dev.hostname})",
                    )
                )

        # --- Stage 6: VPN / SD-WAN Tunnel Encapsulation & Phase 2 Selectors ---
        next_dev: Optional[DeviceRecord] = None
        used_tunnel: Optional[str] = None
        if route.tunnel_name:
            tun_obj = next((t for t in curr_dev.vpn_tunnels if t.name == route.tunnel_name), None)
            if not tun_obj:
                reason = f"Route references tunnel '{route.tunnel_name}' on {curr_dev.hostname}, but tunnel is not defined."
                checks.append(HopStageCheck(stage="VPN_TUNNEL", status="drop", summary=reason))
                brk = _build_break(curr_dev, "VPN_TUNNEL", reason, pkt, matched_rule=route.tunnel_name)
                hops.append(
                    TraceHop(
                        hop_index=hop_num, device_id=curr_dev.id, hostname=curr_dev.hostname,
                        vendor=curr_dev.vendor.value, role=curr_dev.role.value,
                        vrf_in=vrf_in, vrf_out=pkt.vrf,
                        ingress_interface=curr_in_if.name if curr_in_if else None,
                        ingress_zone=in_zone, egress_interface=route.tunnel_name,
                        packet_in=in_snap, packet_out=pkt.snapshot(), status="drop",
                        checks=checks, order_of_ops=adapter.order_of_operations,
                    )
                )
                return False, "DROPPED", hops, active_edges, brk, nat_notes, warnings, forward_xlat_map

            if tun_obj.status != "up":
                reason = f"Tunnel '{tun_obj.name}' ({tun_obj.overlay_type.upper()}) to {tun_obj.peer_ip} is {tun_obj.status.upper()}!"
                checks.append(HopStageCheck(stage="VPN_TUNNEL", status="drop", summary=reason, matched_rule=tun_obj.name))
                brk = _build_break(curr_dev, "VPN_TUNNEL", reason, pkt, matched_rule=tun_obj.name)
                hops.append(
                    TraceHop(
                        hop_index=hop_num, device_id=curr_dev.id, hostname=curr_dev.hostname,
                        vendor=curr_dev.vendor.value, role=curr_dev.role.value,
                        vrf_in=vrf_in, vrf_out=pkt.vrf,
                        ingress_interface=curr_in_if.name if curr_in_if else None,
                        ingress_zone=in_zone, egress_interface=tun_obj.name,
                        packet_in=in_snap, packet_out=pkt.snapshot(), status="drop",
                        checks=checks, order_of_ops=adapter.order_of_operations,
                    )
                )
                return False, "DROPPED", hops, active_edges, brk, nat_notes, warnings, forward_xlat_map

            if not _check_vpn_selectors(tun_obj, pkt.src_ip, pkt.dst_ip):
                reason = (
                    f"IPSec Phase 2 Traffic Selector / Encryption Domain mismatch on tunnel '{tun_obj.name}'! "
                    f"Flow {pkt.src_ip} -> {pkt.dst_ip} is NOT inside local={tun_obj.local_selectors} "
                    f"remote={tun_obj.remote_selectors}."
                )
                checks.append(HopStageCheck(stage="VPN_TUNNEL", status="drop", summary=reason, matched_rule=tun_obj.name))
                brk = _build_break(curr_dev, "VPN_TUNNEL", reason, pkt, matched_rule=tun_obj.name)
                hops.append(
                    TraceHop(
                        hop_index=hop_num, device_id=curr_dev.id, hostname=curr_dev.hostname,
                        vendor=curr_dev.vendor.value, role=curr_dev.role.value,
                        vrf_in=vrf_in, vrf_out=pkt.vrf,
                        ingress_interface=curr_in_if.name if curr_in_if else None,
                        ingress_zone=in_zone, egress_interface=tun_obj.name,
                        packet_in=in_snap, packet_out=pkt.snapshot(), status="drop",
                        checks=checks, order_of_ops=adapter.order_of_operations,
                    )
                )
                return False, "DROPPED", hops, active_edges, brk, nat_notes, warnings, forward_xlat_map

            used_tunnel = tun_obj.name
            if hop_status == "allow":
                hop_status = "tunneled"
            checks.append(
                HopStageCheck(
                    stage="VPN_TUNNEL",
                    status="match",
                    summary=f"Encapsulated into {tun_obj.overlay_type.upper()} tunnel '{tun_obj.name}' ({tun_obj.encryption}, MTU {tun_obj.mtu})",
                    matched_rule=tun_obj.name,
                )
            )
            next_dev = _find_device_for_tunnel(devices, curr_dev, tun_obj)

        # --- Stage 7: Outbound SNAT / PAT / Masquerade ---
        snat = _match_nat(
            curr_dev,
            pkt,
            nat_types=("snat", "pat", "masquerade"),
            src_zone=in_zone,
            dst_zone=out_zone,
            egress_if=out_if.name if out_if else None,
        )
        if snat and snat.translated_src:
            new_src = out_if.ip if (snat.translated_src == "interface" and out_if and out_if.ip) else snat.translated_src.split("/")[0]
            if new_src and new_src != pkt.src_ip:
                old_s = pkt.src_ip
                pkt.src_ip = new_src
                if hop_status == "allow":
                    hop_status = "translated"
                msg = f"SNAT '{snat.name}': {old_s} -> {pkt.src_ip}"
                nat_notes.append(f"{curr_dev.hostname}: {msg}")
                checks.append(HopStageCheck(stage="SNAT", status="translate", summary=msg, matched_rule=snat.name))

        # Record forward stateful translation for accurate return-path reversal
        if not is_return and (pkt.src_ip != in_snap["src_ip"] or pkt.dst_ip != in_snap["dst_ip"] or pkt.dst_port != in_snap["dst_port"]):
            forward_xlat_map.setdefault(curr_dev.id, []).append(
                {
                    "match_src": pkt.dst_ip,
                    "match_dst": pkt.src_ip,
                    "orig_src": in_snap["src_ip"],
                    "orig_sport": in_snap["src_port"],
                    "orig_dst": in_snap["dst_ip"],
                    "orig_dport": in_snap["dst_port"],
                }
            )

        # --- Stage 8: Resolve Next Hop or Final Delivery ---
        if not next_dev and route.next_hop:
            next_dev = _find_next_device_by_ip(devices, route.next_hop, curr_dev.id)

        # If route is connected, check whether another managed device actually owns the exact dst_ip
        if not next_dev and route.protocol == "connected" and not _device_owns_ip(curr_dev, pkt.dst_ip):
            owner_dev = _find_next_device_by_ip(devices, pkt.dst_ip, curr_dev.id)
            if owner_dev:
                next_dev = owner_dev

        # Check if destination is directly connected or owned here
        is_connected = (route.protocol == "connected" and next_dev is None) or _device_owns_ip(curr_dev, pkt.dst_ip)
        edge_id = None
        if next_dev:
            edge = find_edge_between(edges, curr_dev.id, next_dev.id, prefer_tunnel=used_tunnel)
            if edge:
                edge_id = edge.id
                if edge_id not in active_edges:
                    active_edges.append(edge_id)

        if is_connected or (not route.next_hop and not route.tunnel_name and not next_dev):
            # Check ARP table if populated (advisory check)
            arp_hit = next((a for a in curr_dev.arp_table if a.ip == pkt.dst_ip), None)
            if arp_hit:
                checks.append(HopStageCheck(stage="L2_ARP", status="pass", summary=f"ARP resolved {pkt.dst_ip} -> {arp_hit.mac} on {arp_hit.interface or route.interface}"))
            else:
                checks.append(HopStageCheck(stage="L2_ARP", status="pass", summary=f"Delivered onto connected subnet {route.prefix} ({route.interface or 'local'})"))

            hops.append(
                TraceHop(
                    hop_index=hop_num,
                    device_id=curr_dev.id,
                    hostname=curr_dev.hostname,
                    vendor=curr_dev.vendor.value,
                    role=curr_dev.role.value,
                    vrf_in=vrf_in,
                    vrf_out=pkt.vrf,
                    ingress_interface=curr_in_if.name if curr_in_if else None,
                    ingress_zone=in_zone,
                    egress_interface=out_if.name if out_if else route.interface,
                    egress_zone=out_zone,
                    tunnel_name=used_tunnel,
                    packet_in=in_snap,
                    packet_out=pkt.snapshot(),
                    status="delivered" if hop_status == "allow" else hop_status,
                    checks=checks,
                    order_of_ops=adapter.order_of_operations,
                    warnings=hop_warnings,
                )
            )
            return True, "ALLOWED", hops, active_edges, None, nat_notes, warnings, forward_xlat_map

        if not next_dev:
            # Exited toward unknown external next-hop (e.g., ISP / Internet)
            if curr_dev.role == DeviceRole.CLOUD:
                hops.append(
                    TraceHop(
                        hop_index=hop_num, device_id=curr_dev.id, hostname=curr_dev.hostname,
                        vendor=curr_dev.vendor.value, role=curr_dev.role.value,
                        vrf_in=vrf_in, vrf_out=pkt.vrf,
                        ingress_interface=curr_in_if.name if curr_in_if else None,
                        egress_interface=out_if.name if out_if else route.interface,
                        next_hop_ip=route.next_hop, packet_in=in_snap, packet_out=pkt.snapshot(),
                        status="delivered", checks=checks, order_of_ops=adapter.order_of_operations,
                        warnings=hop_warnings,
                    )
                )
                return True, "ALLOWED", hops, active_edges, None, nat_notes, warnings, forward_xlat_map

            warn = f"Next-hop {route.next_hop or used_tunnel} is outside managed inventory — assuming handoff to external network."
            hop_warnings.append(warn)
            warnings.append(f"{curr_dev.hostname}: {warn}")
            hops.append(
                TraceHop(
                    hop_index=hop_num, device_id=curr_dev.id, hostname=curr_dev.hostname,
                    vendor=curr_dev.vendor.value, role=curr_dev.role.value,
                    vrf_in=vrf_in, vrf_out=pkt.vrf,
                    ingress_interface=curr_in_if.name if curr_in_if else None,
                    ingress_zone=in_zone,
                    egress_interface=out_if.name if out_if else route.interface,
                    egress_zone=out_zone,
                    next_hop_ip=route.next_hop,
                    tunnel_name=used_tunnel,
                    packet_in=in_snap,
                    packet_out=pkt.snapshot(),
                    status="warn",
                    checks=checks,
                    order_of_ops=adapter.order_of_operations,
                    warnings=hop_warnings,
                )
            )
            return True, "ALLOWED", hops, active_edges, None, nat_notes, warnings, forward_xlat_map

        # Advance to next hop device
        next_in_if = None
        if used_tunnel:
            # Find reciprocal tunnel interface or matching zone
            peer_tun = next((t for t in next_dev.vpn_tunnels if t.peer_device_id == curr_dev.id or (curr_dev.mgmt_ip and t.peer_ip == curr_dev.mgmt_ip)), None)
            if peer_tun:
                next_in_if = Interface(name=peer_tun.name, zone="vpn", vrf=peer_tun.vrf)
            else:
                next_in_if = Interface(name=used_tunnel, zone="vpn", vrf="default")
        elif out_if and out_if.ip:
            next_in_if = _match_interface_for_ip(next_dev, out_if.ip)
        elif route.next_hop:
            next_in_if = _find_interface_by_name(
                next_dev,
                next((i.name for i in next_dev.interfaces if i.ip == route.next_hop), None),
            )

        hops.append(
            TraceHop(
                hop_index=hop_num,
                device_id=curr_dev.id,
                hostname=curr_dev.hostname,
                vendor=curr_dev.vendor.value,
                role=curr_dev.role.value,
                vrf_in=vrf_in,
                vrf_out=pkt.vrf,
                ingress_interface=curr_in_if.name if curr_in_if else None,
                ingress_zone=in_zone,
                egress_interface=out_if.name if out_if else (used_tunnel or route.interface),
                egress_zone=out_zone,
                next_hop_ip=route.next_hop,
                next_device_id=next_dev.id,
                edge_id=edge_id,
                tunnel_name=used_tunnel,
                packet_in=in_snap,
                packet_out=pkt.snapshot(),
                status=hop_status,
                checks=checks,
                order_of_ops=adapter.order_of_operations,
                warnings=hop_warnings,
            )
        )
        curr_dev = next_dev
        curr_in_if = next_in_if

    brk = _build_break(
        curr_dev, "LOOP", f"TTL expired after {max_hops} hops.", pkt,
        interface=curr_in_if.name if curr_in_if else None,
    )
    return False, "LOOP_DETECTED", hops, active_edges, brk, nat_notes, warnings, forward_xlat_map


def run_trace(
    devices: List[DeviceRecord],
    edges: List[TopologyEdge],
    req: TraceRequest,
) -> TraceResult:
    resolved_dst_ip = req.dst_ip.strip()
    pre_gtm_notes: List[str] = []
    pre_warnings: List[str] = []

    # Optional F5 GTM / DNS Wide IP resolution when FQDN is provided
    if req.fqdn:
        fqdn_l = req.fqdn.strip().lower().rstrip(".")
        gtm_hit = None
        gtm_dev = None
        for d in devices:
            for wip in d.gtm_wide_ips:
                if wip.name.lower().rstrip(".") == fqdn_l:
                    gtm_hit = wip
                    gtm_dev = d
                    break
            if gtm_hit:
                break
        if gtm_hit and gtm_dev:
            healthy_m = [m for m in gtm_hit.members if m.status in ("up", "standby")]
            # Prefer "up" over "standby"
            primary_m = [m for m in healthy_m if m.status == "up"] or healthy_m
            if not gtm_hit.enabled or not primary_m:
                brk = _build_break(
                    gtm_dev,
                    "GTM_DNS",
                    f"F5 GTM Wide IP '{gtm_hit.name}' has NO healthy pool members in pool '{gtm_hit.pool_name}'!",
                    PacketState(src_ip=req.src_ip, dst_ip=resolved_dst_ip, protocol=req.protocol, src_port=req.src_port, dst_port=req.dst_port),
                    matched_rule=gtm_hit.name,
                )
                return TraceResult(
                    allowed=False,
                    verdict="DROPPED",
                    summary=f"BREAK at {gtm_dev.hostname} [GTM_DNS]: {brk.reason}",
                    request=req,
                    break_point=brk,
                )
            chosen_m = primary_m[0]
            resolved_dst_ip = chosen_m.ip
            pre_gtm_notes.append(
                f"{gtm_dev.hostname} (GTM/DNS): {gtm_hit.name} -> {chosen_m.ip} (DC: {chosen_m.dc}, method: {gtm_hit.lb_method}, TTL: {gtm_hit.ttl}s)"
            )
        else:
            pre_warnings.append(f"FQDN '{req.fqdn}' did not match any configured GTM Wide IP — traced using IP {resolved_dst_ip}.")

    fwd_pkt = PacketState(
        src_ip=req.src_ip.strip(),
        dst_ip=resolved_dst_ip,
        protocol=req.protocol.strip().lower(),
        src_port=req.src_port,
        dst_port=req.dst_port,
        vrf=req.vrf or "default",
        app_hint=req.app_hint,
    )

    allowed, verdict, hops, active_edges, brk, nat_notes, warnings, fwd_xlat_map = _trace_single_direction(
        devices, edges, fwd_pkt, req.start_device_id, req.vrf, is_return=False
    )
    nat_notes = pre_gtm_notes + nat_notes
    warnings = pre_warnings + warnings

    return_hops: List[TraceHop] = []
    return_edges: List[str] = []
    return_allowed: Optional[bool] = None
    return_brk: Optional[BreakAnalysis] = None
    asymmetric = False

    if allowed and req.check_return_path and hops:
        # Build reverse packet using post-NAT forward headers
        rev_pkt = PacketState(
            src_ip=fwd_pkt.dst_ip,
            dst_ip=fwd_pkt.src_ip,
            protocol=fwd_pkt.protocol,
            src_port=fwd_pkt.dst_port,
            dst_port=fwd_pkt.src_port,
            vrf=fwd_pkt.vrf,
        )
        last_dev_id = hops[-1].device_id
        ret_ok, ret_verdict, r_hops, r_edges, r_brk, _, r_warns, _ = _trace_single_direction(
            devices, edges, rev_pkt, last_dev_id, fwd_pkt.vrf, is_return=True, session_reverse_map=fwd_xlat_map
        )
        return_hops = r_hops
        return_edges = r_edges
        return_allowed = ret_ok
        return_brk = r_brk
        warnings.extend(r_warns)

        # Detect asymmetric path crossing stateful firewalls
        fwd_fws = {h.device_id for h in hops if h.role == "firewall"}
        rev_fws = {h.device_id for h in return_hops if h.role == "firewall"}
        if fwd_fws and fwd_fws != rev_fws:
            asymmetric = True
            diff = [
                next((d.hostname for d in devices if d.id == fid), fid)
                for fid in (fwd_fws ^ rev_fws)
            ]
            warnings.append(
                f"ASYMMETRIC ROUTING detected across stateful firewall(s): {', '.join(diff)}. TCP SYN/ACK may be dropped due to missing session state."
            )

        if not ret_ok:
            verdict = "RETURN_BROKEN"
            allowed = False
        elif asymmetric:
            verdict = "ASYMMETRIC_WARNING"

    # Compose crisp summary
    if verdict == "ALLOWED":
        summary = (
            f"Traffic ALLOWED across {len(hops)} hop(s): "
            f"{req.src_ip} -> {req.dst_ip} ({req.protocol.upper()}/{req.dst_port})"
            + (f" [{len(nat_notes)} NAT/LB translation(s)]" if nat_notes else "")
        )
    elif verdict == "ASYMMETRIC_WARNING":
        summary = (
            f"Forward path ALLOWED ({len(hops)} hops), but RETURN PATH is ASYMMETRIC across stateful firewall(s) — likely to drop live TCP sessions."
        )
    elif verdict == "RETURN_BROKEN" and return_brk:
        summary = (
            f"Forward path succeeded ({len(hops)} hops), but RETURN PATH broke at {return_brk.hostname} [{return_brk.stage}]: {return_brk.reason}"
        )
    elif brk:
        summary = f"BREAK at {brk.hostname} [{brk.stage}]: {brk.reason}"
    else:
        summary = f"Trace finished with verdict: {verdict}"

    # Compute effective Path MTU / MSS warnings & ECMP alternate next-hops
    min_mtu = 1500
    mtu_warnings: List[str] = []
    ecmp_paths: List[Dict[str, Any]] = []
    dev_map = {d.id: d for d in devices}
    for h in hops:
        d = dev_map.get(h.device_id)
        if not d:
            continue
        if h.tunnel_name:
            t = next((tn for tn in d.vpn_tunnels if tn.name == h.tunnel_name), None)
            if t and t.mtu < min_mtu:
                min_mtu = t.mtu
                mss = t.mtu - 40
                mtu_warnings.append(
                    f"Path MTU drops to {t.mtu} bytes across {t.overlay_type.upper()} tunnel '{t.name}' on {d.hostname}. Ensure TCP MSS clamping <= {mss} bytes to prevent fragmentation/PMTUD blackholes."
                )
        for ifname in (h.ingress_interface, h.egress_interface):
            if not ifname:
                continue
            intf = _find_interface_by_name(d, ifname)
            if intf and intf.mtu < min_mtu:
                min_mtu = intf.mtu
                mtu_warnings.append(
                    f"Interface {d.hostname} {intf.name} has MTU {intf.mtu} bytes (below 1500) — recommend TCP MSS <= {intf.mtu - 40}."
                )
        # Check ECMP equal-cost routes at this hop
        ecmp_matches = _longest_prefix_match_all(d, str(h.packet_out.get("dst_ip", "")), h.vrf_out)
        if len(ecmp_matches) > 1:
            ecmp_paths.append({
                "device": d.hostname,
                "prefix": ecmp_matches[0].prefix,
                "paths": [m.next_hop or m.tunnel_name or m.interface for m in ecmp_matches],
            })

    return TraceResult(
        allowed=allowed,
        verdict=verdict,
        summary=summary,
        request=req,
        hops=hops,
        return_hops=return_hops,
        return_allowed=return_allowed,
        asymmetric=asymmetric,
        break_point=brk,
        return_break_point=return_brk,
        active_edge_ids=active_edges,
        return_edge_ids=return_edges,
        nat_translations=nat_notes,
        warnings=warnings,
        min_mtu=min_mtu,
        mtu_warnings=mtu_warnings,
        ecmp_paths=ecmp_paths,
    )
