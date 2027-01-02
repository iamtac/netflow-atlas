from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from typing import Any, Dict, List, Set, Tuple

from app.lookup import format_mac_colon, normalize_mac
from app.models import DeviceRecord, TopologyEdge
from app.telemetry_engine import lookup_oui


def _iface_network(ip: str, mask_len: int) -> ipaddress.IPv4Network:
    return ipaddress.IPv4Network(f"{ip}/{mask_len}", strict=False)


def _is_valid_unicast_ip(ip_str: str) -> bool:
    if not ip_str:
        return False
    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
        return not (ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_loopback or str(ip_obj).endswith(".255"))
    except ValueError:
        return False


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (text or "node").lower()).strip("-") or "node"


def build_topology(
    devices: List[DeviceRecord],
) -> Tuple[List[TopologyEdge], List[Dict[str, Any]]]:
    """Infer L3 subnet links, VPN/SD-WAN overlays, and L2 CDP/LLDP neighbor edges between managed devices."""
    edges: List[TopologyEdge] = []
    seen_edge_keys: Set[Tuple[str, str, str, str]] = set()
    by_id: Dict[str, DeviceRecord] = {d.id: d for d in devices}
    by_host: Dict[str, DeviceRecord] = {d.hostname.lower(): d for d in devices}

    # 1. Shared L3 subnet adjacency
    subnet_map: Dict[str, List[Tuple[DeviceRecord, str, str, str]]] = defaultdict(list)
    for dev in devices:
        for intf in dev.interfaces:
            if not intf.ip or intf.mask_len is None:
                continue
            if intf.name.lower().startswith("loopback") or intf.mask_len == 32:
                continue
            try:
                net = _iface_network(intf.ip, intf.mask_len)
            except ValueError:
                continue
            net_key = str(net)
            subnet_map[net_key].append((dev, intf.name, intf.ip, intf.vrf))

    subnets_summary: List[Dict[str, Any]] = []
    for net_key, members in subnet_map.items():
        subnets_summary.append(
            {
                "cidr": net_key,
                "devices": [
                    {"device_id": d.id, "hostname": d.hostname, "interface": iname, "ip": ip, "vrf": vrf}
                    for d, iname, ip, vrf in members
                ],
            }
        )
        if len(members) <= 6:
            for i in range(len(members)):
                for j in range(i + 1, len(members)):
                    d1, i1, ip1, vrf1 = members[i]
                    d2, i2, ip2, vrf2 = members[j]
                    if d1.id == d2.id:
                        continue
                    a, b = sorted([(d1.id, i1), (d2.id, i2)])
                    ekey = (a[0], b[0], "l3", net_key)
                    if ekey in seen_edge_keys:
                        continue
                    seen_edge_keys.add(ekey)
                    edge_id = f"l3:{d1.id}:{i1}--{d2.id}:{i2}"
                    edges.append(
                        TopologyEdge(
                            id=edge_id,
                            source=d1.id,
                            target=d2.id,
                            source_interface=i1,
                            target_interface=i2,
                            edge_type="l3",
                            subnet=net_key,
                            status="up",
                            label=net_key,
                            details={"src_ip": ip1, "dst_ip": ip2, "src_vrf": vrf1, "dst_vrf": vrf2},
                        )
                    )

    # 2. VPN / SD-WAN Overlay Tunnels
    ip_owner: Dict[str, DeviceRecord] = {}
    for dev in devices:
        if dev.mgmt_ip:
            ip_owner[dev.mgmt_ip] = dev
        for intf in dev.interfaces:
            if intf.ip:
                ip_owner[intf.ip] = dev

    for dev in devices:
        for tun in dev.vpn_tunnels:
            peer_dev = None
            if tun.peer_device_id and tun.peer_device_id in by_id:
                peer_dev = by_id[tun.peer_device_id]
            elif tun.peer_ip and tun.peer_ip in ip_owner:
                peer_dev = ip_owner[tun.peer_ip]
            if not peer_dev or peer_dev.id == dev.id:
                continue
            pair = sorted([dev.id, peer_dev.id])
            etype = "sdwan" if tun.overlay_type == "sdwan_bio" else "vpn"
            sym_key = (pair[0], pair[1], etype, "pair")
            if sym_key in seen_edge_keys:
                continue
            seen_edge_keys.add(sym_key)
            edges.append(
                TopologyEdge(
                    id=f"{etype}:{dev.id}:{tun.name}--{peer_dev.id}",
                    source=dev.id,
                    target=peer_dev.id,
                    source_interface=tun.name,
                    target_interface=tun.local_interface or "tunnel",
                    edge_type=etype,
                    status=tun.status,
                    label=f"{'BIO' if etype == 'sdwan' else 'IPSec'}: {tun.name}",
                    details={
                        "tunnel_name": tun.name,
                        "overlay_type": tun.overlay_type,
                        "ike": tun.ike_version,
                        "encryption": tun.encryption,
                        "local_selectors": tun.local_selectors,
                        "remote_selectors": tun.remote_selectors,
                    },
                )
            )

    # 3. L2 CDP/LLDP Neighbors (between managed devices — match by hostname OR IP!)
    for dev in devices:
        for nbr in dev.neighbors:
            rdev = by_host.get(nbr.remote_device.lower())
            if not rdev:
                rdev = by_host.get(nbr.remote_device.split(".")[0].lower())
            if not rdev and nbr.remote_ip:
                rdev = ip_owner.get(nbr.remote_ip)
            if not rdev or rdev.id == dev.id:
                continue
            pair = sorted([dev.id, rdev.id])
            if (pair[0], pair[1], "l2_trunk", "l2") in seen_edge_keys:
                continue
            local_if = next((i for i in dev.interfaces if i.name == nbr.local_interface), None)
            vlans = local_if.allowed_vlans if local_if and local_if.allowed_vlans else []
            is_trunk = bool(local_if and local_if.is_trunk)
            seen_edge_keys.add((pair[0], pair[1], "l2_trunk", "l2"))
            edges.append(
                TopologyEdge(
                    id=f"l2:{dev.id}:{nbr.local_interface}--{rdev.id}:{nbr.remote_interface or 'port'}",
                    source=dev.id,
                    target=rdev.id,
                    source_interface=nbr.local_interface,
                    target_interface=nbr.remote_interface or "",
                    edge_type="l2_trunk" if is_trunk else "l2_access",
                    vlans=vlans,
                    status="up",
                    label=f"VLAN {','.join(str(v) for v in vlans[:4])}" if vlans else f"{nbr.protocol.upper()} L2",
                    details={"protocol": nbr.protocol, "is_trunk": is_trunk, "vlans": vlans},
                )
            )

    return edges, subnets_summary


def discover_unmanaged_neighbors(
    devices: List[DeviceRecord],
    edges: List[TopologyEdge],
) -> Tuple[List[Dict[str, Any]], List[TopologyEdge]]:
    """Auto-discover next-hop connected devices NOT yet added, from LLDP/CDP, Routes, Routing Neighbors, ARP & MAC tables."""
    managed_ips: Set[str] = set()
    managed_hosts: Set[str] = set()
    managed_macs: Set[str] = set()

    for d in devices:
        managed_hosts.add(d.hostname.lower())
        managed_hosts.add(d.id.lower())
        if d.mgmt_ip:
            managed_ips.add(d.mgmt_ip)
        for i in d.interfaces:
            if i.ip:
                managed_ips.add(i.ip)
            for sip in i.secondary_ips:
                managed_ips.add(sip)
            if i.mac:
                managed_macs.add(normalize_mac(i.mac))

    discovered: Dict[str, Dict[str, Any]] = {}
    disc_edges: List[TopologyEdge] = []
    seen_disc_edges: Set[Tuple[str, str]] = set()

    def ensure_disc(
        key: str,
        label: str,
        parent_dev: DeviceRecord,
        source_via: str,
        local_if: str = "",
        remote_if: str = "",
        ip: str = "",
        mac: str = "",
        vlan: int | None = None,
        edge_type: str = "discovered",
        role_hint: str = "discovered",
        vendor_hint: str = "",
        detail: str = "",
        status: str = "up",
    ) -> None:
        node_id = f"disc:{_slug(key)}"
        if node_id not in discovered:
            discovered[node_id] = {
                "id": node_id,
                "hostname": label,
                "ip": ip,
                "mac": format_mac_colon(mac) if mac else "",
                "vendor_hint": vendor_hint or (lookup_oui(mac) if mac else "Unmanaged / Discovered"),
                "role_hint": role_hint,
                "vlan": vlan,
                "discovered_from": [],
                "connected_to": [],
                "sources": [],
                "status": status,
                "is_discovered": True,
                "detail": detail,
            }
        rec = discovered[node_id]
        if ip and not rec["ip"]:
            rec["ip"] = ip
        if mac and not rec["mac"]:
            rec["mac"] = format_mac_colon(mac)
            if rec["vendor_hint"] == "Unmanaged / Discovered":
                rec["vendor_hint"] = lookup_oui(mac)
        if vlan is not None and rec["vlan"] is None:
            rec["vlan"] = vlan
        if source_via not in rec["sources"]:
            rec["sources"].append(source_via)
        if parent_dev.hostname not in rec["connected_to"]:
            rec["connected_to"].append(parent_dev.hostname)
        info_str = f"{parent_dev.hostname}:{local_if or '?'} ({source_via})"
        if info_str not in rec["discovered_from"]:
            rec["discovered_from"].append(info_str)
        if status == "down":
            rec["status"] = "down"

        ek = (parent_dev.id, node_id)
        if ek not in seen_disc_edges:
            seen_disc_edges.add(ek)
            disc_edges.append(
                TopologyEdge(
                    id=f"disc:{parent_dev.id}:{local_if or 'if'}--{node_id}",
                    source=parent_dev.id,
                    target=node_id,
                    source_interface=local_if,
                    target_interface=remote_if,
                    edge_type=edge_type,
                    status=status,
                    label=f"{source_via}" + (f" ({local_if})" if local_if else ""),
                    details={"discovered": True, "source_via": source_via, "ip": ip, "mac": rec["mac"], "detail": detail},
                )
            )

    # Track ARP MACs so standalone MAC entries don't duplicate them
    arp_macs_seen: Set[str] = set()

    for dev in devices:
        # 1. LLDP / CDP Neighbors
        for nbr in dev.neighbors:
            rhost = (nbr.remote_device or "").strip()
            short = rhost.split(".")[0].lower()
            if not rhost or rhost.lower() in managed_hosts or short in managed_hosts:
                continue
            if nbr.remote_ip and nbr.remote_ip in managed_ips:
                continue
            key = nbr.remote_ip or short
            ensure_disc(
                key=key,
                label=rhost.split(".")[0],
                parent_dev=dev,
                source_via=nbr.protocol.upper(),
                local_if=nbr.local_interface,
                remote_if=nbr.remote_interface or "",
                ip=nbr.remote_ip or "",
                edge_type="l2_access",
                role_hint="switch",
                detail=f"Discovered via {nbr.protocol.upper()} neighbor on {nbr.local_interface}",
            )

        # 2. Routing Neighbors (BGP / OSPF / EIGRP / RIP / Static SLA)
        for rn in dev.routing_neighbors:
            if not _is_valid_unicast_ip(rn.peer_ip) or rn.peer_ip in managed_ips:
                continue
            if rn.peer_hostname and rn.peer_hostname.lower() in managed_hosts:
                continue
            lbl = rn.peer_hostname or f"Peer {rn.peer_ip}"
            ensure_disc(
                key=rn.peer_ip,
                label=lbl,
                parent_dev=dev,
                source_via=f"{rn.protocol.upper()}" + (f" AS{rn.remote_as}" if rn.remote_as else ""),
                local_if=rn.interface or "",
                ip=rn.peer_ip,
                edge_type="l3",
                role_hint="router",
                detail=f"{rn.protocol.upper()} peer state={rn.state}" + (f" ({rn.note})" if rn.note else ""),
                status="up" if rn.is_up else "down",
            )

        # 3. Route Table Next-Hops
        for rt in dev.routes:
            nh = rt.next_hop
            if not nh or not _is_valid_unicast_ip(nh) or nh in managed_ips:
                continue
            ensure_disc(
                key=nh,
                label=f"GW {nh}",
                parent_dev=dev,
                source_via=f"ROUTE ({rt.protocol.upper()})",
                local_if=rt.interface or "",
                ip=nh,
                edge_type="l3",
                role_hint="router",
                detail=f"Next-hop for {rt.prefix} via {rt.protocol.upper()}",
            )

        # 4. ARP Table learned hosts (IP + MAC + OUI vendor!)
        for arp in dev.arp_table:
            if not _is_valid_unicast_ip(arp.ip) or arp.ip in managed_ips:
                continue
            mn = normalize_mac(arp.mac)
            if mn in managed_macs:
                continue
            arp_macs_seen.add(mn)
            intf = next((i for i in dev.interfaces if i.name == arp.interface), None)
            ensure_disc(
                key=arp.ip,
                label=arp.ip,
                parent_dev=dev,
                source_via="ARP",
                local_if=arp.interface or "",
                ip=arp.ip,
                mac=arp.mac,
                vlan=intf.vlan if intf else None,
                edge_type="l2_access",
                role_hint="server",
                vendor_hint=lookup_oui(arp.mac),
                detail=f"Learned via ARP on {arp.interface or 'unknown'} (MAC {format_mac_colon(arp.mac)})",
            )

        # 5. MAC Table standalone L2 hosts (when not already seen in ARP)
        for m in dev.mac_table:
            mn = normalize_mac(m.mac)
            if mn in managed_macs or mn in arp_macs_seen:
                continue
            short_mac = format_mac_colon(mn)
            ensure_disc(
                key=mn,
                label=f"MAC {short_mac[-8:]}",
                parent_dev=dev,
                source_via=f"MAC V{m.vlan}",
                local_if=m.interface,
                mac=short_mac,
                vlan=m.vlan,
                edge_type="l2_access",
                role_hint="server",
                vendor_hint=lookup_oui(mn),
                detail=f"Learned via MAC table on {m.interface} (VLAN {m.vlan})",
            )

    # Cap visual clutter on huge tables while keeping ALL routers/peers/LLDP first
    priority_order = {"router": 0, "switch": 1, "discovered": 2, "server": 3}
    nodes_sorted = sorted(
        discovered.values(),
        key=lambda n: (priority_order.get(n["role_hint"], 9), 0 if n["status"] == "down" else 1, n["hostname"]),
    )[:36]
    kept_ids = {n["id"] for n in nodes_sorted}
    kept_edges = [e for e in disc_edges if e.target in kept_ids]
    return nodes_sorted, kept_edges


def find_edge_between(
    edges: List[TopologyEdge], src_id: str, dst_id: str, prefer_tunnel: str | None = None
) -> TopologyEdge | None:
    if prefer_tunnel:
        for e in edges:
            if {e.source, e.target} == {src_id, dst_id} and e.edge_type in ("vpn", "sdwan"):
                if e.details.get("tunnel_name") == prefer_tunnel or prefer_tunnel in e.label:
                    return e
        for e in edges:
            if {e.source, e.target} == {src_id, dst_id} and e.edge_type in ("vpn", "sdwan"):
                return e
    for e in edges:
        if {e.source, e.target} == {src_id, dst_id} and e.edge_type == "l3":
            return e
    for e in edges:
        if {e.source, e.target} == {src_id, dst_id}:
            return e
    return None
