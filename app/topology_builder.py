from __future__ import annotations

import ipaddress
from collections import defaultdict
from typing import Any, Dict, List, Set, Tuple

from app.models import DeviceRecord, TopologyEdge


def _iface_network(ip: str, mask_len: int) -> ipaddress.IPv4Network:
    return ipaddress.IPv4Network(f"{ip}/{mask_len}", strict=False)


def build_topology(devices: List[DeviceRecord]) -> Tuple[List[TopologyEdge], List[Dict[str, Any]]]:
    """Infer L3 subnet links, VPN/SD-WAN overlays, and L2 CDP/LLDP neighbor edges."""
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
        # Connect unique pairs on the same subnet (up to small broadcast domains to prevent mesh clutter)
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
            ekey = (pair[0], pair[1], etype, tun.name if tun.peer_device_id else "overlay")
            # Avoid duplicating symmetric tunnel pair
            sym_key = (pair[0], pair[1], etype, "pair")
            if sym_key in seen_edge_keys:
                continue
            seen_edge_keys.add(sym_key)
            seen_edge_keys.add(ekey)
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

    # 3. L2 CDP/LLDP Neighbors (when not already connected by L3)
    for dev in devices:
        for nbr in dev.neighbors:
            rdev = by_host.get(nbr.remote_device.lower())
            if not rdev:
                # Try prefix match (FQDN vs hostname)
                short = nbr.remote_device.split(".")[0].lower()
                rdev = by_host.get(short)
            if not rdev or rdev.id == dev.id:
                continue
            pair = sorted([dev.id, rdev.id])
            if any((pair[0], pair[1], t, k) in seen_edge_keys for t, k in [("l2_trunk", "l2")]):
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
