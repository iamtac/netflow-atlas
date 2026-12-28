from __future__ import annotations

import csv
import io
import ipaddress
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from app.lookup import normalize_mac
from app.models import DeviceRecord, NatRule, PolicyRule, RouteEntry, TopologyEdge, TraceRequest
from app.trace_engine import run_trace


# ---------------------------------------------------------------------------
# 1. Snapshot Drift Diff Engine
# ---------------------------------------------------------------------------

def diff_device_states(old_devs: List[DeviceRecord], new_devs: List[DeviceRecord]) -> Dict[str, Any]:
    old_map = {d.id: d for d in old_devs}
    new_map = {d.id: d for d in new_devs}

    changes: List[Dict[str, Any]] = []

    # Added / removed / status changed nodes
    for did in sorted(set(new_map) - set(old_map)):
        changes.append({"category": "NODE_ADDED", "severity": "info", "device": new_map[did].hostname, "detail": f"New node added ({new_map[did].vendor.value})"})
    for did in sorted(set(old_map) - set(new_map)):
        changes.append({"category": "NODE_REMOVED", "severity": "warning", "device": old_map[did].hostname, "detail": "Node removed from topology"})

    # MAC port map across entire network for move detection
    def mac_locations(devs: List[DeviceRecord]) -> Dict[str, Tuple[str, int, str]]:
        loc = {}
        for d in devs:
            for m in d.mac_table:
                loc[normalize_mac(m.mac)] = (d.hostname, m.vlan, m.interface)
        return loc

    old_macs = mac_locations(old_devs)
    new_macs = mac_locations(new_devs)
    for mac, (nhost, nvlan, nport) in new_macs.items():
        if mac in old_macs and old_macs[mac] != (nhost, nvlan, nport):
            ohost, ovlan, oport = old_macs[mac]
            changes.append({
                "category": "MAC_MOVED",
                "severity": "warning",
                "device": nhost,
                "detail": f"MAC {mac} moved from {ohost} {oport} (VLAN {ovlan}) → {nhost} {nport} (VLAN {nvlan})",
            })

    # Per-device diffs
    for did in sorted(set(old_map) & set(new_map)):
        od, nd = old_map[did], new_map[did]
        if od.status != nd.status:
            changes.append({
                "category": "NODE_STATUS",
                "severity": "critical" if nd.status in ("offline", "down") else "info",
                "device": nd.hostname,
                "detail": f"Status changed: {od.status.upper()} → {nd.status.upper()}",
            })

        # Routes
        o_routes = {(r.vrf, r.prefix, r.next_hop or r.tunnel_name or r.interface or "") for r in od.routes}
        n_routes = {(r.vrf, r.prefix, r.next_hop or r.tunnel_name or r.interface or "") for r in nd.routes}
        for vrf, pfx, nh in sorted(n_routes - o_routes):
            changes.append({"category": "ROUTE_ADDED", "severity": "info", "device": nd.hostname, "detail": f"Added route {pfx} via {nh} (VRF {vrf})"})
        for vrf, pfx, nh in sorted(o_routes - n_routes):
            changes.append({"category": "ROUTE_REMOVED", "severity": "warning", "device": nd.hostname, "detail": f"Removed route {pfx} via {nh} (VRF {vrf})"})

        # Policies
        o_pols = {(p.name, p.action, tuple(p.src_cidrs), tuple(p.dst_cidrs), p.dst_ports) for p in od.policies}
        n_pols = {(p.name, p.action, tuple(p.src_cidrs), tuple(p.dst_cidrs), p.dst_ports) for p in nd.policies}
        for name, act, sc, dc, dp in sorted(n_pols - o_pols):
            changes.append({"category": "POLICY_ADDED", "severity": "info", "device": nd.hostname, "detail": f"Policy '{name}' ({act.upper()}) port {dp}"})
        for name, act, sc, dc, dp in sorted(o_pols - n_pols):
            changes.append({"category": "POLICY_REMOVED", "severity": "warning", "device": nd.hostname, "detail": f"Policy removed: '{name}' ({act.upper()})"})

        # Routing neighbors
        o_rn = {(r.protocol, r.peer_ip): r.state for r in od.routing_neighbors}
        n_rn = {(r.protocol, r.peer_ip): r.state for r in nd.routing_neighbors}
        for key, nstate in n_rn.items():
            ostate = o_rn.get(key)
            if ostate and ostate != nstate:
                changes.append({
                    "category": "NEIGHBOR_CHANGE",
                    "severity": "critical" if nstate.lower() in ("down", "idle", "active", "expired") else "info",
                    "device": nd.hostname,
                    "detail": f"{key[0].upper()} neighbor {key[1]}: {ostate} → {nstate}",
                })

        # VIP Pool Member Health
        o_mem = {(p.name, m.name): m.status for p in od.lb_pools for m in p.members}
        n_mem = {(p.name, m.name): m.status for p in nd.lb_pools for m in p.members}
        for key, nst in n_mem.items():
            ost = o_mem.get(key)
            if ost and ost != nst:
                changes.append({
                    "category": "VIP_MEMBER_CHANGE",
                    "severity": "critical" if nst != "up" else "info",
                    "device": nd.hostname,
                    "detail": f"Pool '{key[0]}' member {key[1]}: {ost.upper()} → {nst.upper()}",
                })

    return {
        "total_changes": len(changes),
        "critical": sum(1 for c in changes if c["severity"] == "critical"),
        "warnings": sum(1 for c in changes if c["severity"] == "warning"),
        "info": sum(1 for c in changes if c["severity"] == "info"),
        "changes": changes,
    }


# ---------------------------------------------------------------------------
# 2. Firewall Rule Auditor (Shadowed, Any/Any Risky, 0-Hit Stale Rules)
# ---------------------------------------------------------------------------

def _cidr_covers(outer: str, inner: str) -> bool:
    if outer in ("0.0.0.0/0", "any", "all"):
        return True
    if inner in ("0.0.0.0/0", "any", "all"):
        return False
    try:
        no = ipaddress.IPv4Network(outer, strict=False)
        ni = ipaddress.IPv4Network(inner, strict=False)
        return ni.subnet_of(no)
    except ValueError:
        return outer == inner


def _port_covers(outer: str, inner: str) -> bool:
    o = (outer or "any").lower()
    i = (inner or "any").lower()
    if o in ("any", "all"):
        return True
    if i in ("any", "all"):
        return False
    o_set = {x.strip() for x in o.split(",")}
    i_set = {x.strip() for x in i.split(",")}
    return i_set.issubset(o_set)


def _zone_covers(outer: Optional[str], inner: Optional[str]) -> bool:
    o = (outer or "any").lower()
    i = (inner or "any").lower()
    return o == "any" or o == i


def audit_firewall_rules(devices: List[DeviceRecord]) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    for dev in devices:
        if not dev.policies:
            continue
        sorted_pols = sorted(dev.policies, key=lambda p: p.seq)
        for idx, p in enumerate(sorted_pols):
            if not p.enabled:
                continue
            # Check risky ANY/ANY allow
            is_src_any = any(c in ("0.0.0.0/0", "any") for c in p.src_cidrs)
            is_dst_any = any(c in ("0.0.0.0/0", "any") for c in p.dst_cidrs)
            if p.action == "allow" and is_src_any and is_dst_any and p.dst_ports.lower() in ("any", "all"):
                findings.append({
                    "type": "RISKY_ANY_ANY",
                    "severity": "critical",
                    "device_id": dev.id,
                    "hostname": dev.hostname,
                    "vendor": dev.vendor.value,
                    "rule_name": p.name,
                    "seq": p.seq,
                    "detail": f"Overly permissive rule '{p.name}' allows ANY source → ANY destination on ANY port.",
                })
            # Check 0-hit unused rule (note: only flagged when hits are tracked on device or hit_count == 0)
            if p.hit_count == 0 and any(x.hit_count > 0 for x in sorted_pols):
                findings.append({
                    "type": "UNUSED_ZERO_HIT",
                    "severity": "info",
                    "device_id": dev.id,
                    "hostname": dev.hostname,
                    "vendor": dev.vendor.value,
                    "rule_name": p.name,
                    "seq": p.seq,
                    "detail": f"Rule '{p.name}' (seq {p.seq}) has 0 hits — candidate for review/cleanup.",
                })
            # Check shadowed by an earlier rule
            for prev in sorted_pols[:idx]:
                if not prev.enabled:
                    continue
                if not (_zone_covers(prev.src_zone, p.src_zone) and _zone_covers(prev.dst_zone, p.dst_zone)):
                    continue
                proto_ok = prev.protocol.lower() in ("any", "ip") or prev.protocol.lower() == p.protocol.lower()
                if not proto_ok:
                    continue
                if not _port_covers(prev.dst_ports, p.dst_ports):
                    continue
                src_cov = all(any(_cidr_covers(oc, ic) for oc in prev.src_cidrs) for ic in p.src_cidrs)
                dst_cov = all(any(_cidr_covers(oc, ic) for oc in prev.dst_cidrs) for ic in p.dst_cidrs)
                if src_cov and dst_cov:
                    findings.append({
                        "type": "SHADOWED_RULE",
                        "severity": "warning",
                        "device_id": dev.id,
                        "hostname": dev.hostname,
                        "vendor": dev.vendor.value,
                        "rule_name": p.name,
                        "seq": p.seq,
                        "shadowed_by": prev.name,
                        "detail": f"Rule '{p.name}' (seq {p.seq}, {p.action.upper()}) is completely shadowed by earlier rule '{prev.name}' (seq {prev.seq}, {prev.action.upper()}).",
                    })
                    break

    return {
        "total_findings": len(findings),
        "shadowed": sum(1 for f in findings if f["type"] == "SHADOWED_RULE"),
        "risky": sum(1 for f in findings if f["type"] == "RISKY_ANY_ANY"),
        "unused": sum(1 for f in findings if f["type"] == "UNUSED_ZERO_HIT"),
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# 3. Bulk Flow Audit Matrix (CSV -> Pass/Fail Report)
# ---------------------------------------------------------------------------

def run_bulk_flow_audit(devices: List[DeviceRecord], edges: List[TopologyEdge], raw_csv: str) -> Dict[str, Any]:
    lines = [ln for ln in raw_csv.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if not lines:
        return {"total": 0, "allowed": 0, "blocked": 0, "rows": [], "csv_report": ""}
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    rows_out: List[Dict[str, Any]] = []
    allowed_cnt = 0
    for idx, raw_row in enumerate(reader, start=1):
        r = {str(k).strip().lower(): (str(v).strip() if v is not None else "") for k, v in raw_row.items() if k}
        src = r.get("src_ip") or r.get("source") or r.get("src") or ""
        dst = r.get("dst_ip") or r.get("destination") or r.get("dst") or ""
        proto = (r.get("protocol") or r.get("proto") or "tcp").lower()
        port_s = r.get("dst_port") or r.get("port") or "443"
        vrf = r.get("vrf") or None
        fqdn = r.get("fqdn") or None
        label = r.get("label") or r.get("name") or f"Flow-{idx}"
        if not src or not dst:
            rows_out.append({"row": idx, "label": label, "src_ip": src, "dst_ip": dst, "protocol": proto, "dst_port": port_s, "verdict": "ERROR", "allowed": False, "break_device": "", "break_stage": "", "reason": "Missing src_ip or dst_ip", "remediation_cli": ""})
            continue
        try:
            port = int(port_s) if port_s.isdigit() else 0
        except ValueError:
            port = 0
        tr = run_trace(devices, edges, TraceRequest(src_ip=src, dst_ip=dst, protocol=proto, dst_port=port, vrf=vrf, fqdn=fqdn))
        if tr.allowed:
            allowed_cnt += 1
        brk = tr.break_point or tr.return_break_point
        rows_out.append({
            "row": idx,
            "label": label,
            "src_ip": src,
            "dst_ip": dst,
            "protocol": proto.upper(),
            "dst_port": port,
            "verdict": tr.verdict,
            "allowed": tr.allowed,
            "hop_count": len(tr.hops),
            "min_mtu": tr.min_mtu,
            "break_device": brk.hostname if brk else "",
            "break_stage": brk.stage if brk else "",
            "reason": brk.reason if brk else tr.summary,
            "remediation_cli": brk.remediation_cli.replace("\n", " | ") if brk else "",
        })

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=["row", "label", "src_ip", "dst_ip", "protocol", "dst_port", "verdict", "hop_count", "min_mtu", "break_device", "break_stage", "reason", "remediation_cli"])
    writer.writeheader()
    for ro in rows_out:
        writer.writerow({k: ro.get(k, "") for k in writer.fieldnames})

    return {
        "total": len(rows_out),
        "allowed": allowed_cnt,
        "blocked": len(rows_out) - allowed_cnt,
        "rows": rows_out,
        "csv_report": buf.getvalue(),
    }


# ---------------------------------------------------------------------------
# 4. Real Traceroute / MTR Comparator
# ---------------------------------------------------------------------------

def compare_traceroute(devices: List[DeviceRecord], edges: List[TopologyEdge], raw_traceroute: str, req: TraceRequest) -> Dict[str, Any]:
    real_hops: List[Dict[str, Any]] = []
    ip_owner: Dict[str, str] = {}
    for d in devices:
        if d.mgmt_ip:
            ip_owner[d.mgmt_ip] = d.hostname
        for i in d.interfaces:
            if i.ip:
                ip_owner[i.ip] = d.hostname

    for ln in raw_traceroute.splitlines():
        m = re.match(r"^\s*(\d+)\s+(.+)$", ln)
        if not m:
            continue
        idx = int(m.group(1))
        rest = m.group(2)
        if re.match(r"^\*\s*\*", rest):
            real_hops.append({"hop": idx, "ip": "*", "hostname": "timeout (*)"})
            continue
        ip_m = re.search(r"(\d+\.\d+\.\d+\.\d+)", rest)
        if ip_m:
            ip = ip_m.group(1)
            real_hops.append({"hop": idx, "ip": ip, "hostname": ip_owner.get(ip, "unknown/external")})

    sim = run_trace(devices, edges, req)
    sim_names = [h.hostname for h in sim.hops]
    comparison: List[Dict[str, Any]] = []
    max_len = max(len(real_hops), len(sim_names))
    divergences = 0
    for i in range(max_len):
        r = real_hops[i] if i < len(real_hops) else None
        s = sim_names[i] if i < len(sim_names) else None
        matched = bool(r and s and r["hostname"].lower() == s.lower())
        if not matched:
            divergences += 1
        comparison.append({
            "hop": i + 1,
            "real_ip": r["ip"] if r else "—",
            "real_hostname": r["hostname"] if r else "—",
            "sim_hostname": s or "—",
            "match": matched,
        })

    return {
        "sim_verdict": sim.verdict,
        "divergences": divergences,
        "comparison": comparison,
        "summary": "Real traceroute matches simulated path!" if divergences == 0 else f"Found {divergences} hop divergence(s) between real traceroute and simulated path.",
    }


# ---------------------------------------------------------------------------
# 5. L2 Trunk VLAN Mismatch, STP Root & HA Redundancy Audit
# ---------------------------------------------------------------------------

def audit_l2_and_ha(devices: List[DeviceRecord], edges: List[TopologyEdge]) -> Dict[str, Any]:
    dev_map = {d.id: d for d in devices}
    ha_pairs: List[Dict[str, Any]] = []
    stp_roots: List[str] = []
    trunk_issues: List[Dict[str, Any]] = []
    port_channels: List[Dict[str, Any]] = []

    for d in devices:
        if d.ha_pair:
            ha_pairs.append({"device_id": d.id, "hostname": d.hostname, "vendor": d.vendor.value, **d.ha_pair})
        if d.stp_root:
            stp_roots.append(d.hostname)
        for pc in d.port_channels:
            port_channels.append({"device_id": d.id, "hostname": d.hostname, **pc})

    for e in edges:
        if e.edge_type != "l2_trunk":
            continue
        sd = dev_map.get(e.source)
        td = dev_map.get(e.target)
        if not sd or not td:
            continue
        si = next((i for i in sd.interfaces if i.name == e.source_interface), None)
        ti = next((i for i in td.interfaces if i.name == e.target_interface), None)
        if si and ti and si.allowed_vlans and ti.allowed_vlans:
            s_set, t_set = set(si.allowed_vlans), set(ti.allowed_vlans)
            if s_set != t_set:
                trunk_issues.append({
                    "link": f"{sd.hostname}:{si.name} ↔ {td.hostname}:{ti.name}",
                    "missing_on_source": sorted(t_set - s_set),
                    "missing_on_target": sorted(s_set - t_set),
                    "detail": f"Trunk allowed VLAN mismatch! {sd.hostname} missing {sorted(t_set - s_set)}, {td.hostname} missing {sorted(s_set - t_set)}.",
                })

    return {
        "ha_pairs": ha_pairs,
        "stp_roots": stp_roots,
        "port_channels": port_channels,
        "trunk_issues": trunk_issues,
    }


# ---------------------------------------------------------------------------
# 6. Pre-Change "What-If" Simulation Overlay
# ---------------------------------------------------------------------------

def apply_what_if_changes(devices: List[DeviceRecord], overrides: Dict[str, Any]) -> List[DeviceRecord]:
    """Deep-copy devices and apply temporary in-memory changes (never mutates DB!)."""
    cloned = [DeviceRecord.model_validate(d.model_dump()) for d in devices]
    by_id = {d.id: d for d in cloned}

    for dev_id in overrides.get("down_devices", []):
        if dev_id in by_id:
            by_id[dev_id].status = "offline"

    for r in overrides.get("add_routes", []):
        dev = by_id.get(r.get("device_id", ""))
        if dev and r.get("prefix"):
            dev.routes.append(
                RouteEntry(
                    prefix=r["prefix"],
                    next_hop=r.get("next_hop") or None,
                    interface=r.get("interface") or None,
                    vrf=r.get("vrf") or "default",
                    protocol="static",
                    admin_distance=1,
                    note="WHAT-IF simulated route",
                )
            )

    for p in overrides.get("add_policies", []):
        dev = by_id.get(p.get("device_id", ""))
        if dev:
            dev.policies.insert(
                0,
                PolicyRule(
                    seq=1,
                    name=p.get("name") or "WHAT-IF-RULE",
                    src_zone=p.get("src_zone") or None,
                    dst_zone=p.get("dst_zone") or None,
                    src_cidrs=[p.get("src_cidr") or "0.0.0.0/0"],
                    dst_cidrs=[p.get("dst_cidr") or "0.0.0.0/0"],
                    protocol=p.get("protocol") or "tcp",
                    dst_ports=str(p.get("dst_port") or "any"),
                    action=p.get("action") or "allow",
                    note="WHAT-IF simulated policy",
                ),
            )

    for n in overrides.get("add_nats", []):
        dev = by_id.get(n.get("device_id", ""))
        if dev:
            dev.nat_rules.insert(
                0,
                NatRule(
                    seq=1,
                    name=n.get("name") or "WHAT-IF-NAT",
                    nat_type=n.get("nat_type") or "dnat",
                    dst_cidrs=[n.get("dst_cidr") or "0.0.0.0/0"],
                    translated_dst=n.get("translated_dst") or None,
                    translated_src=n.get("translated_src") or None,
                ),
            )

    return cloned
