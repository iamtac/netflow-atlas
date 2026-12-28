from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.models import DeviceRecord


def _is_suppression_active(sup: Dict[str, Any], now_iso: str) -> bool:
    if not sup.get("active", 1):
        return False
    exp = str(sup.get("expires_at") or "")
    return bool(exp and exp > now_iso)


def build_health_report(
    devices: List[DeviceRecord],
    suppressions: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Compute unified node health, HA failover, neighbor state, traffic anomalies, persistent per-device incidents, and timing."""
    t0 = time.perf_counter()
    now_iso = datetime.now(timezone.utc).isoformat()
    sup_by_alert: Dict[str, Dict[str, Any]] = {}
    for sup in (suppressions or []):
        if _is_suppression_active(sup, now_iso):
            sup_by_alert[sup["alert_id"]] = sup

    alerts: List[Dict[str, Any]] = []
    suppressed_alerts: List[Dict[str, Any]] = []
    node_status: List[Dict[str, Any]] = []
    routing_neighbors_all: List[Dict[str, Any]] = []
    traffic_all: List[Dict[str, Any]] = []
    active_incidents: Dict[str, List[Dict[str, Any]]] = {}

    def add_incident(dev_id: str, category: str, severity: str, badge: str, reason: str, alert_id: str) -> None:
        sup = sup_by_alert.get(alert_id)
        if sup and sup.get("mode") == "suppress":
            return  # Fully suppressed during planned maintenance window!
        entry: Dict[str, Any] = {"alert_id": alert_id, "category": category, "severity": severity, "badge": badge, "reason": reason}
        if sup and sup.get("mode") == "remark":
            entry["remark"] = {
                "incident_number": sup["incident_number"],
                "reason": sup["reason"],
                "expires_at": sup["expires_at"],
                "created_by": sup["created_by"],
            }
        active_incidents.setdefault(dev_id, []).append(entry)

    counts_by_proto: Dict[str, Dict[str, int]] = {
        "bgp": {"up": 0, "down": 0},
        "ospf": {"up": 0, "down": 0},
        "eigrp": {"up": 0, "down": 0},
        "rip": {"up": 0, "down": 0},
        "static": {"up": 0, "down": 0},
    }

    down_nodes = 0
    for dev in devices:
        is_node_down = dev.status.lower() in ("offline", "down", "error")
        if is_node_down:
            down_nodes += 1
            reason = dev.error_message or f"Device {dev.hostname} is unreachable / offline — all flows traversing it are impacted."
            alerts.append(
                {
                    "id": f"node-down:{dev.id}",
                    "severity": "critical",
                    "category": "NODE_DOWN",
                    "device_id": dev.id,
                    "hostname": dev.hostname,
                    "title": f"Node DOWN: {dev.hostname} ({dev.mgmt_ip or dev.vendor.value})",
                    "detail": reason,
                }
            )
            add_incident(dev.id, "NODE_DOWN", "critical", "NODE DOWN", reason, f"node-down:{dev.id}")

        # HA Failover detection (stays highlighted until recovered!)
        ha = dev.ha_pair or {}
        if ha.get("failover_active"):
            ha_reason = ha.get("failover_reason") or (
                f"HA Failover occurred on {ha.get('group', 'HA')} ({ha.get('protocol', 'HA')}): "
                f"role shifted to {str(ha.get('role', 'standby')).upper()} (peer: {ha.get('peer_hostname', 'peer')})."
            )
            alerts.append(
                {
                    "id": f"ha-failover:{dev.id}",
                    "severity": "critical",
                    "category": "HA_FAILOVER",
                    "device_id": dev.id,
                    "hostname": dev.hostname,
                    "title": f"HA Failover: {dev.hostname} ({ha.get('group', 'HA')})",
                    "detail": ha_reason,
                }
            )
            add_incident(dev.id, "HA_FAILOVER", "critical", "HA FAILOVER", ha_reason, f"ha-failover:{dev.id}")

        # Down interfaces (admin UP, oper DOWN) — stays highlighted until recovered!
        down_intfs = [i for i in dev.interfaces if not i.oper_up and i.admin_up]
        for intf in down_intfs:
            reason = f"Interface {intf.name} ({intf.description or intf.zone or 'link'}) is Admin UP / Oper DOWN."
            alerts.append(
                {
                    "id": f"intf-down:{dev.id}:{intf.name}",
                    "severity": "critical",
                    "category": "INTERFACE_DOWN",
                    "device_id": dev.id,
                    "hostname": dev.hostname,
                    "title": f"Interface DOWN: {dev.hostname} {intf.name}",
                    "detail": reason,
                }
            )
            add_incident(dev.id, "INTERFACE_DOWN", "critical", f"IF DOWN:{intf.name}", reason, f"intf-down:{dev.id}:{intf.name}")

        # Routing Neighbors (BGP, OSPF, EIGRP, RIP, Static Track/SLA)
        dev_nbr_down = 0
        for rn in dev.routing_neighbors:
            proto = rn.protocol.lower()
            counts_by_proto.setdefault(proto, {"up": 0, "down": 0})
            if rn.is_up:
                counts_by_proto[proto]["up"] += 1
            else:
                counts_by_proto[proto]["down"] += 1
                dev_nbr_down += 1
                sev = "critical" if proto in ("bgp", "ospf") else "warning"
                detail = (
                    f"Peer {rn.peer_hostname or rn.peer_ip} state is '{rn.state}'"
                    + (f" on {rn.interface}" if rn.interface else "")
                    + (f" (AS {rn.remote_as})" if rn.remote_as else "")
                    + (f" [Area {rn.area}]" if rn.area else "")
                    + (f" [Track: {rn.track_object}]" if rn.track_object else "")
                    + (f" — {rn.note}" if rn.note else "")
                )
                alerts.append(
                    {
                        "id": f"rn-down:{dev.id}:{proto}:{rn.peer_ip}",
                        "severity": sev,
                        "category": f"{proto.upper()}_DOWN",
                        "device_id": dev.id,
                        "hostname": dev.hostname,
                        "peer_ip": rn.peer_ip,
                        "title": f"{proto.upper()} Neighbor DOWN on {dev.hostname}: {rn.peer_ip}",
                        "detail": detail,
                    }
                )
                add_incident(dev.id, f"{proto.upper()}_DOWN", sev, f"{proto.upper()} DOWN", detail, f"rn-down:{dev.id}:{proto}:{rn.peer_ip}")

            routing_neighbors_all.append(
                {
                    "device_id": dev.id,
                    "hostname": dev.hostname,
                    "protocol": proto.upper(),
                    "peer_ip": rn.peer_ip,
                    "peer_hostname": rn.peer_hostname,
                    "interface": rn.interface,
                    "vrf": rn.vrf,
                    "state": rn.state,
                    "is_up": rn.is_up,
                    "remote_as": rn.remote_as,
                    "router_id": rn.router_id,
                    "area": rn.area,
                    "prefixes_received": rn.prefixes_received,
                    "uptime": rn.uptime,
                    "track_object": rn.track_object,
                    "note": rn.note,
                }
            )

        # Traffic Patterns & Anomalies
        dev_max_util = 0.0
        for tp in dev.traffic_patterns:
            dev_max_util = max(dev_max_util, tp.utilization_pct)
            if tp.pattern in ("saturated", "spike") or tp.utilization_pct >= 85 or tp.drops > 100 or tp.errors > 20:
                sev = "critical" if (tp.utilization_pct >= 90 or tp.pattern == "saturated") else "warning"
                detail = (
                    f"RX {tp.rx_mbps:.0f} Mbps / TX {tp.tx_mbps:.0f} Mbps of {tp.capacity_mbps:.0f} Mbps • "
                    f"{tp.pps:,} pps • Drops: {tp.drops} • Errors: {tp.errors}"
                    + (f" — {tp.note}" if tp.note else "")
                )
                alerts.append(
                    {
                        "id": f"traffic:{dev.id}:{tp.interface}",
                        "severity": sev,
                        "category": "TRAFFIC_ANOMALY",
                        "device_id": dev.id,
                        "hostname": dev.hostname,
                        "title": f"Traffic {tp.pattern.upper()}: {dev.hostname} {tp.interface} ({tp.utilization_pct:.0f}%)",
                        "detail": detail,
                    }
                )
            traffic_all.append(
                {
                    "device_id": dev.id,
                    "hostname": dev.hostname,
                    "interface": tp.interface,
                    "rx_mbps": tp.rx_mbps,
                    "tx_mbps": tp.tx_mbps,
                    "capacity_mbps": tp.capacity_mbps,
                    "utilization_pct": tp.utilization_pct,
                    "pps": tp.pps,
                    "drops": tp.drops,
                    "errors": tp.errors,
                    "pattern": tp.pattern,
                    "top_protocols": tp.top_protocols,
                    "note": tp.note,
                }
            )

        # Dead VPN tunnels
        for t in dev.vpn_tunnels:
            if t.status != "up":
                reason = f"{t.overlay_type.upper()} tunnel '{t.name}' to {t.peer_ip} is {t.status.upper()}."
                alerts.append(
                    {
                        "id": f"vpn-down:{dev.id}:{t.name}",
                        "severity": "critical",
                        "category": "VPN_DOWN",
                        "device_id": dev.id,
                        "hostname": dev.hostname,
                        "title": f"Tunnel DOWN: {dev.hostname} {t.name}",
                        "detail": reason,
                    }
                )
                add_incident(dev.id, "VPN_DOWN", "critical", "VPN DOWN", reason, f"vpn-down:{dev.id}:{t.name}")

        # Dead VIPs
        for vs in dev.virtual_servers:
            pool = next((p for p in dev.lb_pools if p.name == vs.pool_name), None)
            up_m = sum(1 for m in (pool.members if pool else []) if m.status == "up")
            if vs.enabled and (not pool or up_m == 0):
                reason = f"Pool '{vs.pool_name}' has 0 healthy members for VIP {vs.vip}:{vs.port}."
                alerts.append(
                    {
                        "id": f"vip-down:{dev.id}:{vs.name}",
                        "severity": "critical",
                        "category": "VIP_DOWN",
                        "device_id": dev.id,
                        "hostname": dev.hostname,
                        "title": f"VIP Pool DOWN: {dev.hostname} {vs.name} ({vs.vip}:{vs.port})",
                        "detail": reason,
                    }
                )
                add_incident(dev.id, "VIP_DOWN", "warning", "VIP DOWN", reason, f"vip-down:{dev.id}:{vs.name}")

        inc_list = active_incidents.get(dev.id, [])
        has_crit = any(i["severity"] == "critical" for i in inc_list)
        node_status.append(
            {
                "device_id": dev.id,
                "hostname": dev.hostname,
                "vendor": dev.vendor.value,
                "role": dev.role.value,
                "mgmt_ip": dev.mgmt_ip,
                "status": "down" if is_node_down else ("critical" if has_crit else ("warning" if (inc_list or dev_max_util >= 85) else "online")),
                "has_ha": bool(dev.ha_pair),
                "ha_failover": bool(ha.get("failover_active")),
                "neighbors_up": sum(1 for n in dev.routing_neighbors if n.is_up),
                "neighbors_down": dev_nbr_down,
                "down_interfaces": len(down_intfs),
                "max_util_pct": dev_max_util,
                "last_pull_duration_ms": dev.last_pull_duration_ms,
                "incidents": inc_list,
            }
        )

    # Apply active planned-maintenance suppressions / remarks to alerts list
    final_alerts: List[Dict[str, Any]] = []
    for a in alerts:
        sup = sup_by_alert.get(a["id"])
        if sup and sup.get("mode") == "suppress":
            suppressed_alerts.append({**a, "suppression": sup})
        elif sup and sup.get("mode") == "remark":
            final_alerts.append({**a, "suppression": sup})
        else:
            final_alerts.append(a)

    final_alerts.sort(key=lambda a: (0 if a["severity"] == "critical" else 1, a["category"]))
    traffic_all.sort(key=lambda t: -t["utilization_pct"])
    fetch_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "fetch_duration_ms": fetch_ms,
        "summary": {
            "total_nodes": len(devices),
            "nodes_online": len(devices) - down_nodes,
            "nodes_down": down_nodes,
            "impacted_nodes": len(active_incidents),
            "critical_alerts": sum(1 for a in final_alerts if a["severity"] == "critical"),
            "warning_alerts": sum(1 for a in final_alerts if a["severity"] == "warning"),
            "total_alerts": len(final_alerts),
            "suppressed_count": len(suppressed_alerts),
            "protocols": counts_by_proto,
        },
        "active_incidents": active_incidents,
        "alerts": final_alerts,
        "suppressed_alerts": suppressed_alerts,
        "nodes": node_status,
        "routing_neighbors": routing_neighbors_all,
        "traffic_patterns": traffic_all,
    }
