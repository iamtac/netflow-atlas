from __future__ import annotations

import asyncio
import hashlib
import json
import smtplib
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Any, Dict, List, Set

import httpx

from app.collector import pull_device
from app.health import build_health_report
from app.storage import AppStorage


def _device_fingerprint(dev: Any) -> str:
    payload = json.dumps(
        {
            "status": dev.status,
            "if": [(i.name, i.ip, i.mask_len, i.oper_up, i.admin_up) for i in dev.interfaces],
            "rt": sorted((r.vrf, r.prefix, r.next_hop or "", r.interface or "", r.protocol) for r in dev.routes),
            "pol": len(dev.policies),
            "nat": len(dev.nat_rules),
            "arp": sorted((a.ip, a.mac, a.interface or "") for a in dev.arp_table),
            "nbr": sorted((n.protocol, n.local_interface, n.remote_device, n.remote_ip or "") for n in dev.neighbors),
            "rnbr": sorted((n.protocol, n.peer_ip, n.state, n.is_up) for n in dev.routing_neighbors),
        },
        sort_keys=True,
    )
    return hashlib.sha1(payload.encode("utf-8")).hexdigest()


def _diff_summary(old_dev: Any, new_dev: Any) -> str:
    parts = []
    if len(old_dev.interfaces) != len(new_dev.interfaces):
        parts.append(f"IF {len(old_dev.interfaces)}→{len(new_dev.interfaces)}")
    if len(old_dev.routes) != len(new_dev.routes):
        parts.append(f"Routes {len(old_dev.routes)}→{len(new_dev.routes)}")
    elif sorted((r.prefix, r.next_hop or "") for r in old_dev.routes) != sorted((r.prefix, r.next_hop or "") for r in new_dev.routes):
        parts.append("Routes changed")
    if len(old_dev.policies) != len(new_dev.policies):
        parts.append(f"Policies {len(old_dev.policies)}→{len(new_dev.policies)}")
    if len(old_dev.routing_neighbors) != len(new_dev.routing_neighbors) or sorted((n.peer_ip, n.is_up) for n in old_dev.routing_neighbors) != sorted((n.peer_ip, n.is_up) for n in new_dev.routing_neighbors):
        parts.append("Routing peers changed")
    if len(old_dev.neighbors) != len(new_dev.neighbors):
        parts.append(f"LLDP/CDP {len(old_dev.neighbors)}→{len(new_dev.neighbors)}")
    return ", ".join(parts) or "config/state updated"


class EventHub:
    """In-memory Server-Sent Events (SSE) hub pushing real-time alerts to open browsers."""

    def __init__(self) -> None:
        self._subscribers: List[asyncio.Queue[str]] = []

    def subscribe(self) -> asyncio.Queue[str]:
        q: asyncio.Queue[str] = asyncio.Queue(maxsize=50)
        self._subscribers.append(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[str]) -> None:
        if q in self._subscribers:
            self._subscribers.remove(q)

    async def broadcast(self, event_type: str, payload: Dict[str, Any]) -> None:
        msg = json.dumps({"type": event_type, "data": payload, "ts": datetime.now(timezone.utc).isoformat()})
        dead: List[asyncio.Queue[str]] = []
        for q in self._subscribers:
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                dead.append(q)
        for q in dead:
            self.unsubscribe(q)


def send_smtp_alert_sync(cfg: Dict[str, Any], subject: str, body: str) -> str:
    host = str(cfg.get("smtp_host") or "").strip()
    to_addr = str(cfg.get("smtp_to") or "").strip()
    if not host or not to_addr:
        return "skipped (not configured)"
    port = int(cfg.get("smtp_port") or 587)
    from_addr = str(cfg.get("smtp_from") or cfg.get("smtp_user") or "netflow-atlas@local").strip()
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = to_addr
    msg.set_content(body)
    try:
        with smtplib.SMTP(host, port, timeout=10) as smtp:
            if cfg.get("smtp_tls", True):
                smtp.starttls()
            if cfg.get("smtp_user") and cfg.get("smtp_pass"):
                smtp.login(cfg["smtp_user"], cfg["smtp_pass"])
            smtp.send_message(msg)
        return "sent"
    except Exception as exc:
        return f"error: {exc}"


async def probe_tcp(host: str, port: int, timeout: float = 2.5) -> bool:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


class BackgroundMonitor:
    """Real background auto-polling monitor with state-change deduplication (no alert spam!)."""

    def __init__(self, storage: AppStorage, hub: EventHub, vault: Any = None) -> None:
        self.storage = storage
        self.hub = hub
        self.vault = vault
        self._last_alert_ids: Set[str] = set()
        self._last_node_status: Dict[str, str] = {}
        self._last_device_probe: Dict[str, float] = {}
        self._last_device_pull: Dict[str, float] = {}
        self._last_global_check: float = 0.0
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self.running = False

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._stop_event.clear()
            self._task = asyncio.create_task(self._loop())
            self.running = True

    async def stop(self) -> None:
        self._stop_event.set()
        self.running = False
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    async def _loop(self) -> None:
        """Tick every 10s to honor per-device poll_interval_sec AND global health interval."""
        while not self._stop_event.is_set():
            cfg = self.storage.get_setting("polling", {"enabled": False, "interval_minutes": 5})
            if cfg.get("enabled"):
                now = asyncio.get_event_loop().time()
                # 1. Per-device TCP reachability probe using each device's poll_interval_sec (min 10s)
                if self.vault is not None:
                    devices = self.storage.list_devices()
                    by_host = {d.hostname.lower(): d for d in devices}
                    for cid, cred in self.vault.list_all().items():
                        intv = max(10, int(cred.get("poll_interval_sec") or 300))
                        last_p = self._last_device_probe.get(cid, 0.0)
                        if (now - last_p) >= intv and cred.get("mgmt_ip"):
                            self._last_device_probe[cid] = now
                            port = int(cred.get("port") or (443 if cred.get("transport") == "rest_api" else 22))
                            up = await probe_tcp(cred["mgmt_ip"], port, timeout=2.0)
                            dev = by_host.get(str(cred.get("hostname", "")).lower())
                            if dev:
                                new_st = "online" if up else "offline"
                                if dev.status != new_st:
                                    dev.status = new_st
                                    dev.error_message = None if up else f"TCP check failed on {cred['mgmt_ip']}:{port} (interval {intv}s)"
                                    self.storage.upsert_device(dev)
                                    await self.hub.broadcast("topology_updated", {"event": {"message": f"{dev.hostname} status changed to {new_st.upper()}", "severity": "critical" if not up else "info"}, "device_id": dev.id, "lab_id": dev.lab_id})
                                    await self.run_check(manual=False)

                            # Periodic live config re-pull (safe min 30s) so route/interface/peer changes appear automatically!
                            pull_intv = max(30, intv)
                            if up and dev and (now - self._last_device_pull.get(cid, 0.0)) >= pull_intv:
                                self._last_device_pull[cid] = now
                                try:
                                    poll_cfg = dict(cred)
                                    poll_cfg["lab_id"] = dev.lab_id or "sample"
                                    poll_cfg["hostname"] = dev.hostname
                                    poll_cfg["company"] = dev.company or poll_cfg.get("company", "Default")
                                    old_fp = _device_fingerprint(dev)
                                    fresh = await pull_device(poll_cfg)
                                    fresh.id = dev.id
                                    fresh.lab_id = dev.lab_id
                                    fresh.x = dev.x
                                    fresh.y = dev.y
                                    fresh.company = dev.company or fresh.company
                                    if _device_fingerprint(fresh) != old_fp:
                                        diff_msg = _diff_summary(dev, fresh)
                                        self.storage.upsert_device(fresh)
                                        ev = self.storage.save_event("monitor", "info", "TOPOLOGY_CHANGED", fresh.hostname, f"{fresh.hostname}: {diff_msg}")
                                        await self.hub.broadcast("topology_updated", {"event": ev, "device_id": fresh.id, "lab_id": fresh.lab_id})
                                except Exception:
                                    pass

                # 2. Global health / alert report check
                global_intv_sec = max(30, int(cfg.get("interval_minutes", 5)) * 60)
                if (now - self._last_global_check) >= global_intv_sec:
                    self._last_global_check = now
                    try:
                        await self.run_check(manual=False)
                    except Exception:
                        pass
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=10.0)
            except asyncio.TimeoutError:
                continue

    async def run_check(self, manual: bool = False, probe_live: bool = False) -> Dict[str, Any]:
        cfg = self.storage.get_setting("polling", {"enabled": False, "interval_minutes": 5, "webhook_url": ""})
        devices = self.storage.list_devices()

        # Optional TCP reachability probe for live devices
        if probe_live:
            for d in devices:
                if d.source_type in ("live_ssh", "live_api") and d.mgmt_ip:
                    port = 443 if d.source_type == "live_api" else 22
                    up = await probe_tcp(d.mgmt_ip, port)
                    new_st = "online" if up else "offline"
                    if d.status != new_st:
                        d.status = new_st
                        d.error_message = None if up else f"TCP reachability check failed on {d.mgmt_ip}:{port}"
                        self.storage.upsert_device(d)

        hr = build_health_report(devices, self.storage.list_suppressions(only_active=True))
        curr_alert_ids = {a["id"] for a in hr["alerts"]}
        curr_nodes = {n["device_id"]: n["status"] for n in hr["nodes"]}

        new_alerts = [a for a in hr["alerts"] if a["id"] not in self._last_alert_ids]
        recovered_ids = self._last_alert_ids - curr_alert_ids
        node_transitions = [
            f"{did}: {self._last_node_status[did]} -> {st}"
            for did, st in curr_nodes.items()
            if did in self._last_node_status and self._last_node_status[did] != st
        ]

        self._last_alert_ids = curr_alert_ids
        self._last_node_status = curr_nodes

        webhook_status = "none"
        email_status = "none"
        should_notify = manual or bool(new_alerts) or bool(recovered_ids) or bool(node_transitions)

        if should_notify:
            # Broadcast to live browsers via SSE
            if new_alerts or node_transitions:
                ev_msg = (
                    new_alerts[0]["title"]
                    if new_alerts
                    else f"State change: {', '.join(node_transitions)}"
                )
                saved_ev = self.storage.save_event("monitor", "critical" if any(a["severity"] == "critical" for a in new_alerts) else "warning", "STATE_CHANGE", "monitor", ev_msg)
                await self.hub.broadcast("alert", {"event": saved_ev, "summary": hr["summary"], "new_alerts": new_alerts[:5]})
            elif recovered_ids:
                saved_ev = self.storage.save_event("monitor", "info", "RECOVERED", "monitor", f"{len(recovered_ids)} alert(s) recovered")
                await self.hub.broadcast("recovery", {"event": saved_ev, "summary": hr["summary"]})

            summary_text = (
                f"NetFlow Atlas Alert: {hr['summary']['nodes_online']}/{hr['summary']['total_nodes']} nodes UP, "
                f"{hr['summary']['total_alerts']} active alert(s) ({len(new_alerts)} new, {len(recovered_ids)} recovered)."
            )
            if cfg.get("webhook_url"):
                try:
                    async with httpx.AsyncClient(timeout=8.0) as client:
                        r = await client.post(
                            cfg["webhook_url"],
                            json={"text": summary_text, "summary": hr["summary"], "new_alerts": new_alerts[:10], "alerts": hr["alerts"][:10]},
                        )
                        webhook_status = f"HTTP {r.status_code}"
                except Exception as exc:
                    webhook_status = f"error: {exc}"

            if cfg.get("smtp_host") and cfg.get("smtp_to"):
                email_body = summary_text + "\n\n" + "\n".join(f"- [{a['severity'].upper()}] {a['title']}: {a['detail']}" for a in (new_alerts or hr["alerts"])[:15])
                email_status = await asyncio.to_thread(send_smtp_alert_sync, cfg, summary_text, email_body)

        cfg["last_run"] = datetime.now(timezone.utc).isoformat()
        cfg["last_summary"] = f"{hr['summary']['total_alerts']} alerts (new: {len(new_alerts)}, webhook: {webhook_status}, email: {email_status})"
        self.storage.set_setting("polling", cfg)
        return {
            "status": "ok",
            "webhook_status": webhook_status,
            "email_status": email_status,
            "new_alerts_count": len(new_alerts),
            "recovered_count": len(recovered_ids),
            "summary": hr["summary"],
            "config": cfg,
        }
