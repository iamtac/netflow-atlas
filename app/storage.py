from __future__ import annotations

import contextlib
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from app.models import DeviceRecord


class AppStorage:
    """Lightweight SQLite store for devices, positions, and saved trace history."""

    def __init__(self, data_dir: Path):
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "netflow_atlas.db"
        self._init_db()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    id TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    role TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS trace_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    dst_port INTEGER NOT NULL,
                    verdict TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    label TEXT NOT NULL,
                    device_count INTEGER NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    actor TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    salt TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'readonly',
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS live_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    device TEXT NOT NULL,
                    message TEXT NOT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS config_backups (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    config_text TEXT NOT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tickets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider TEXT NOT NULL,
                    external_id TEXT,
                    title TEXT NOT NULL,
                    priority TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS labs (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    company TEXT NOT NULL DEFAULT 'Default',
                    description TEXT NOT NULL DEFAULT '',
                    is_sample INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO labs (id, name, company, description, is_sample)
                VALUES ('sample', 'Sample Lab (Demo)', 'Demo', 'Built-in 9-device multi-vendor lab', 1)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alert_suppressions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    title TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    incident_number TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    starts_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.commit()

    def list_devices(self, lab_id: Optional[str] = None) -> List[DeviceRecord]:
        with self._connect() as conn:
            rows = conn.execute("SELECT payload FROM devices ORDER BY hostname ASC").fetchall()
        devs = [DeviceRecord.model_validate_json(r["payload"]) for r in rows]
        if lab_id:
            return [d for d in devs if (d.lab_id or "sample") == lab_id]
        return devs

    def get_device(self, device_id: str) -> Optional[DeviceRecord]:
        with self._connect() as conn:
            row = conn.execute("SELECT payload FROM devices WHERE id = ?", (device_id,)).fetchone()
        if not row:
            return None
        return DeviceRecord.model_validate_json(row["payload"])

    def upsert_device(self, device: DeviceRecord) -> None:
        with self._connect() as conn:
            prev_row = conn.execute("SELECT id, payload FROM devices WHERE id = ?", (device.id,)).fetchone()
            # Prevent duplicate router/device rows in the same lab with the exact same mgmt_ip
            if not prev_row and device.mgmt_ip:
                lab = device.lab_id or "sample"
                for row in conn.execute("SELECT id, payload FROM devices").fetchall():
                    try:
                        cand = json.loads(row["payload"])
                    except Exception:
                        continue
                    if (cand.get("lab_id") or "sample") == lab and cand.get("mgmt_ip") == device.mgmt_ip:
                        prev_row = row
                        device.id = row["id"]
                        break

            # Preserve dragged canvas coordinates & existing company when re-polling/re-importing
            if prev_row:
                try:
                    prev_data = json.loads(prev_row["payload"])
                    if device.x is None and prev_data.get("x") is not None:
                        device.x = prev_data["x"]
                    if device.y is None and prev_data.get("y") is not None:
                        device.y = prev_data["y"]
                    if (not device.company or device.company == "Default") and prev_data.get("company"):
                        device.company = prev_data["company"]
                except Exception:
                    pass
            conn.execute(
                """
                INSERT INTO devices (id, hostname, vendor, role, source_type, payload, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(id) DO UPDATE SET
                    hostname = excluded.hostname,
                    vendor = excluded.vendor,
                    role = excluded.role,
                    source_type = excluded.source_type,
                    payload = excluded.payload,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (
                    device.id,
                    device.hostname,
                    device.vendor.value,
                    device.role.value,
                    device.source_type,
                    device.model_dump_json(),
                ),
            )
            conn.commit()

    def delete_device(self, device_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM devices WHERE id = ?", (device_id,))
            conn.commit()
            return cur.rowcount > 0

    def deduplicate_devices(self, lab_id: Optional[str] = None) -> int:
        """Merge duplicate device entries in the same lab sharing identical non-empty mgmt_ip or hostname."""
        devs = self.list_devices(lab_id=lab_id)
        src_rank = {"live_ssh": 3, "live_api": 3, "offline_import": 2, "sample": 1}

        def score(d: DeviceRecord) -> tuple:
            richness = len(d.interfaces) * 3 + len(d.routes) * 2 + len(d.policies) + len(d.arp_table) + len(d.mac_table)
            has_pos = 1 if (d.x is not None and d.y is not None) else 0
            return (src_rank.get(d.source_type, 0), richness, has_pos)

        groups: Dict[tuple, List[DeviceRecord]] = {}
        for d in devs:
            key = (d.lab_id or "sample", d.mgmt_ip.strip() if d.mgmt_ip else f"host:{d.hostname.lower()}")
            groups.setdefault(key, []).append(d)

        removed = 0
        for _, items in groups.items():
            if len(items) <= 1:
                continue
            items_sorted = sorted(items, key=score, reverse=True)
            keeper = items_sorted[0]
            for dup in items_sorted[1:]:
                if keeper.x is None and dup.x is not None:
                    keeper.x = dup.x
                if keeper.y is None and dup.y is not None:
                    keeper.y = dup.y
                if (not keeper.company or keeper.company == "Default") and dup.company and dup.company != "Default":
                    keeper.company = dup.company
                self.delete_device(dup.id)
                removed += 1
            self.upsert_device(keeper)
        return removed

    def clear_devices(self, only_source_type: Optional[str] = None, lab_id: Optional[str] = None) -> None:
        if lab_id:
            for d in self.list_devices(lab_id=lab_id):
                if only_source_type and d.source_type != only_source_type:
                    continue
                self.delete_device(d.id)
            return
        with self._connect() as conn:
            if only_source_type:
                conn.execute("DELETE FROM devices WHERE source_type = ?", (only_source_type,))
            else:
                conn.execute("DELETE FROM devices")
            conn.commit()

    # --- Labs / Workspaces ---
    def list_labs(self) -> List[Dict[str, Any]]:
        devs = self.list_devices()
        counts: Dict[str, int] = {}
        for d in devs:
            lid = d.lab_id or "sample"
            counts[lid] = counts.get(lid, 0) + 1
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, name, company, description, is_sample, created_at FROM labs ORDER BY is_sample DESC, name ASC"
            ).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            item["is_sample"] = bool(item["is_sample"])
            item["device_count"] = counts.get(item["id"], 0)
            out.append(item)
        return out

    def get_lab(self, lab_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, name, company, description, is_sample, created_at FROM labs WHERE id = ?",
                (lab_id,),
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["is_sample"] = bool(d["is_sample"])
        return d

    def create_lab(
        self,
        lab_id: str,
        name: str,
        company: str = "Default",
        description: str = "",
        is_sample: bool = False,
    ) -> Dict[str, Any]:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO labs (id, name, company, description, is_sample) VALUES (?, ?, ?, ?, ?)",
                (lab_id, name, company or "Default", description or "", 1 if is_sample else 0),
            )
            conn.commit()
        return {"id": lab_id, "name": name, "company": company or "Default", "description": description or "", "is_sample": is_sample, "device_count": 0}

    def delete_lab(self, lab_id: str) -> bool:
        self.clear_devices(lab_id=lab_id)
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM labs WHERE id = ?", (lab_id,))
            conn.commit()
            return cur.rowcount > 0

    def update_device_position(self, device_id: str, x: float, y: float) -> bool:
        device = self.get_device(device_id)
        if not device:
            return False
        device.x = x
        device.y = y
        self.upsert_device(device)
        return True

    def save_trace(self, src_ip: str, dst_ip: str, protocol: str, dst_port: int, verdict: str, summary: str, payload: Dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO trace_history (src_ip, dst_ip, protocol, dst_port, verdict, summary, payload)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (src_ip, dst_ip, protocol, dst_port, verdict, summary, json.dumps(payload)),
            )
            conn.execute(
                """
                DELETE FROM trace_history WHERE id NOT IN (
                    SELECT id FROM trace_history ORDER BY id DESC LIMIT 40
                )
                """
            )
            conn.commit()

    def list_traces(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, src_ip, dst_ip, protocol, dst_port, verdict, summary, created_at, payload
                FROM trace_history ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            out.append(
                {
                    "id": r["id"],
                    "src_ip": r["src_ip"],
                    "dst_ip": r["dst_ip"],
                    "protocol": r["protocol"],
                    "dst_port": r["dst_port"],
                    "verdict": r["verdict"],
                    "summary": r["summary"],
                    "created_at": r["created_at"],
                    "result": json.loads(r["payload"]),
                }
            )
        return out

    # --- Snapshots ---
    def save_snapshot(self, label: str, devices: List[DeviceRecord]) -> Dict[str, Any]:
        payload = json.dumps([d.model_dump() for d in devices])
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO snapshots (label, device_count, payload) VALUES (?, ?, ?)",
                (label, len(devices), payload),
            )
            conn.commit()
            snap_id = cur.lastrowid
        return {"id": snap_id, "label": label, "device_count": len(devices)}

    def list_snapshots(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, label, device_count, created_at FROM snapshots ORDER BY id DESC LIMIT 30"
            ).fetchall()
        return [dict(r) for r in rows]

    def get_snapshot(self, snap_id: int) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM snapshots WHERE id = ?", (snap_id,)).fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "label": row["label"],
            "device_count": row["device_count"],
            "created_at": row["created_at"],
            "devices": [DeviceRecord.model_validate(x) for x in json.loads(row["payload"])],
        }

    # --- Audit Log ---
    def log_audit(self, action: str, detail: str, actor: str = "local-admin", role: str = "admin") -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_log (actor, role, action, detail) VALUES (?, ?, ?, ?)",
                (actor, role, action, detail),
            )
            conn.execute(
                "DELETE FROM audit_log WHERE id NOT IN (SELECT id FROM audit_log ORDER BY id DESC LIMIT 200)"
            )
            conn.commit()

    def list_audit(self, limit: int = 80) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, actor, role, action, detail, created_at FROM audit_log ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    # --- Key-Value Settings (e.g. Polling Config) ---
    def get_setting(self, key: str, default: Any = None) -> Any:
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
        return json.loads(row["value"]) if row else default

    def set_setting(self, key: str, value: Any) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP
                """,
                (key, json.dumps(value)),
            )
            conn.commit()

    # --- RBAC Users ---
    def upsert_user(self, username: str, salt: str, password_hash: str, role: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO users (username, salt, password_hash, role) VALUES (?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET salt = excluded.salt, password_hash = excluded.password_hash, role = excluded.role
                """,
                (username, salt, password_hash, role),
            )
            conn.commit()

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        return dict(row) if row else None

    def list_users(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT username, role, created_at FROM users ORDER BY username ASC").fetchall()
        return [dict(r) for r in rows]

    # --- Live Syslog / Trap / Monitor Events ---
    def save_event(self, source: str, severity: str, category: str, device: str, message: str) -> Dict[str, Any]:
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO live_events (source, severity, category, device, message) VALUES (?, ?, ?, ?, ?)",
                (source, severity, category, device, message),
            )
            conn.execute("DELETE FROM live_events WHERE id NOT IN (SELECT id FROM live_events ORDER BY id DESC LIMIT 200)")
            conn.commit()
            eid = cur.lastrowid
        return {"id": eid, "source": source, "severity": severity, "category": category, "device": device, "message": message}

    def list_events(self, limit: int = 80) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, source, severity, category, device, message, created_at FROM live_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    # --- Config Backups ---
    def save_config_backup(self, device_id: str, hostname: str, config_text: str) -> Dict[str, Any]:
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO config_backups (device_id, hostname, config_text) VALUES (?, ?, ?)",
                (device_id, hostname, config_text),
            )
            conn.commit()
            return {"id": cur.lastrowid, "device_id": device_id, "hostname": hostname}

    def list_config_backups(self, device_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if device_id:
                rows = conn.execute(
                    "SELECT id, device_id, hostname, length(config_text) as size_bytes, created_at FROM config_backups WHERE device_id = ? ORDER BY id DESC LIMIT 40",
                    (device_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, device_id, hostname, length(config_text) as size_bytes, created_at FROM config_backups ORDER BY id DESC LIMIT 60"
                ).fetchall()
        return [dict(r) for r in rows]

    def get_config_backup(self, backup_id: int) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM config_backups WHERE id = ?", (backup_id,)).fetchone()
        return dict(row) if row else None

    # --- ITSM Tickets ---
    def save_ticket(self, provider: str, title: str, priority: str, status: str, payload: Dict[str, Any], external_id: Optional[str] = None) -> Dict[str, Any]:
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO tickets (provider, external_id, title, priority, status, payload) VALUES (?, ?, ?, ?, ?, ?)",
                (provider, external_id, title, priority, status, json.dumps(payload)),
            )
            conn.commit()
            return {"id": cur.lastrowid, "provider": provider, "external_id": external_id, "title": title, "priority": priority, "status": status}

    def list_tickets(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, provider, external_id, title, priority, status, created_at FROM tickets ORDER BY id DESC LIMIT 50"
            ).fetchall()
        return [dict(r) for r in rows]

    # --- Alert Suppressions / Planned Maintenance Remarks ---
    def save_suppression(
        self,
        alert_id: str,
        device_id: str,
        hostname: str,
        title: str,
        mode: str,
        incident_number: str,
        reason: str,
        created_by: str,
        starts_at: str,
        expires_at: str,
    ) -> Dict[str, Any]:
        with self._connect() as conn:
            # Replace any prior active rule for same alert_id
            conn.execute("UPDATE alert_suppressions SET active = 0 WHERE alert_id = ? AND active = 1", (alert_id,))
            cur = conn.execute(
                """
                INSERT INTO alert_suppressions
                    (alert_id, device_id, hostname, title, mode, incident_number, reason, created_by, starts_at, expires_at, active)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                """,
                (alert_id, device_id, hostname, title, mode, incident_number, reason, created_by, starts_at, expires_at),
            )
            conn.commit()
            sid = cur.lastrowid
        return {
            "id": sid,
            "alert_id": alert_id,
            "device_id": device_id,
            "hostname": hostname,
            "title": title,
            "mode": mode,
            "incident_number": incident_number,
            "reason": reason,
            "created_by": created_by,
            "starts_at": starts_at,
            "expires_at": expires_at,
            "active": 1,
        }

    def list_suppressions(self, only_active: bool = True) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if only_active:
                rows = conn.execute(
                    "SELECT * FROM alert_suppressions WHERE active = 1 ORDER BY id DESC"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM alert_suppressions ORDER BY id DESC LIMIT 100"
                ).fetchall()
        return [dict(r) for r in rows]

    def delete_suppression(self, suppression_id: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute("UPDATE alert_suppressions SET active = 0 WHERE id = ?", (suppression_id,))
            conn.commit()
            return cur.rowcount > 0
