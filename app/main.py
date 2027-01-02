from __future__ import annotations

import asyncio
import base64
import contextlib
import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
from fastapi import Body, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.collector import pull_device
from app.crypto_store import CryptoVault
from app.exporter import export_drawio_xml, export_html_rca_report
from app.health import build_health_report
from app.integrations import (
    analyze_pcap_bytes,
    analyze_tcpdump_text,
    create_itsm_ticket,
    default_cloud_resources,
    execute_remediation,
    sync_netbox_devices,
)
from app.lookup import extract_vips, search_network
from app.monitor import BackgroundMonitor, EventHub
from app.ops_engine import (
    apply_what_if_changes,
    audit_firewall_rules,
    audit_l2_and_ha,
    compare_traceroute,
    diff_device_states,
    run_bulk_flow_audit,
)
from app.telemetry_engine import (
    detect_mac_ip_anomalies,
    diff_configs,
    parse_syslog_event,
    scan_golden_compliance,
    summarize_netflow,
    synthesize_device_config,
)
from app.models import (
    CredentialProfileInput,
    CredentialProfilePublic,
    DeviceRecord,
    DeviceRole,
    OfflineImportRequest,
    PositionUpdate,
    TopologyResponse,
    TraceRequest,
    TraceResult,
    VendorType,
)
from app.parsers.registry import get_adapter, list_vendors
from app.sample_topology import build_sample_topology
from app.storage import AppStorage
from app.topology_builder import build_topology, classify_device_links, discover_unmanaged_neighbors
from app.trace_engine import run_trace

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
DATA_DIR = PROJECT_ROOT / "data"
STATIC_DIR = BASE_DIR / "static"

vault = CryptoVault(DATA_DIR)
storage = AppStorage(DATA_DIR)
event_hub = EventHub()
monitor = BackgroundMonitor(storage, event_hub, vault=vault)


@contextlib.asynccontextmanager
async def _lifespan(_app: FastAPI):
    monitor.start()
    try:
        yield
    finally:
        await monitor.stop()


app = FastAPI(
    title="NetFlow Atlas",
    version=__version__,
    description="Multi-vendor network topology discovery & packet flow break analyzer",
    lifespan=_lifespan,
)

# Seed sample topology automatically on first run
_SAMPLE_SCENARIOS: List[Dict[str, Any]] = []


def _hash_password(password: str, salt: str) -> str:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1).hex()


_SESSION_KEY_PATH = DATA_DIR / ".session.key"
if _SESSION_KEY_PATH.exists():
    _SESSION_SECRET = _SESSION_KEY_PATH.read_bytes().strip()
else:
    _SESSION_SECRET = secrets.token_bytes(32)
    _SESSION_KEY_PATH.write_bytes(_SESSION_SECRET)
    try:
        os.chmod(_SESSION_KEY_PATH, 0o600)
    except OSError:
        pass

SESSION_COOKIE = "netflow_session"
SESSION_TTL_SEC = 60 * 60 * 24  # 24 hours


def _create_session_token(username: str, role: str) -> str:
    payload = {"u": username, "r": role, "exp": int(time.time()) + SESSION_TTL_SEC}
    b64 = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii").rstrip("=")
    sig = hmac.new(_SESSION_SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def _verify_session_token(token: str | None) -> Dict[str, Any] | None:
    if not token or "." not in token:
        return None
    b64, sig = token.split(".", 1)
    expected = hmac.new(_SESSION_SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        padded = b64 + "=" * (-len(b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if int(data.get("exp", 0)) < int(time.time()):
            return None
        return {"username": data["u"], "role": data["r"]}
    except Exception:
        return None


def _ensure_default_admin() -> None:
    if not any(u["role"] == "admin" for u in storage.list_users()):
        salt = secrets.token_hex(16)
        storage.upsert_user("admin", salt, _hash_password("admin123", salt), "admin")


_ensure_default_admin()

_PUBLIC_API_PATHS = {"/api/health", "/api/auth/login", "/api/auth/logout", "/api/auth/me"}
_ADMIN_PREFIXES = (
    "/api/credentials",
    "/api/remediation/execute",
    "/api/users",
    "/api/topology/clear",
    "/api/topology/load-sample",
    "/api/polling/config",
    "/api/integrations/config",
    "/api/devices/import-offline",
)


@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    path = request.url.path
    if not path.startswith("/api/") or path in _PUBLIC_API_PATHS:
        return await call_next(request)
    token = request.cookies.get(SESSION_COOKIE)
    auth_hdr = request.headers.get("Authorization", "")
    if not token and auth_hdr.lower().startswith("bearer "):
        token = auth_hdr[7:].strip()
    user = _verify_session_token(token)
    if not user:
        return JSONResponse(status_code=401, content={"detail": "Authentication required. Please sign in."})
    if user["role"] != "admin" and request.method in ("POST", "PATCH", "PUT", "DELETE"):
        if any(path.startswith(pfx) for pfx in _ADMIN_PREFIXES) or path.endswith("/status"):
            return JSONResponse(status_code=403, content={"detail": "Admin role required for this action."})
    request.state.user = user
    return await call_next(request)


def _ensure_seeded() -> None:
    global _SAMPLE_SCENARIOS
    sample_devs, scenarios = build_sample_topology()
    _SAMPLE_SCENARIOS = scenarios
    if not storage.list_devices():
        for dev in sample_devs:
            storage.upsert_device(dev)


_ensure_seeded()


def _to_public_cred(cred_id: str, data: Dict[str, Any]) -> CredentialProfilePublic:
    return CredentialProfilePublic(
        id=cred_id,
        hostname=data.get("hostname", ""),
        mgmt_ip=data.get("mgmt_ip", ""),
        vendor=data.get("vendor", "cisco_ios"),
        role=data.get("role", "router"),
        company=data.get("company", "Default"),
        lab_id=data.get("lab_id", "sample"),
        site=data.get("site", "Main"),
        transport=data.get("transport", "ssh"),
        port=int(data.get("port", 22)),
        username=data.get("username", ""),
        has_password=bool(data.get("password")),
        has_enable_secret=bool(data.get("enable_secret")),
        has_api_token=bool(data.get("api_token")),
        verify_ssl=bool(data.get("verify_ssl", False)),
        persist_credentials=bool(data.get("persist_credentials", True)),
        poll_interval_sec=int(data.get("poll_interval_sec", 300)),
        last_pulled=data.get("last_pulled"),
        last_pull_duration_ms=data.get("last_pull_duration_ms"),
        last_status=data.get("last_status", "never"),
        last_error=data.get("last_error"),
    )


@app.get("/api/health")
def health() -> Dict[str, Any]:
    return {"status": "ok", "version": __version__, "device_count": len(storage.list_devices())}


@app.get("/api/vendors")
def get_vendors() -> List[Dict[str, Any]]:
    return list_vendors()


@app.get("/api/labs")
def list_labs() -> List[Dict[str, Any]]:
    return storage.list_labs()


@app.post("/api/labs")
def create_lab(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    name = str(payload.get("name") or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="Lab name is required.")
    company = str(payload.get("company") or "").strip() or "Default"
    description = str(payload.get("description") or "").strip()
    base_slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "lab"
    lab_id = base_slug
    idx = 2
    while storage.get_lab(lab_id):
        lab_id = f"{base_slug}-{idx}"
        idx += 1
    lab = storage.create_lab(lab_id, name=name, company=company, description=description, is_sample=False)
    storage.log_audit("LAB_CREATED", f"Created blank lab '{name}' (company={company}, id={lab_id})")
    return lab


@app.delete("/api/labs/{lab_id}")
def delete_lab(lab_id: str) -> Dict[str, Any]:
    if not storage.get_lab(lab_id):
        raise HTTPException(status_code=404, detail="Lab not found.")
    labs = storage.list_labs()
    if len(labs) <= 1:
        raise HTTPException(status_code=400, detail="Cannot delete the last remaining lab.")
    storage.delete_lab(lab_id)
    storage.log_audit("LAB_DELETED", f"Deleted lab '{lab_id}'")
    return {"status": "deleted", "id": lab_id}


@app.get("/api/topology", response_model=TopologyResponse)
def get_topology(lab_id: Optional[str] = None) -> TopologyResponse:
    storage.deduplicate_devices(lab_id=lab_id)
    devices = storage.list_devices(lab_id=lab_id)
    edges, subnets = build_topology(devices)
    disc_nodes, disc_edges = discover_unmanaged_neighbors(devices, edges)
    all_edges = edges + disc_edges
    link_roles = classify_device_links(devices, all_edges)
    vips = extract_vips(devices)
    has_sample = any(d.source_type == "sample" for d in devices)
    has_live = any(d.source_type in ("live_ssh", "live_api") for d in devices)
    mode = "mixed" if (has_sample and has_live) else ("live" if has_live else ("sample" if has_sample else "empty"))
    return TopologyResponse(
        devices=devices,
        edges=all_edges,
        discovered_nodes=disc_nodes,
        link_roles=link_roles,
        subnets=subnets,
        vips=vips,
        scenarios=_SAMPLE_SCENARIOS if has_sample else [],
        mode=mode,
    )


@app.get("/api/search")
def universal_search(q: str = "", lab_id: Optional[str] = None) -> Dict[str, Any]:
    """Universal lookup across IP, MAC (any format), VLAN ID/name, VIP, and hostname."""
    devices = storage.list_devices(lab_id=lab_id)
    return search_network(devices, q)


@app.get("/api/health-report")
def get_health_report(lab_id: Optional[str] = None) -> Dict[str, Any]:
    """Return live node health, BGP/OSPF/RIP/Static neighbor status, traffic patterns, active suppressions, and alerts."""
    devices = storage.list_devices(lab_id=lab_id)
    suppressions = storage.list_suppressions(only_active=True)
    return build_health_report(devices, suppressions)


@app.get("/api/alerts/suppressions")
def list_alert_suppressions(only_active: bool = True) -> List[Dict[str, Any]]:
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    items = storage.list_suppressions(only_active=only_active)
    for item in items:
        item["expired"] = bool(item.get("expires_at") and item["expires_at"] <= now_iso)
    return items


@app.post("/api/alerts/suppress")
async def suppress_or_remark_alert(request: Request, payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    from datetime import datetime, timedelta, timezone

    alert_id = str(payload.get("alert_id") or "").strip()
    incident_number = str(payload.get("incident_number") or "").strip()
    reason = str(payload.get("reason") or "").strip()
    mode = str(payload.get("mode") or "suppress").lower()
    if mode not in ("suppress", "remark"):
        raise HTTPException(status_code=400, detail="mode must be 'suppress' or 'remark'.")
    if not alert_id or not incident_number or not reason:
        raise HTTPException(status_code=400, detail="alert_id, incident_number, and reason are required.")

    now = datetime.now(timezone.utc)
    expires_raw = str(payload.get("expires_at") or "").strip()
    if expires_raw:
        try:
            dt = datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            expires_at = dt.isoformat()
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid expires_at timestamp.")
    else:
        mins = max(1, int(payload.get("duration_minutes") or 60))
        expires_at = (now + timedelta(minutes=mins)).isoformat()

    user_info = getattr(request.state, "user", {}) or {}
    actor = user_info.get("username", "admin")
    saved = storage.save_suppression(
        alert_id=alert_id,
        device_id=str(payload.get("device_id") or ""),
        hostname=str(payload.get("hostname") or ""),
        title=str(payload.get("title") or alert_id),
        mode=mode,
        incident_number=incident_number,
        reason=reason,
        created_by=actor,
        starts_at=now.isoformat(),
        expires_at=expires_at,
    )
    ev_msg = f"[{incident_number}] {'Suppressed' if mode == 'suppress' else 'Remarked'} alert '{saved['title']}' until {expires_at[:16]} UTC — {reason}"
    ev = storage.save_event("maintenance", "info", f"ALERT_{mode.upper()}", saved["hostname"] or "NOC", ev_msg)
    await event_hub.broadcast("maintenance", {"event": ev})
    storage.log_audit(f"ALERT_{mode.upper()}", ev_msg, actor=actor, role=user_info.get("role", "admin"))
    return saved


@app.delete("/api/alerts/suppressions/{suppression_id}")
async def remove_alert_suppression(request: Request, suppression_id: int) -> Dict[str, Any]:
    ok = storage.delete_suppression(suppression_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Suppression not found.")
    user_info = getattr(request.state, "user", {}) or {}
    actor = user_info.get("username", "admin")
    storage.log_audit("ALERT_RESTORED", f"Restored/cancelled suppression #{suppression_id}", actor=actor, role=user_info.get("role", "admin"))
    return {"status": "restored", "id": suppression_id}


@app.patch("/api/devices/{device_id}/status")
def set_device_status(device_id: str, status: str = "online") -> Dict[str, Any]:
    """Simulate or update device node status (online / offline / warning) for outage blast-radius testing."""
    dev = storage.get_device(device_id)
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    normalized = status.lower()
    if normalized not in ("online", "offline", "warning"):
        raise HTTPException(status_code=400, detail="Status must be online, offline, or warning.")
    dev.status = normalized
    dev.error_message = "Simulated node outage for blast-radius testing" if normalized == "offline" else None
    storage.upsert_device(dev)
    return {"status": "ok", "device_id": device_id, "device_status": dev.status}


@app.patch("/api/devices/{device_id}/simulate-incident")
async def simulate_device_incident(device_id: str, kind: str = "recover") -> Dict[str, Any]:
    """Simulate persistent HA Failover, Interface Down, or recovery (stays highlighted with reason until recovered!)."""
    dev = storage.get_device(device_id)
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    k = kind.lower()
    if k == "ha_failover":
        ha = dict(dev.ha_pair or {"group": "HA-GROUP", "protocol": "Active/Standby", "role": "active", "peer_hostname": f"{dev.hostname}-PEER"})
        ha["original_role"] = ha.get("original_role", ha.get("role", "active"))
        ha["role"] = "standby" if ha["original_role"] == "active" else "active"
        ha["failover_active"] = True
        ha["failover_reason"] = f"HA failover triggered ({ha.get('protocol', 'HA')}): peer heartbeat lost on HA link — active role moved to {ha.get('peer_hostname', 'standby peer')}."
        dev.ha_pair = ha
        msg = ha["failover_reason"]
        sev = "critical"
    elif k == "intf_down":
        target = next((i for i in dev.interfaces if i.admin_up and i.oper_up), None)
        if not target:
            raise HTTPException(status_code=400, detail="No UP interface available to fail.")
        target.oper_up = False
        msg = f"Interface {target.name} on {dev.hostname} went DOWN (LOS / link-flap detected)."
        sev = "critical"
    elif k == "recover":
        dev.status = "online"
        dev.error_message = None
        if dev.ha_pair and dev.ha_pair.get("failover_active"):
            dev.ha_pair["role"] = dev.ha_pair.pop("original_role", "active")
            dev.ha_pair["failover_active"] = False
            dev.ha_pair.pop("failover_reason", None)
        for i in dev.interfaces:
            if i.admin_up:
                i.oper_up = True
        msg = f"All simulated incidents recovered on {dev.hostname}."
        sev = "info"
    else:
        raise HTTPException(status_code=400, detail="kind must be ha_failover, intf_down, or recover")

    storage.upsert_device(dev)
    ev = storage.save_event("monitor", sev, k.upper(), dev.hostname, msg)
    await event_hub.broadcast("alert" if sev != "info" else "recovery", {"event": ev})
    storage.log_audit("INCIDENT_SIM", f"{dev.hostname}: {k} — {msg}")
    return {"status": "ok", "device_id": device_id, "kind": k, "reason": msg}


@app.post("/api/topology/load-sample")
def load_sample_topology(replace: bool = False, lab_id: Optional[str] = None) -> Dict[str, Any]:
    target_lab = lab_id or "sample"
    if not storage.get_lab(target_lab):
        storage.create_lab(target_lab, name="Sample Lab (Demo)", company="Demo", description="Built-in 9-device multi-vendor lab", is_sample=(target_lab == "sample"))
    if replace:
        storage.clear_devices(lab_id=target_lab)
    devs, scenarios = build_sample_topology()
    for d in devs:
        d.lab_id = target_lab
        storage.upsert_device(d)
    global _SAMPLE_SCENARIOS
    _SAMPLE_SCENARIOS = scenarios
    return {"status": "ok", "loaded": len(devs), "lab_id": target_lab}


@app.post("/api/topology/clear")
def clear_topology(only_sample: bool = False, lab_id: Optional[str] = None) -> Dict[str, Any]:
    storage.clear_devices(only_source_type="sample" if only_sample else None, lab_id=lab_id)
    return {"status": "ok"}


@app.get("/api/devices/{device_id}", response_model=DeviceRecord)
def get_device(device_id: str) -> DeviceRecord:
    dev = storage.get_device(device_id)
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    return dev


@app.patch("/api/devices/{device_id}/position")
def update_position(device_id: str, body: PositionUpdate) -> Dict[str, str]:
    ok = storage.update_device_position(device_id, body.x, body.y)
    if not ok:
        raise HTTPException(status_code=404, detail="Device not found")
    return {"status": "ok"}


@app.patch("/api/devices/{device_id}/company")
def update_device_company(device_id: str, payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    dev = storage.get_device(device_id)
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found")
    company = str(payload.get("company") or "").strip() or "Default"
    dev.company = company
    storage.upsert_device(dev)
    # Keep matching credential profile in sync if present
    for cid, rec in vault.list_all().items():
        if rec.get("hostname", "").lower() == dev.hostname.lower() or (dev.mgmt_ip and rec.get("mgmt_ip") == dev.mgmt_ip):
            rec["company"] = company
            vault.put(cid, rec, persist=bool(rec.get("persist_credentials", True)))
    return {"status": "ok", "device_id": device_id, "company": company}


@app.delete("/api/devices/{device_id}")
def delete_device(device_id: str) -> Dict[str, str]:
    ok = storage.delete_device(device_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Device not found")
    return {"status": "deleted"}


@app.post("/api/devices/deduplicate")
def deduplicate_devices_endpoint(lab_id: Optional[str] = None) -> Dict[str, Any]:
    removed = storage.deduplicate_devices(lab_id=lab_id)
    return {"status": "ok", "removed_duplicates": removed}


@app.post("/api/devices/import-offline", response_model=DeviceRecord)
def import_offline(req: OfflineImportRequest) -> DeviceRecord:
    adapter = get_adapter(req.vendor)
    dev = adapter.parse(
        hostname=req.hostname,
        raw_outputs={"imported": req.raw_text},
        mgmt_ip=req.mgmt_ip,
        site=req.site,
        role=req.role,
        source_type="offline_import",
    )
    dev.company = (req.company or "Default").strip() or "Default"
    dev.lab_id = (req.lab_id or "sample").strip() or "sample"
    storage.upsert_device(dev)
    return dev


# --- Encrypted Credential Vault & Live Pulling ---

def _deduplicate_vault_creds() -> int:
    """Remove duplicate saved credentials sharing (lab_id, mgmt_ip/hostname), keeping the most recent."""
    all_creds = list(vault.list_all().items())
    seen: Dict[tuple, str] = {}
    removed = 0
    for cid, rec in all_creds:
        lab = (rec.get("lab_id") or "sample").strip()
        ip_s = str(rec.get("mgmt_ip") or "").strip()
        host_l = str(rec.get("hostname") or "").strip().lower()
        key = (lab, ip_s if ip_s else f"host:{host_l}")
        if key in seen:
            vault.delete(seen[key])
            removed += 1
        seen[key] = cid
    return removed


@app.get("/api/credentials", response_model=List[CredentialProfilePublic])
def list_credentials() -> List[CredentialProfilePublic]:
    _deduplicate_vault_creds()
    all_creds = vault.list_all()
    return [_to_public_cred(cid, rec) for cid, rec in all_creds.items()]


def _find_matching_cred_id(hostname: str, mgmt_ip: str, lab_id: str = "sample") -> Optional[str]:
    h_l = (hostname or "").strip().lower()
    ip_s = (mgmt_ip or "").strip()
    lab = (lab_id or "sample").strip()
    for cid, rec in vault.list_all().items():
        if (rec.get("lab_id") or "sample") != lab:
            continue
        if ip_s and str(rec.get("mgmt_ip") or "").strip() == ip_s:
            return cid
        if h_l and str(rec.get("hostname") or "").strip().lower() == h_l:
            return cid
    return None


@app.post("/api/credentials", response_model=CredentialProfilePublic)
def add_credential(body: CredentialProfileInput) -> CredentialProfilePublic:
    existing_id = _find_matching_cred_id(body.hostname, body.mgmt_ip, body.lab_id)
    cred_id = existing_id or str(uuid.uuid4())[:8]
    prev = vault.get(existing_id) if existing_id else None
    record = body.model_dump()
    record["vendor"] = body.vendor.value
    record["role"] = body.role.value
    record["last_status"] = prev.get("last_status", "never") if prev else "never"
    record["last_error"] = prev.get("last_error") if prev else None
    record["last_pulled"] = prev.get("last_pulled") if prev else None
    record["last_pull_duration_ms"] = prev.get("last_pull_duration_ms") if prev else None
    # Preserve secrets when updating metadata without re-entering password/token
    if prev:
        for secret_key in ("password", "enable_secret", "api_token"):
            if not record.get(secret_key) and prev.get(secret_key):
                record[secret_key] = prev[secret_key]
    vault.put(cred_id, record, persist=body.persist_credentials)
    return _to_public_cred(cred_id, record)


@app.delete("/api/credentials/{cred_id}")
def remove_credential(cred_id: str) -> Dict[str, str]:
    if not vault.delete(cred_id):
        raise HTTPException(status_code=404, detail="Credential profile not found")
    return {"status": "deleted"}


@app.post("/api/credentials/{cred_id}/pull")
async def pull_single_credential(cred_id: str) -> Dict[str, Any]:
    rec = vault.get(cred_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Credential profile not found")
    t0 = time.perf_counter()
    try:
        dev = await pull_device(rec)
        # Preserve existing canvas position & custom company on re-poll
        existing = storage.get_device(dev.id)
        if existing:
            if dev.x is None and existing.x is not None:
                dev.x = existing.x
            if dev.y is None and existing.y is not None:
                dev.y = existing.y
            if not rec.get("company") and existing.company:
                dev.company = existing.company
        dur = round((time.perf_counter() - t0) * 1000.0, 1)
        dev.last_pull_duration_ms = dev.last_pull_duration_ms or dur
        storage.upsert_device(dev)
        rec["last_status"] = "success"
        rec["last_error"] = None
        rec["last_pulled"] = dev.last_pulled
        rec["last_pull_duration_ms"] = dev.last_pull_duration_ms
        vault.put(cred_id, rec, persist=bool(rec.get("persist_credentials", True)))
        storage.log_audit("LIVE_PULL", f"Pulled {dev.hostname} in {dev.last_pull_duration_ms} ms")
        ev = storage.save_event("live_poll", "info", "TOPOLOGY_CHANGED", dev.hostname, f"Updated {dev.hostname} ({len(dev.interfaces)} IF, {len(dev.routes)} routes)")
        await event_hub.broadcast("topology_updated", {"event": ev, "device_id": dev.id, "lab_id": dev.lab_id})
        return {"status": "success", "duration_ms": dev.last_pull_duration_ms, "device": dev.model_dump()}
    except Exception as exc:
        dur = round((time.perf_counter() - t0) * 1000.0, 1)
        rec["last_status"] = "error"
        rec["last_error"] = str(exc)
        rec["last_pull_duration_ms"] = dur
        vault.put(cred_id, rec, persist=bool(rec.get("persist_credentials", True)))
        raise HTTPException(status_code=502, detail=f"{exc} (after {dur} ms)")


@app.post("/api/devices/{device_id}/poll")
async def poll_device_by_id(device_id: str) -> Dict[str, Any]:
    """Poll a single topology device immediately by matching its saved credential profile (same lab first!)."""
    dev = storage.get_device(device_id)
    if not dev:
        raise HTTPException(status_code=404, detail="Device not found.")
    dev_lab = dev.lab_id or "sample"
    match_cid = None
    fallback_cid = None
    for cid, rec in vault.list_all().items():
        same_host = rec.get("hostname", "").lower() == dev.hostname.lower()
        same_ip = bool(dev.mgmt_ip and rec.get("mgmt_ip") == dev.mgmt_ip)
        if not (same_host or same_ip):
            continue
        if (rec.get("lab_id") or "sample") == dev_lab:
            match_cid = cid
            break
        if fallback_cid is None:
            fallback_cid = cid
    match_cid = match_cid or fallback_cid
    if not match_cid:
        raise HTTPException(
            status_code=404,
            detail=f"No live credentials saved for '{dev.hostname}'. Add it under Devices & Pull first.",
        )
    # Keep device pinned inside its own lab & preserve its dragged position!
    rec = vault.get(match_cid)
    t0 = time.perf_counter()
    try:
        poll_cfg = dict(rec)
        poll_cfg["lab_id"] = dev_lab
        poll_cfg["hostname"] = dev.hostname
        poll_cfg["company"] = dev.company or poll_cfg.get("company", "Default")
        fresh = await pull_device(poll_cfg)
        fresh.id = dev.id
        fresh.lab_id = dev_lab
        fresh.x = dev.x
        fresh.y = dev.y
        fresh.company = dev.company or fresh.company
        dur = round((time.perf_counter() - t0) * 1000.0, 1)
        fresh.last_pull_duration_ms = fresh.last_pull_duration_ms or dur
        storage.upsert_device(fresh)
        rec["last_status"] = "success"
        rec["last_error"] = None
        rec["last_pulled"] = fresh.last_pulled
        rec["last_pull_duration_ms"] = fresh.last_pull_duration_ms
        vault.put(match_cid, rec, persist=bool(rec.get("persist_credentials", True)))
        storage.log_audit("LIVE_PULL", f"Polled {fresh.hostname} (lab={dev_lab}) in {fresh.last_pull_duration_ms} ms")
        ev = storage.save_event("live_poll", "info", "TOPOLOGY_CHANGED", fresh.hostname, f"Updated {fresh.hostname} ({len(fresh.interfaces)} IF, {len(fresh.routes)} routes)")
        await event_hub.broadcast("topology_updated", {"event": ev, "device_id": fresh.id, "lab_id": dev_lab})
        return {"status": "success", "duration_ms": fresh.last_pull_duration_ms, "device": fresh.model_dump()}
    except Exception as exc:
        dur = round((time.perf_counter() - t0) * 1000.0, 1)
        rec["last_status"] = "error"
        rec["last_error"] = str(exc)
        rec["last_pull_duration_ms"] = dur
        vault.put(match_cid, rec, persist=bool(rec.get("persist_credentials", True)))
        raise HTTPException(status_code=502, detail=f"{exc} (after {dur} ms)")


@app.post("/api/credentials/pull-all")
async def pull_all_credentials() -> Dict[str, Any]:
    t_all = time.perf_counter()
    all_creds = vault.list_all()
    results = []
    for cid, rec in all_creds.items():
        t0 = time.perf_counter()
        try:
            dev = await pull_device(rec)
            existing = storage.get_device(dev.id)
            if existing:
                if dev.x is None and existing.x is not None:
                    dev.x = existing.x
                if dev.y is None and existing.y is not None:
                    dev.y = existing.y
                if not rec.get("company") and existing.company:
                    dev.company = existing.company
            dur = round((time.perf_counter() - t0) * 1000.0, 1)
            dev.last_pull_duration_ms = dev.last_pull_duration_ms or dur
            storage.upsert_device(dev)
            rec["last_status"] = "success"
            rec["last_error"] = None
            rec["last_pulled"] = dev.last_pulled
            rec["last_pull_duration_ms"] = dev.last_pull_duration_ms
            vault.put(cid, rec, persist=bool(rec.get("persist_credentials", True)))
            results.append({"id": cid, "hostname": rec["hostname"], "status": "success", "device_id": dev.id, "duration_ms": dev.last_pull_duration_ms})
        except Exception as exc:
            dur = round((time.perf_counter() - t0) * 1000.0, 1)
            rec["last_status"] = "error"
            rec["last_error"] = str(exc)
            rec["last_pull_duration_ms"] = dur
            vault.put(cid, rec, persist=bool(rec.get("persist_credentials", True)))
            results.append({"id": cid, "hostname": rec["hostname"], "status": "error", "error": str(exc), "duration_ms": dur})
    total_ms = round((time.perf_counter() - t_all) * 1000.0, 1)
    storage.log_audit("LIVE_PULL_ALL", f"Pulled {len(results)} device(s) in {total_ms} ms")
    return {"total_duration_ms": total_ms, "results": results}


@app.post("/api/topology/hard-refresh")
async def hard_refresh_lab_nodes(lab_id: Optional[str] = None) -> Dict[str, Any]:
    """Live SSH/API hard refresh of every device in the specified lab (preserving id, lab_id, company & (x, y))."""
    t_all = time.perf_counter()
    devices = storage.list_devices(lab_id=lab_id)
    results: List[Dict[str, Any]] = []
    refreshed = 0
    failed = 0
    skipped = 0

    for dev in devices:
        dev_lab = dev.lab_id or "sample"
        match_cid = None
        fallback_cid = None
        for cid, rec in vault.list_all().items():
            same_host = rec.get("hostname", "").lower() == dev.hostname.lower()
            same_ip = bool(dev.mgmt_ip and rec.get("mgmt_ip") == dev.mgmt_ip)
            if not (same_host or same_ip):
                continue
            if (rec.get("lab_id") or "sample") == dev_lab:
                match_cid = cid
                break
            if fallback_cid is None:
                fallback_cid = cid
        match_cid = match_cid or fallback_cid
        if not match_cid:
            skipped += 1
            results.append({"device_id": dev.id, "hostname": dev.hostname, "status": "skipped", "reason": "No saved credentials"})
            continue

        rec = vault.get(match_cid)
        t0 = time.perf_counter()
        try:
            poll_cfg = dict(rec)
            poll_cfg["lab_id"] = dev_lab
            poll_cfg["hostname"] = dev.hostname
            poll_cfg["company"] = dev.company or poll_cfg.get("company", "Default")
            fresh = await pull_device(poll_cfg)
            fresh.id = dev.id
            fresh.lab_id = dev_lab
            fresh.x = dev.x
            fresh.y = dev.y
            fresh.company = dev.company or fresh.company
            dur = round((time.perf_counter() - t0) * 1000.0, 1)
            fresh.last_pull_duration_ms = fresh.last_pull_duration_ms or dur
            storage.upsert_device(fresh)
            rec["last_status"] = "success"
            rec["last_error"] = None
            rec["last_pulled"] = fresh.last_pulled
            rec["last_pull_duration_ms"] = fresh.last_pull_duration_ms
            vault.put(match_cid, rec, persist=bool(rec.get("persist_credentials", True)))
            refreshed += 1
            results.append({"device_id": fresh.id, "hostname": fresh.hostname, "status": "success", "duration_ms": fresh.last_pull_duration_ms, "interfaces": len(fresh.interfaces), "routes": len(fresh.routes)})
        except Exception as exc:
            dur = round((time.perf_counter() - t0) * 1000.0, 1)
            rec["last_status"] = "error"
            rec["last_error"] = str(exc)
            rec["last_pull_duration_ms"] = dur
            vault.put(match_cid, rec, persist=bool(rec.get("persist_credentials", True)))
            failed += 1
            results.append({"device_id": dev.id, "hostname": dev.hostname, "status": "error", "error": str(exc), "duration_ms": dur})

    total_ms = round((time.perf_counter() - t_all) * 1000.0, 1)
    if refreshed > 0:
        ev = storage.save_event("hard_refresh", "info", "TOPOLOGY_CHANGED", lab_id or "all", f"Hard refreshed {refreshed}/{len(devices)} device(s) in {total_ms} ms")
        await event_hub.broadcast("topology_updated", {"event": ev, "lab_id": lab_id})
    storage.log_audit("HARD_REFRESH", f"lab={lab_id or 'all'} refreshed={refreshed} failed={failed} skipped={skipped} in {total_ms} ms")
    return {
        "status": "ok",
        "lab_id": lab_id,
        "total_devices": len(devices),
        "refreshed_count": refreshed,
        "failed_count": failed,
        "skipped_count": skipped,
        "total_duration_ms": total_ms,
        "results": results,
    }


_VENDOR_ALIASES: Dict[str, VendorType] = {
    "cisco_ios": VendorType.CISCO_IOS,
    "cisco": VendorType.CISCO_IOS,
    "ios": VendorType.CISCO_IOS,
    "iosxe": VendorType.CISCO_IOS,
    "ios-xe": VendorType.CISCO_IOS,
    "nxos": VendorType.CISCO_IOS,
    "nx-os": VendorType.CISCO_IOS,
    "cisco_asa": VendorType.CISCO_ASA,
    "asa": VendorType.CISCO_ASA,
    "ftd": VendorType.CISCO_ASA,
    "palo_alto": VendorType.PALO_ALTO,
    "paloalto": VendorType.PALO_ALTO,
    "panos": VendorType.PALO_ALTO,
    "pan-os": VendorType.PALO_ALTO,
    "pa": VendorType.PALO_ALTO,
    "fortinet": VendorType.FORTINET,
    "fortigate": VendorType.FORTINET,
    "fortios": VendorType.FORTINET,
    "fgt": VendorType.FORTINET,
    "checkpoint": VendorType.CHECKPOINT,
    "cp": VendorType.CHECKPOINT,
    "gaia": VendorType.CHECKPOINT,
    "f5_bigip": VendorType.F5_BIGIP,
    "f5": VendorType.F5_BIGIP,
    "bigip": VendorType.F5_BIGIP,
    "big-ip": VendorType.F5_BIGIP,
    "ltm": VendorType.F5_BIGIP,
    "gtm": VendorType.F5_BIGIP,
    "hp_aruba": VendorType.HP_ARUBA,
    "aruba": VendorType.HP_ARUBA,
    "hp": VendorType.HP_ARUBA,
    "procurve": VendorType.HP_ARUBA,
    "aoscx": VendorType.HP_ARUBA,
    "aos-cx": VendorType.HP_ARUBA,
    "silverpeak": VendorType.SILVERPEAK,
    "silver_peak": VendorType.SILVERPEAK,
    "edgeconnect": VendorType.SILVERPEAK,
    "sp": VendorType.SILVERPEAK,
    "generic": VendorType.GENERIC,
}

_ROLE_ALIASES: Dict[str, DeviceRole] = {
    "router": DeviceRole.ROUTER,
    "rtr": DeviceRole.ROUTER,
    "switch": DeviceRole.SWITCH,
    "sw": DeviceRole.SWITCH,
    "firewall": DeviceRole.FIREWALL,
    "fw": DeviceRole.FIREWALL,
    "sdwan": DeviceRole.SDWAN,
    "sd-wan": DeviceRole.SDWAN,
    "load_balancer": DeviceRole.LOAD_BALANCER,
    "loadbalancer": DeviceRole.LOAD_BALANCER,
    "lb": DeviceRole.LOAD_BALANCER,
    "adc": DeviceRole.LOAD_BALANCER,
    "f5": DeviceRole.LOAD_BALANCER,
    "server": DeviceRole.SERVER,
    "cloud": DeviceRole.CLOUD,
}


def _parse_bool(val: Any, default: bool = False) -> bool:
    if val is None or str(val).strip() == "":
        return default
    return str(val).strip().lower() in ("1", "true", "yes", "y", "on")


def _parse_interval_sec(val: str, default: int = 300) -> int:
    """Parse per-device polling interval (accepts seconds like '60'/'30s' or minutes like '5m'). Min 10s."""
    s = (val or "").strip().lower()
    if not s:
        return default
    try:
        if s.endswith("h"):
            secs = int(float(s[:-1]) * 3600)
        elif s.endswith("m"):
            secs = int(float(s[:-1]) * 60)
        elif s.endswith("s"):
            secs = int(float(s[:-1]))
        else:
            secs = int(float(s))
        return max(10, min(86400, secs))
    except ValueError:
        return default


@app.get("/api/credentials/csv-template")
def download_csv_template() -> PlainTextResponse:
    template = "\n".join([
        "hostname,mgmt_ip,vendor,role,company,site,transport,port,username,password,enable_secret,api_token,verify_ssl,persist_credentials,poll_interval_sec",
        "HQ-CORE-RTR-01,10.0.0.1,cisco_ios,router,Acme Corp,HQ-DC,ssh,22,netops,CHANGE_ME,ENABLE_SECRET,,false,true,30",
        "HQ-PA-FW-01,10.0.0.2,palo_alto,firewall,Acme Corp,HQ-DC,rest_api,443,apiuser,,,YOUR_PAN_API_KEY,false,true,60",
        "DC-FGT-FW-01,10.0.0.3,fortinet,firewall,Acme Corp,HQ-DC,ssh,22,admin,CHANGE_ME,,,false,true,60",
        "HQ-CP-FW-01,10.0.0.4,checkpoint,firewall,Acme Corp,HQ-DC,ssh,22,admin,CHANGE_ME,,,false,true,120",
        "HQ-F5-ADC-01,10.0.0.5,f5_bigip,load_balancer,Acme Corp,HQ-DC,rest_api,443,admin,CHANGE_ME,,,false,true,30",
        "DMZ-ASA-01,10.0.0.6,cisco_asa,firewall,Acme Corp,HQ-DMZ,ssh,22,admin,CHANGE_ME,ENABLE_SECRET,,false,true,120",
        "DC-ARUBA-SW-01,10.0.0.7,hp_aruba,switch,Acme Corp,HQ-DC,ssh,22,admin,CHANGE_ME,,,false,true,300",
        "BR-ECV-01,10.30.0.1,silverpeak,sdwan,Acme Corp,Branch-West,rest_api,443,admin,,,YOUR_SP_TOKEN,false,true,60",
    ]) + "\n"
    return PlainTextResponse(
        content=template,
        headers={"Content-Disposition": 'attachment; filename="netflow_devices_template.csv"'},
    )


@app.post("/api/credentials/import-csv")
async def import_credentials_csv(
    file: UploadFile | None = File(default=None),
    csv_text: str = Form(default=""),
    persist_default: bool = Form(default=True),
    auto_pull: bool = Form(default=False),
    lab_id: str = Form(default="sample"),
) -> Dict[str, Any]:
    raw_content = ""
    if file is not None:
        raw_bytes = await file.read()
        raw_content = raw_bytes.decode("utf-8-sig", errors="replace")
    elif csv_text.strip():
        raw_content = csv_text
    else:
        raise HTTPException(status_code=400, detail="Provide either a CSV file or CSV text.")

    # Filter out comment lines starting with '#' and empty lines
    cleaned_lines = [ln for ln in raw_content.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if not cleaned_lines:
        raise HTTPException(status_code=400, detail="CSV contains no data rows.")

    reader = csv.DictReader(io.StringIO("\n".join(cleaned_lines)))
    if not reader.fieldnames:
        raise HTTPException(status_code=400, detail="CSV header row is missing.")

    imported: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    pull_results: List[Dict[str, Any]] = []

    for row_idx, raw_row in enumerate(reader, start=2):
        # Case-insensitive key normalization
        row = {str(k).strip().lower(): (str(v).strip() if v is not None else "") for k, v in raw_row.items() if k}

        hostname = row.get("hostname") or row.get("name") or row.get("device") or ""
        mgmt_ip = row.get("mgmt_ip") or row.get("ip") or row.get("host") or row.get("address") or ""
        if not hostname or not mgmt_ip:
            errors.append({"row": row_idx, "error": "Missing required 'hostname' or 'mgmt_ip'."})
            continue

        vendor_raw = (row.get("vendor") or row.get("platform") or "cisco_ios").lower()
        vendor = _VENDOR_ALIASES.get(vendor_raw)
        if not vendor:
            errors.append({"row": row_idx, "hostname": hostname, "error": f"Unknown vendor '{vendor_raw}'."})
            continue

        adapter = get_adapter(vendor)
        role_raw = (row.get("role") or "").lower()
        role = _ROLE_ALIASES.get(role_raw, adapter.default_role)

        transport_raw = (row.get("transport") or row.get("protocol") or "ssh").lower()
        transport = "rest_api" if transport_raw in ("rest_api", "api", "rest", "https") else "ssh"

        port_raw = row.get("port") or ""
        try:
            port = int(port_raw) if port_raw else (443 if transport == "rest_api" else 22)
        except ValueError:
            errors.append({"row": row_idx, "hostname": hostname, "error": f"Invalid port '{port_raw}'."})
            continue

        persist = _parse_bool(row.get("persist_credentials") or row.get("persist"), default=persist_default)
        verify_ssl = _parse_bool(row.get("verify_ssl"), default=False)
        raw_intv = row.get("poll_interval_sec") or row.get("poll_interval") or row.get("interval_sec") or ""
        if not raw_intv and row.get("interval_minutes"):
            raw_intv = f"{row['interval_minutes']}m"
        poll_interval_sec = _parse_interval_sec(raw_intv, default=300)

        lab_val = row.get("lab_id") or row.get("lab") or lab_id or "sample"
        cred_id = _find_matching_cred_id(hostname, mgmt_ip, lab_val) or str(uuid.uuid4())[:8]
        record: Dict[str, Any] = {
            "hostname": hostname,
            "mgmt_ip": mgmt_ip,
            "vendor": vendor.value,
            "role": role.value,
            "company": row.get("company") or row.get("org") or row.get("customer") or "Default",
            "lab_id": lab_val,
            "site": row.get("site") or "Main",
            "transport": transport,
            "port": port,
            "username": row.get("username") or row.get("user") or "",
            "password": row.get("password") or row.get("pass") or "",
            "enable_secret": row.get("enable_secret") or row.get("secret") or row.get("enable") or "",
            "api_token": row.get("api_token") or row.get("token") or row.get("api_key") or "",
            "verify_ssl": verify_ssl,
            "persist_credentials": persist,
            "poll_interval_sec": poll_interval_sec,
            "last_status": "never",
            "last_error": None,
            "last_pulled": None,
        }
        vault.put(cred_id, record, persist=persist)
        imported.append({"id": cred_id, "hostname": hostname, "mgmt_ip": mgmt_ip, "vendor": vendor.value, "role": role.value, "transport": transport, "persist": persist, "poll_interval_sec": poll_interval_sec})

        if auto_pull:
            try:
                dev = await pull_device(record)
                storage.upsert_device(dev)
                record["last_status"] = "success"
                record["last_error"] = None
                record["last_pulled"] = dev.last_pulled
                vault.put(cred_id, record, persist=persist)
                pull_results.append({"id": cred_id, "hostname": hostname, "status": "success"})
            except Exception as exc:
                record["last_status"] = "error"
                record["last_error"] = str(exc)
                vault.put(cred_id, record, persist=persist)
                pull_results.append({"id": cred_id, "hostname": hostname, "status": "error", "error": str(exc)})

    return {
        "imported_count": len(imported),
        "failed_count": len(errors),
        "imported": imported,
        "errors": errors,
        "auto_pull": auto_pull,
        "pull_results": pull_results,
    }


# --- Traffic Flow Trace Engine ---

@app.post("/api/trace", response_model=TraceResult)
def execute_trace(req: TraceRequest) -> TraceResult:
    devices = storage.list_devices(lab_id=req.lab_id)
    edges, _ = build_topology(devices)
    result = run_trace(devices, edges, req)
    storage.save_trace(
        src_ip=req.src_ip,
        dst_ip=req.dst_ip,
        protocol=req.protocol,
        dst_port=req.dst_port,
        verdict=result.verdict,
        summary=result.summary,
        payload=result.model_dump(),
    )
    return result


@app.get("/api/traces/history")
def get_trace_history() -> List[Dict[str, Any]]:
    return storage.list_traces()


# --- Static UI ---

# --- Operations Suite: Snapshots, What-If, Audits, Traceroute Diff, Exports, Polling, RBAC ---

@app.get("/api/snapshots")
def list_snapshots() -> List[Dict[str, Any]]:
    return storage.list_snapshots()


@app.post("/api/snapshots")
def create_snapshot(payload: Dict[str, Any] = Body(default={})) -> Dict[str, Any]:
    label = str(payload.get("label") or "Manual Snapshot").strip()
    devs = storage.list_devices()
    snap = storage.save_snapshot(label, devs)
    storage.log_audit("SNAPSHOT_CREATED", f"Saved snapshot #{snap['id']} '{label}' ({len(devs)} devices)")
    return snap


@app.get("/api/snapshots/diff")
def diff_snapshots(old_id: int, new_id: int | None = None) -> Dict[str, Any]:
    old_snap = storage.get_snapshot(old_id)
    if not old_snap:
        raise HTTPException(status_code=404, detail="Baseline snapshot not found.")
    if new_id is not None:
        new_snap = storage.get_snapshot(new_id)
        if not new_snap:
            raise HTTPException(status_code=404, detail="Comparison snapshot not found.")
        new_devs = new_snap["devices"]
        new_label = f"#{new_snap['id']} {new_snap['label']}"
    else:
        new_devs = storage.list_devices()
        new_label = "Current Live State"
    result = diff_device_states(old_snap["devices"], new_devs)
    return {"old_label": f"#{old_snap['id']} {old_snap['label']}", "new_label": new_label, **result}


@app.post("/api/trace/what-if")
def run_what_if_trace(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    req = TraceRequest.model_validate(payload.get("trace", {}))
    overrides = payload.get("overrides", {})
    base_devs = storage.list_devices()
    sim_devs = apply_what_if_changes(base_devs, overrides)
    edges, _ = build_topology(sim_devs)
    res = run_trace(sim_devs, edges, req)
    storage.log_audit("WHAT_IF_TRACE", f"{req.src_ip} -> {req.dst_ip}:{req.dst_port} ({res.verdict})")
    return res.model_dump()


@app.post("/api/audit/bulk-trace")
async def bulk_trace_audit(
    file: UploadFile | None = File(default=None),
    csv_text: str = Form(default=""),
) -> Dict[str, Any]:
    raw = ""
    if file is not None:
        raw = (await file.read()).decode("utf-8-sig", errors="replace")
    elif csv_text.strip():
        raw = csv_text
    else:
        raise HTTPException(status_code=400, detail="Provide a CSV file or CSV text.")
    devs = storage.list_devices()
    edges, _ = build_topology(devs)
    res = run_bulk_flow_audit(devs, edges, raw)
    storage.log_audit("BULK_FLOW_AUDIT", f"Audited {res['total']} flows ({res['allowed']} allowed, {res['blocked']} blocked)")
    return res


@app.get("/api/audit/firewall-rules")
def get_firewall_rule_audit() -> Dict[str, Any]:
    return audit_firewall_rules(storage.list_devices())


@app.get("/api/audit/l2")
def get_l2_and_ha_audit() -> Dict[str, Any]:
    devs = storage.list_devices()
    edges, _ = build_topology(devs)
    return audit_l2_and_ha(devs, edges)


@app.post("/api/trace/compare")
def compare_real_traceroute(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    raw_tr = str(payload.get("raw_traceroute") or "")
    req = TraceRequest.model_validate(payload.get("trace", {}))
    devs = storage.list_devices()
    edges, _ = build_topology(devs)
    return compare_traceroute(devs, edges, raw_tr, req)


@app.get("/api/export/drawio")
def export_drawio() -> PlainTextResponse:
    devs = storage.list_devices()
    edges, _ = build_topology(devs)
    xml = export_drawio_xml(devs, edges)
    storage.log_audit("EXPORT_DRAWIO", f"Exported {len(devs)} nodes to Draw.io XML")
    return PlainTextResponse(
        content=xml,
        media_type="application/xml",
        headers={"Content-Disposition": 'attachment; filename="netflow_atlas_topology.drawio"'},
    )


@app.post("/api/export/report")
def export_rca_report(payload: Dict[str, Any] = Body(...)) -> HTMLResponse:
    req = TraceRequest.model_validate(payload)
    devs = storage.list_devices()
    edges, _ = build_topology(devs)
    tr = run_trace(devs, edges, req)
    hr = build_health_report(devs, storage.list_suppressions(only_active=True))
    storage.log_audit("EXPORT_RCA", f"Generated HTML RCA for {req.src_ip} -> {req.dst_ip}:{req.dst_port}")
    return HTMLResponse(
        content=export_html_rca_report(tr, hr["summary"]),
        headers={"Content-Disposition": 'attachment; filename="netflow_rca_report.html"'},
    )


# --- Scheduled Polling, Auto-Monitor & Webhook / SMTP Alerts ---

@app.get("/api/polling/config")
def get_polling_config() -> Dict[str, Any]:
    cfg = storage.get_setting(
        "polling",
        {
            "enabled": False,
            "interval_minutes": 5,
            "webhook_url": "",
            "smtp_host": "",
            "smtp_port": 587,
            "smtp_user": "",
            "smtp_pass": "",
            "smtp_from": "",
            "smtp_to": "",
            "smtp_tls": True,
            "desktop_notify": True,
            "last_run": None,
            "last_summary": "Never run",
        },
    )
    out = dict(cfg)
    out["has_smtp_pass"] = bool(out.pop("smtp_pass", ""))
    out["monitor_running"] = monitor.running
    return out


@app.post("/api/polling/config")
def save_polling_config(cfg: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    existing = storage.get_setting("polling", {})
    clean = {
        "enabled": bool(cfg.get("enabled", False)),
        "interval_minutes": max(1, int(cfg.get("interval_minutes", 5))),
        "webhook_url": str(cfg.get("webhook_url") or "").strip(),
        "smtp_host": str(cfg.get("smtp_host") or "").strip(),
        "smtp_port": int(cfg.get("smtp_port") or 587),
        "smtp_user": str(cfg.get("smtp_user") or "").strip(),
        "smtp_pass": str(cfg["smtp_pass"]) if cfg.get("smtp_pass") else str(existing.get("smtp_pass", "")),
        "smtp_from": str(cfg.get("smtp_from") or "").strip(),
        "smtp_to": str(cfg.get("smtp_to") or "").strip(),
        "smtp_tls": bool(cfg.get("smtp_tls", True)),
        "desktop_notify": bool(cfg.get("desktop_notify", True)),
        "last_run": existing.get("last_run"),
        "last_summary": existing.get("last_summary", "Saved"),
    }
    storage.set_setting("polling", clean)
    storage.log_audit("POLLING_CONFIG", f"enabled={clean['enabled']}, interval={clean['interval_minutes']}m, smtp={'yes' if clean['smtp_host'] else 'no'}")
    return get_polling_config()


@app.post("/api/polling/run-now")
async def run_polling_now(probe_live: bool = False) -> Dict[str, Any]:
    res = await monitor.run_check(manual=True, probe_live=probe_live)
    storage.log_audit("POLL_RUN", f"{res['summary']['total_alerts']} alerts, webhook={res['webhook_status']}, email={res['email_status']}")
    return res


# --- Live Server-Sent Events (SSE) Stream & Syslog / SNMP Trap Hub ---

@app.get("/api/events/stream")
async def sse_events_stream():
    q = event_hub.subscribe()

    async def gen():
        try:
            yield "event: ping\ndata: {\"status\":\"connected\"}\n\n"
            while True:
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=20.0)
                    yield f"data: {msg}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            event_hub.unsubscribe(q)

    return StreamingResponse(gen(), media_type="text/event-stream")


@app.get("/api/events")
def list_live_events() -> List[Dict[str, Any]]:
    return storage.list_events()


@app.post("/api/events/ingest")
async def ingest_syslog_or_trap(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    raw_line = str(payload.get("message") or "").strip()
    if not raw_line:
        raise HTTPException(status_code=400, detail="Event message is required.")
    parsed = parse_syslog_event(raw_line)
    ev = storage.save_event(
        source=str(payload.get("source") or "syslog"),
        severity=parsed["severity"],
        category=parsed["category"],
        device=str(payload.get("device") or parsed["device"]),
        message=parsed["message"],
    )
    await event_hub.broadcast("syslog", {"event": ev})
    return ev


# --- NetFlow / sFlow / IPFIX Top Talkers & Hardware Health ---

_DEFAULT_NETFLOW = [
    {"src_ip": "10.30.10.25", "dst_ip": "10.10.50.100", "protocol": "TCP", "dst_port": 443, "mbps": 284.5, "packets": 182400},
    {"src_ip": "10.50.10.10", "dst_ip": "10.60.20.15", "protocol": "TCP", "dst_port": 5432, "mbps": 196.2, "packets": 94100},
    {"src_ip": "10.30.10.42", "dst_ip": "10.50.10.11", "protocol": "TCP", "dst_port": 8443, "mbps": 78.4, "packets": 51200},
    {"src_ip": "198.51.100.200", "dst_ip": "198.51.100.50", "protocol": "TCP", "dst_port": 443, "mbps": 61.0, "packets": 44800},
    {"src_ip": "10.50.10.10", "dst_ip": "10.40.10.12", "protocol": "UDP", "dst_port": 53, "mbps": 12.8, "packets": 62300},
]


@app.get("/api/telemetry/netflow")
def get_netflow_summary() -> Dict[str, Any]:
    flows = storage.get_setting("netflow_records", _DEFAULT_NETFLOW)
    return summarize_netflow(flows)


@app.post("/api/telemetry/netflow/ingest")
def ingest_netflow(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    new_records = payload.get("flows", [])
    existing = storage.get_setting("netflow_records", list(_DEFAULT_NETFLOW))
    merged = (new_records + existing)[:100]
    storage.set_setting("netflow_records", merged)
    return summarize_netflow(merged)


@app.get("/api/telemetry/hardware")
def get_hardware_health() -> List[Dict[str, Any]]:
    out = []
    for d in storage.list_devices():
        hw = d.hardware_health or {"cpu_pct": 18, "mem_pct": 32, "temp_c": 39, "psu_status": "ok", "fan_status": "ok", "disk_pct": 21, "uptime": "—"}
        out.append({"device_id": d.id, "hostname": d.hostname, "vendor": d.vendor.value, "model": d.model, "status": d.status, **hw})
    return out


# --- MAC OUI Lookup, Duplicate-IP Conflict & MAC Flap Detector ---

@app.get("/api/audit/mac-anomalies")
def get_mac_anomalies() -> Dict[str, Any]:
    return detect_mac_ip_anomalies(storage.list_devices())


# --- Config Backup, Line Diff & Golden-Config Compliance ---

@app.get("/api/compliance/scan")
def get_compliance_scan() -> Dict[str, Any]:
    return scan_golden_compliance(storage.list_devices())


@app.get("/api/compliance/backups")
def list_config_backups(device_id: str | None = None) -> List[Dict[str, Any]]:
    return storage.list_config_backups(device_id)


@app.post("/api/compliance/backup")
def create_config_backups(payload: Dict[str, Any] = Body(default={})) -> Dict[str, Any]:
    target_id = payload.get("device_id")
    devs = [d for d in storage.list_devices() if (not target_id or d.id == target_id)]
    created = []
    for d in devs:
        txt = synthesize_device_config(d)
        created.append(storage.save_config_backup(d.id, d.hostname, txt))
    storage.log_audit("CONFIG_BACKUP", f"Backed up {len(created)} device config(s)")
    return {"created_count": len(created), "backups": created}


@app.get("/api/compliance/diff")
def diff_config_backups(old_id: int, new_id: int) -> Dict[str, Any]:
    old_b = storage.get_config_backup(old_id)
    new_b = storage.get_config_backup(new_id)
    if not old_b or not new_b:
        raise HTTPException(status_code=404, detail="Config backup not found.")
    diff_txt = diff_configs(old_b["config_text"], new_b["config_text"], f"#{old_id} {old_b['hostname']}", f"#{new_id} {new_b['hostname']}")
    return {"diff": diff_txt or "(No configuration differences)"}


# --- Live Remediation Push (Approval Gate + Auto Pre-Change Snapshot + Dry-Run) ---

@app.post("/api/remediation/execute")
async def run_remediation_push(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    if not payload.get("approved"):
        raise HTTPException(status_code=400, detail="Explicit approval checkbox is required before executing remediation.")
    device_id = str(payload.get("device_id") or "")
    cli_text = str(payload.get("cli_text") or "").strip()
    live_push = bool(payload.get("live_push", False))
    if not device_id or not cli_text:
        raise HTTPException(status_code=400, detail="device_id and cli_text are required.")

    # Auto-create pre-change rollback snapshot before ANY remediation!
    devs = storage.list_devices()
    snap = storage.save_snapshot(f"Pre-Remediation ({device_id})", devs)

    matched_cred = None
    for cid, rec in vault.list_all().items():
        if rec.get("hostname", "").lower() == device_id.lower() or rec.get("mgmt_ip") == device_id:
            matched_cred = rec
            break

    try:
        res = await execute_remediation(matched_cred, cli_text, live_push=live_push)
        storage.log_audit("REMEDIATION_PUSH", f"{device_id} [{res['mode']}] snapshot=#{snap['id']} cmds={len(res['commands'])}")
        return {"rollback_snapshot_id": snap["id"], **res}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc))


# --- ITSM Ticketing (ServiceNow / Jira), NetBox CMDB & Cloud / Hybrid ---

@app.get("/api/integrations/config")
def get_integrations_config() -> Dict[str, Any]:
    cfg = storage.get_setting("integrations", {"itsm_provider": "local_queue", "itsm_url": "", "jira_project": "NOC", "netbox_url": ""})
    out = dict(cfg)
    out.pop("itsm_token", None)
    out.pop("netbox_token", None)
    out["has_itsm_token"] = bool(cfg.get("itsm_token"))
    out["has_netbox_token"] = bool(cfg.get("netbox_token"))
    return out


@app.post("/api/integrations/config")
def save_integrations_config(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    existing = storage.get_setting("integrations", {})
    clean = {
        "itsm_provider": str(payload.get("itsm_provider") or "local_queue"),
        "itsm_url": str(payload.get("itsm_url") or "").strip(),
        "itsm_token": str(payload["itsm_token"]) if payload.get("itsm_token") else existing.get("itsm_token", ""),
        "jira_project": str(payload.get("jira_project") or "NOC").strip(),
        "netbox_url": str(payload.get("netbox_url") or "").strip(),
        "netbox_token": str(payload["netbox_token"]) if payload.get("netbox_token") else existing.get("netbox_token", ""),
    }
    storage.set_setting("integrations", clean)
    storage.log_audit("INTEGRATIONS_CONFIG", f"ITSM={clean['itsm_provider']}, NetBox={'yes' if clean['netbox_url'] else 'no'}")
    return get_integrations_config()


@app.get("/api/integrations/tickets")
def list_tickets() -> List[Dict[str, Any]]:
    return storage.list_tickets()


@app.post("/api/integrations/ticket")
async def create_ticket(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    cfg = storage.get_setting("integrations", {})
    title = str(payload.get("title") or "NetFlow Atlas Network Incident").strip()
    desc = str(payload.get("description") or "").strip()
    priority = str(payload.get("priority") or "P2")
    res = await create_itsm_ticket(cfg, title, desc, priority)
    saved = storage.save_ticket(res["provider"], title, priority, res["status"], {"description": desc}, res.get("external_id"))
    storage.log_audit("TICKET_CREATED", f"{res['provider']} {title} ({res['status']})")
    return saved


@app.post("/api/integrations/netbox/sync")
async def netbox_sync(payload: Dict[str, Any] = Body(default={})) -> Dict[str, Any]:
    cfg = storage.get_setting("integrations", {})
    url = str(payload.get("url") or cfg.get("netbox_url") or "").strip()
    token = str(payload.get("token") or cfg.get("netbox_token") or "").strip()
    if not url or not token:
        raise HTTPException(status_code=400, detail="Configure NetBox URL and API Token first.")
    try:
        items = await sync_netbox_devices(url, token)
        storage.log_audit("NETBOX_SYNC", f"Fetched {len(items)} device(s) from NetBox")
        return {"count": len(items), "devices": items}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc))


@app.get("/api/cloud/resources")
def get_cloud_resources() -> List[Dict[str, Any]]:
    return storage.get_setting("cloud_resources", default_cloud_resources())


@app.post("/api/cloud/resources")
def add_cloud_resource(payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    curr = storage.get_setting("cloud_resources", default_cloud_resources())
    curr.insert(0, payload)
    storage.set_setting("cloud_resources", curr)
    storage.log_audit("CLOUD_RESOURCE_ADDED", f"{payload.get('provider')} {payload.get('resource')}")
    return {"count": len(curr), "resources": curr}


# --- PCAP / tcpdump Analyzer ---

@app.post("/api/pcap/analyze")
async def pcap_analyze(
    file: UploadFile | None = File(default=None),
    tcpdump_text: str = Form(default=""),
) -> Dict[str, Any]:
    if file is not None:
        raw = await file.read()
        return analyze_pcap_bytes(raw)
    if tcpdump_text.strip():
        return analyze_tcpdump_text(tcpdump_text)
    raise HTTPException(status_code=400, detail="Upload a .pcap file or paste tcpdump output.")


# --- Audit Log & RBAC Authentication ---


@app.get("/api/audit-log")
def get_audit_log() -> List[Dict[str, Any]]:
    return storage.list_audit()


@app.get("/api/users")
def list_users() -> List[Dict[str, Any]]:
    return storage.list_users()


@app.post("/api/users")
def create_user(request: Request, payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    username = str(payload.get("username") or "").strip()
    password = str(payload.get("password") or "")
    role = str(payload.get("role") or "readonly").lower()
    if not username or len(password) < 4:
        raise HTTPException(status_code=400, detail="Username and password (min 4 chars) required.")
    if role not in ("admin", "readonly"):
        raise HTTPException(status_code=400, detail="Role must be 'admin' or 'readonly'.")
    salt = secrets.token_hex(16)
    storage.upsert_user(username, salt, _hash_password(password, salt), role)
    actor = getattr(request.state, "user", {}).get("username", "admin")
    storage.log_audit("USER_CREATED", f"Created RBAC user '{username}' ({role})", actor=actor)
    return {"username": username, "role": role}


@app.get("/api/auth/me")
def get_current_user(request: Request) -> Dict[str, Any]:
    user = _verify_session_token(request.cookies.get(SESSION_COOKIE))
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated.")
    return {"authenticated": True, **user}


@app.post("/api/auth/login")
def login_user(response: Response, payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    username = str(payload.get("username") or "").strip()
    password = str(payload.get("password") or "")
    user = storage.get_user(username)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    computed = _hash_password(password, user["salt"])
    if not hmac.compare_digest(computed, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    token = _create_session_token(user["username"], user["role"])
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        max_age=SESSION_TTL_SEC,
        httponly=True,
        samesite="lax",
        path="/",
    )
    storage.log_audit("LOGIN", f"User '{username}' authenticated", actor=username, role=user["role"])
    return {"username": user["username"], "role": user["role"], "authenticated": True}


@app.post("/api/auth/logout")
def logout_user(request: Request, response: Response) -> Dict[str, Any]:
    user = _verify_session_token(request.cookies.get(SESSION_COOKIE))
    response.delete_cookie(key=SESSION_COOKIE, path="/")
    if user:
        storage.log_audit("LOGOUT", f"User '{user['username']}' signed out", actor=user["username"], role=user["role"])
    return {"authenticated": False}


@app.post("/api/auth/change-password")
def change_password(request: Request, payload: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    user_info = getattr(request.state, "user", None)
    if not user_info:
        raise HTTPException(status_code=401, detail="Not authenticated.")
    old_pw = str(payload.get("old_password") or "")
    new_pw = str(payload.get("new_password") or "")
    if len(new_pw) < 6:
        raise HTTPException(status_code=400, detail="New password must be at least 6 characters.")
    user = storage.get_user(user_info["username"])
    if not user or not hmac.compare_digest(_hash_password(old_pw, user["salt"]), user["password_hash"]):
        raise HTTPException(status_code=401, detail="Current password is incorrect.")
    salt = secrets.token_hex(16)
    storage.upsert_user(user["username"], salt, _hash_password(new_pw, salt), user["role"])
    storage.log_audit("PASSWORD_CHANGED", f"User '{user['username']}' updated password", actor=user["username"], role=user["role"])
    return {"status": "ok"}


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
def serve_index() -> FileResponse:
    return FileResponse(str(STATIC_DIR / "index.html"))
