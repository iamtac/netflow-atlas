from __future__ import annotations

import asyncio
import time
from typing import Any, Dict, Tuple

import httpx

from app.models import DeviceRecord, DeviceRole, VendorType
from app.parsers.registry import get_adapter


def _is_ssh_algo_mismatch(exc: Exception) -> bool:
    msg = str(exc).lower()
    return any(
        tok in msg
        for tok in (
            "incompatible ssh peer",
            "no acceptable kex",
            "no acceptable host key",
            "no acceptable cipher",
            "no acceptable mac",
            "no existing session",
        )
    )


def _open_netmiko_with_legacy_fallback(conn_params: Dict[str, Any]):
    """Connect via Netmiko; if a legacy network device rejects modern-only SSH KEX/keys, retry with legacy algorithms."""
    from netmiko import ConnectHandler  # type: ignore

    try:
        return ConnectHandler(**conn_params)
    except Exception as exc:
        if not _is_ssh_algo_mismatch(exc):
            raise
        try:
            import paramiko  # type: ignore

            kex_info = getattr(paramiko.Transport, "_kex_info", {})
            p_ver = getattr(paramiko, "__version__", "unknown")
        except Exception:
            raise exc

        if "diffie-hellman-group14-sha1" not in kex_info:
            raise RuntimeError(
                f"{exc} — Installed Paramiko {p_ver} removed legacy SHA-1 KEX algorithms "
                "(diffie-hellman-group14-sha1 / group1-sha1) required by this device. "
                'Fix by running: .\\.venv\\Scripts\\python.exe -m pip install "paramiko>=3.5.1,<4.0" '
                "(Linux: ./.venv/bin/python -m pip install \"paramiko>=3.5.1,<4.0\") and restarting NetFlow Atlas."
            ) from exc

        # Paramiko 3.x has legacy SHA-1 KEX & ssh-rsa implementations — retry with them enabled.
        legacy_params = dict(conn_params)
        legacy_params["disabled_algorithms"] = {}
        legacy_params["conn_timeout"] = max(int(conn_params.get("conn_timeout", 15)), 20)
        return ConnectHandler(**legacy_params)


def _pull_ssh_sync(cred: Dict[str, Any]) -> Tuple[Dict[str, str], str]:
    """Pull live CLI outputs from a network device using Netmiko."""
    try:
        import netmiko  # noqa: F401
    except ImportError as exc:
        raise RuntimeError(
            "Netmiko is not installed. Run `pip install netmiko` to enable live SSH pulling."
        ) from exc

    vendor = VendorType(cred["vendor"])
    adapter = get_adapter(vendor)

    conn_params: Dict[str, Any] = {
        "device_type": adapter.netmiko_device_type,
        "host": cred["mgmt_ip"],
        "port": int(cred.get("port") or 22),
        "username": cred.get("username", ""),
        "password": cred.get("password", ""),
        "secret": cred.get("enable_secret", ""),
        "conn_timeout": 15,
        "banner_timeout": 20,
        "auth_timeout": 15,
    }

    outputs: Dict[str, str] = {}
    with _open_netmiko_with_legacy_fallback(conn_params) as conn:
        if conn_params.get("secret"):
            try:
                conn.enable()
            except Exception:
                pass
        for key, cmd in adapter.ssh_commands:
            try:
                outputs[key] = conn.send_command(cmd, read_timeout=30)
            except Exception as cmd_exc:
                outputs[key] = f"# Error running '{cmd}': {cmd_exc}"

    return outputs, "live_ssh"


async def _pull_rest_api(cred: Dict[str, Any]) -> Tuple[Dict[str, str], str]:
    """Basic multi-vendor REST API collector for devices configured with API token/creds."""
    vendor = VendorType(cred["vendor"])
    ip = cred["mgmt_ip"]
    port = int(cred.get("port") or 443)
    base_url = f"https://{ip}:{port}"
    verify = bool(cred.get("verify_ssl", False))
    token = cred.get("api_token", "")
    user = cred.get("username", "")
    pwd = cred.get("password", "")

    outputs: Dict[str, str] = {}
    async with httpx.AsyncClient(verify=verify, timeout=20.0) as client:
        if vendor == VendorType.PALO_ALTO:
            resp = await client.get(
                f"{base_url}/api/",
                params={"type": "op", "cmd": "<show><routing><route></route></routing></show>", "key": token},
            )
            resp.raise_for_status()
            outputs["routes"] = resp.text
        elif vendor == VendorType.FORTINET:
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            resp = await client.get(f"{base_url}/api/v2/monitor/router/ipv4", headers=headers)
            resp.raise_for_status()
            outputs["routes"] = resp.text
            pol = await client.get(f"{base_url}/api/v2/cmdb/firewall/policy", headers=headers)
            if pol.status_code == 200:
                outputs["policies"] = pol.text
        elif vendor == VendorType.F5_BIGIP:
            auth = (user, pwd) if user else None
            headers = {"X-F5-Auth-Token": token} if token else {}
            for key, path in [
                ("virtuals", "/mgmt/tm/ltm/virtual"),
                ("pools", "/mgmt/tm/ltm/pool?expandSubcollections=true"),
                ("irules", "/mgmt/tm/ltm/rule"),
                ("gtm_wideip", "/mgmt/tm/gtm/wideip/a"),
                ("gtm_pool", "/mgmt/tm/gtm/pool/a"),
                ("apm_access", "/mgmt/tm/apm/profile/access"),
                ("asm_policy", "/mgmt/tm/asm/policies"),
                ("self_ip", "/mgmt/tm/net/self"),
                ("routes", "/mgmt/tm/net/route"),
            ]:
                r = await client.get(f"{base_url}{path}", auth=auth, headers=headers)
                if r.status_code == 200:
                    outputs[key] = r.text
        elif vendor == VendorType.HP_ARUBA:
            r = await client.get(f"{base_url}/rest/v10.04/system/vrfs/default/routes", auth=(user, pwd))
            r.raise_for_status()
            outputs["routes"] = r.text
        elif vendor == VendorType.SILVERPEAK:
            headers = {"X-Auth-Token": token} if token else {}
            r = await client.get(f"{base_url}/gms/rest/appliance", headers=headers)
            r.raise_for_status()
            outputs["appliances"] = r.text
        else:
            raise RuntimeError(
                f"REST API collector not yet configured for {vendor.value}. Use SSH transport or offline import."
            )

    return outputs, "live_api"


async def pull_device(cred: Dict[str, Any]) -> DeviceRecord:
    """Execute live pull (SSH or REST API), measure exact duration, and normalize into a DeviceRecord."""
    t0 = time.perf_counter()
    vendor = VendorType(cred["vendor"])
    role = DeviceRole(cred["role"]) if cred.get("role") else None
    adapter = get_adapter(vendor)

    transport = cred.get("transport", "ssh")
    if transport == "rest_api":
        raw_outputs, src_type = await _pull_rest_api(cred)
    else:
        raw_outputs, src_type = await asyncio.to_thread(_pull_ssh_sync, cred)

    dev = adapter.parse(
        hostname=cred["hostname"],
        raw_outputs=raw_outputs,
        mgmt_ip=cred["mgmt_ip"],
        site=cred.get("site", "Main"),
        role=role,
        source_type=src_type,
    )
    dev.company = (cred.get("company") or "Default").strip() or "Default"
    dev.lab_id = (cred.get("lab_id") or "sample").strip() or "sample"
    dev.last_pull_duration_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    return dev
