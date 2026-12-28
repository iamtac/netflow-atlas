from __future__ import annotations

import ipaddress
import re
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple

from app.models import DeviceRecord, DeviceRole, VendorType


def mask_to_prefix(mask: str) -> int:
    try:
        if "/" in mask:
            return int(mask.lstrip("/"))
        if mask.isdigit():
            return int(mask)
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}", strict=False).prefixlen
    except Exception:
        return 32


def normalize_cidr(ip_or_cidr: str, mask: Optional[str] = None) -> Optional[str]:
    text = ip_or_cidr.strip()
    if not text:
        return None
    if text.lower() in ("any", "all", "0.0.0.0/0", "0.0.0.0", "any4"):
        return "0.0.0.0/0"
    try:
        if "/" in text:
            return str(ipaddress.ip_network(text, strict=False))
        if mask:
            plen = mask_to_prefix(mask)
            return str(ipaddress.ip_network(f"{text}/{plen}", strict=False))
        return str(ipaddress.ip_network(f"{text}/32", strict=False))
    except Exception:
        return None


def parse_wildcard_to_cidr(ip: str, wildcard: str) -> Optional[str]:
    try:
        wc_octets = [int(x) for x in wildcard.strip().split(".")]
        mask_octets = [255 - x for x in wc_octets]
        mask_str = ".".join(str(x) for x in mask_octets)
        return str(ipaddress.ip_network(f"{ip}/{mask_str}", strict=False))
    except Exception:
        return None


def slugify_id(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "device"


class VendorAdapter(ABC):
    vendor: VendorType = VendorType.GENERIC
    display_name: str = "Generic Network Device"
    netmiko_device_type: str = "generic"
    default_role: DeviceRole = DeviceRole.ROUTER
    default_policy_action: str = "deny"
    order_of_operations: str = "DNAT -> Ingress Policy -> PBR -> Routing (LPM) -> Egress Policy -> SNAT"
    ssh_commands: List[Tuple[str, str]] = []  # (key, command)
    api_hint: str = "SSH CLI collection"

    @abstractmethod
    def parse(
        self,
        hostname: str,
        raw_outputs: Dict[str, str],
        mgmt_ip: str = "",
        site: str = "Main",
        role: Optional[DeviceRole] = None,
        source_type: str = "offline_import",
    ) -> DeviceRecord:
        """Parse collected CLI/API outputs into a canonical DeviceRecord."""

    def suggest_remediation(self, stage: str, context: Dict[str, Any]) -> Tuple[str, str]:
        src = context.get("src_ip", "<SRC_IP>")
        dst = context.get("dst_ip", "<DST_IP>")
        proto = context.get("protocol", "tcp")
        port = context.get("dst_port", 443)
        vrf = context.get("vrf", "default")
        if stage in ("ROUTING", "NO_ROUTE", "BLACKHOLE"):
            return (
                f"Add static or dynamic route for {dst}/32 (VRF {vrf})",
                f"# On {self.display_name}, verify RIB and add route toward next-hop:\n# route {dst}/32 -> <NEXT_HOP_IP> (vrf {vrf})",
            )
        if stage == "POLICY":
            return (
                f"Allow {proto.upper()}/{port} from {src} to {dst}",
                f"# On {self.display_name}, add permit policy:\n# permit {proto} {src}/32 -> {dst}/32 port {port}",
            )
        if stage == "NAT":
            return (
                f"Check NAT translation rule for {src} -> {dst}:{port}",
                f"# On {self.display_name}, verify DNAT/SNAT pool and exemptions.",
            )
        if stage == "PBR":
            return (
                f"Verify PBR next-hop reachability for {src} -> {dst}",
                f"# Check PBR route-map / SD-WAN overlay steering rule.",
            )
        return (
            f"Inspect {stage} configuration on {self.display_name}",
            f"# Review {stage} state on {context.get('hostname', 'device')}.",
        )
